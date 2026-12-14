// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
)

// pipeChannel serves a pipe from remote and returns the masters' end,
// started, and what ServeConn returned once it returns.
func pipeChannel(t *testing.T, srv *Server, remote net.Addr) (*channel.Channel, chan error) {
	t.Helper()
	near, far := net.Pipe()
	served := make(chan error, 1)
	go func() { served <- srv.ServeConn(near, remote) }()
	ch := channel.New(far, channel.Config{})
	ch.Start()
	t.Cleanup(func() { ch.Close(nil); <-ch.Done() })
	return ch, served
}

// masterOn is master local on ch.
func masterOn(t *testing.T, srv *Server, ch *channel.Channel, local link.Address) *master {
	t.Helper()
	m := &master{t: t, in: make(chan *app.Fragment, 32), srv: srv, ch: ch}
	m.sess = ch.AddSession(channel.SessionConfig{Local: local, Remote: 10, Master: true,
		OnFragment: func(b []byte, _ link.Address) {
			if f, err := app.Decode(b); err == nil {
				m.in <- f
			}
		}})
	return m
}

// authenticated has m send a DIRECT_OPERATE that secure authentication
// challenges, answers the challenge as user 3 with testSessionKey, and
// waits for the response.
func (m *master) authenticated(seq uint8) {
	m.t.Helper()
	chf, raw, critical := m.challenge(req(seq, app.FuncDirectOperate, specCROB))
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	mac, _ := secauth.MAC(ch.MAC, testSessionKey, secauth.AuthData(raw, critical))
	m.send(req(seq, app.FuncAuthRequest, app.FreeFormat(app.G120V2, app.AuthReply{CSQ: ch.CSQ, User: 3, MAC: mac})))
	if f := m.recvFunc(app.FuncResponse); f.Control.Seq != seq {
		m.t.Fatalf("response %v", f.Control)
	}
}

// TestSourceSharesAfterSecureAuthentication: masters that secure
// authentication verified are counted against their source's shares as
// any are: the source's next association and next connection are refused,
// and another source's master is served and authenticated.
func TestSourceSharesAfterSecureAuthentication(t *testing.T) {
	r := newRefusals()
	srv, err := New(WithHandler(&countingHandler{}), WithMaxConnections(8), WithSecurityEvents(r.observe),
		WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 3, Key: testSessionKey}}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	_ = srv.Database().AddBinaryOutput(0, PointConfig{}, app.Binary{Flags: app.FlagOnline})
	ch, _ := pipeChannel(t, srv, tcpFrom("192.0.2.1", 1))
	masterOn(t, srv, ch, 1).authenticated(1)
	masterOn(t, srv, ch, 2).authenticated(1)
	srv.settle()
	if n := len(r.events(EventAuthentication)); n != 2 {
		t.Fatalf("%d authentications, want 2", n)
	}
	// The source's third master is refused.
	m3 := masterOn(t, srv, ch, 3)
	m3.send(readIIN(1))
	waitUntil(t, "the third master's refusal", func() bool { return srv.LimitStats().AssociationsRefusedPerSource == 1 })
	// The source's second connection is refused at once.
	_, served := pipeChannel(t, srv, tcpFrom("192.0.2.1", 2))
	select {
	case err := <-served:
		if !errors.Is(err, errSourceConnections) {
			t.Fatalf("second connection of the source: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the source's second connection was served")
	}
	// Another source is served and authenticates.
	other, _ := pipeChannel(t, srv, tcpFrom("198.51.100.7", 1))
	masterOn(t, srv, other, 4).authenticated(1)
}

// TestGroupAssociationShareIsPerServer: in a group, each server counts the
// associations a source makes against its own share.
func TestGroupAssociationShareIsPerServer(t *testing.T) {
	var servers []*Server
	for _, a := range []link.Address{10, 11} {
		s, err := New(WithAddress(a), WithMaxAssociations(4)) // a share of 1
		if err != nil {
			t.Fatal(err)
		}
		servers = append(servers, s)
	}
	g, err := NewGroup(servers...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	near, far := net.Pipe()
	go func() { _ = g.ServeConn(near, tcpFrom("192.0.2.1", 1)) }()
	ch := channel.New(far, channel.Config{})
	ch.Start()
	t.Cleanup(func() { ch.Close(nil); <-ch.Done() })
	answers := make(chan link.Address, 16)
	read := func(master, outstation link.Address) {
		sess := ch.AddSession(channel.SessionConfig{Local: master, Remote: outstation, Master: true,
			OnFragment: func([]byte, link.Address) { answers <- outstation }})
		b, _ := readIIN(1).Encode()
		go func() { _ = sess.SendUnconfirmed(t.Context(), b) }()
	}
	read(1, 10)
	read(1, 11)
	for range 2 {
		select {
		case <-answers:
		case <-time.After(5 * time.Second):
			t.Fatal("a master within each server's share not served")
		}
	}
	read(2, 10)
	waitUntil(t, "the refusal of server 10", func() bool { return servers[0].LimitStats().AssociationsRefusedPerSource == 1 })
	if st := servers[1].LimitStats(); st.AssociationsRefusedPerSource != 0 {
		t.Errorf("server 11: %+v", st)
	}
}

// blockedMetrics is metrics whose OnFrameReceived waits at the gate.
type blockedMetrics struct {
	dnp3.NopMetrics
	g *gate
}

func (m blockedMetrics) OnFrameReceived(net.Addr, *link.Frame, int) { m.g.hit() }

// TestSecurityEventsAdmittedPastOrdinaryObservations (OBS-R03): with the
// metrics blocked and a master's traffic filling the lane of the logger
// and metrics until it drops, a security event that follows is delivered,
// and the drops are counted apart from the security events'.
func TestSecurityEventsAdmittedPastOrdinaryObservations(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	defer g.open()
	refused := make(chan SecurityEvent, 1)
	srv, err := New(WithMasters(1, 2), WithMetrics(blockedMetrics{g: g}), WithCloseTimeout(100*time.Millisecond),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventMasterRefused {
				refused <- e
			}
		}))
	if err != nil {
		t.Fatal(err)
	}
	m := newPipeMasters(t, srv)
	m.read(1, 0)
	g.wait(t)
	for i := 1; srv.Observations().Dropped == 0; i++ {
		if i > 2*logx.LaneDepth {
			t.Fatal("the lane did not fill")
		}
		m.read(1, uint8(i&0x0F))
	}
	m.sendAsync(3, req(0, app.FuncRead, app.ClassHeaders(0)...))
	select {
	case e := <-refused:
		if e.Master != 3 || !errors.Is(e.Err, errMasterRefused) {
			t.Fatalf("event %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the security event was not delivered while the metrics were blocked")
	}
	o := srv.Observations()
	if o.Dropped == 0 || o.SecurityDropped != 0 || o.SecurityDelivered == 0 || o.Delivered < o.SecurityDelivered {
		t.Fatalf("Observations %+v: want ordinary drops only", o)
	}
}

// TestSecurityLaneBoundedAndCountedApart (OBS-R03): the security events
// wait in a bound of their own while their function is blocked; one beyond
// is dropped and counted as a security drop; the logger is served
// meanwhile; Close discards and counts what still waits, and abandons the
// blocked call.
func TestSecurityLaneBoundedAndCountedApart(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	logged := make(chan struct{}, 1)
	srv, err := New(WithCloseTimeout(50*time.Millisecond), WithSecurityEvents(func(SecurityEvent) { g.hit() }),
		WithLogger(signalLogger{logged}))
	if err != nil {
		t.Fatal(err)
	}
	defer g.open()
	const beyond = 5
	srv.observe(SecurityEvent{Kind: EventConnectionOpened})
	g.wait(t)
	for range logx.LaneDepth + beyond {
		srv.observe(SecurityEvent{Kind: EventConnectionClosed})
	}
	srv.log.Warn("ordinary entry")
	select {
	case <-logged:
	case <-time.After(5 * time.Second):
		t.Fatal("the logger was held behind the blocked security events")
	}
	o := srv.Observations()
	if o.SecurityDropped != beyond || o.Dropped != beyond {
		t.Fatalf("Observations %+v: want %d security drops", o, beyond)
	}
	_ = srv.Close()
	o = srv.Observations()
	if o.SecurityDiscarded != logx.LaneDepth || srv.Abandoned() != 1 {
		t.Fatalf("after Close: Observations %+v, Abandoned %d", o, srv.Abandoned())
	}
	g.open()
	srv.settle()
	if srv.AbandonedRunning() != 0 {
		t.Fatalf("AbandonedRunning %d after the function returned", srv.AbandonedRunning())
	}
}

// signalLogger signals each entry of level Warn.
type signalLogger struct{ c chan struct{} }

func (l signalLogger) Debugf(string, ...any) {}
func (l signalLogger) Infof(string, ...any)  {}
func (l signalLogger) Warnf(string, ...any) {
	select {
	case l.c <- struct{}{}:
	default:
	}
}
func (l signalLogger) Errorf(string, ...any) {}

// TestRefusalEventsBatchedByReason: refusals of one kind and reason that
// come while one waits are counted into it; another reason gets an event
// of its own.
func TestRefusalEventsBatchedByReason(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	var mu sync.Mutex
	var got []SecurityEvent
	srv, err := New(WithSecurityEvents(func(e SecurityEvent) {
		g.hit()
		mu.Lock()
		got = append(got, e)
		mu.Unlock()
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	srv.observe(SecurityEvent{Kind: EventConnectionOpened})
	g.wait(t)
	for i := range 10 {
		srv.observe(SecurityEvent{Kind: EventMasterRefused, Master: link.Address(i), Err: errSourceAssociations})
		srv.observe(SecurityEvent{Kind: EventMasterRefused, Master: link.Address(100 + i), Err: errTooManyAssociations})
		srv.observe(SecurityEvent{Kind: EventConnectionRefused, Err: errSourceConnections})
	}
	g.open()
	srv.settle()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("%d events, want 4: %+v", len(got), got)
	}
	if got[1].Master != 9 || got[1].Count != 10 || got[2].Master != 109 || got[2].Count != 10 ||
		got[3].Kind != EventConnectionRefused || got[3].Count != 10 || got[0].Count != 0 {
		t.Fatalf("events %+v", got)
	}
}

// freezeOf has master a on m request FREEZE_AT_TIME for counter i in an
// hour (or, with cancel, cancel it) and returns the response's IIN.
func freezeOf(t *testing.T, m *pipeMasters, a link.Address, seq uint8, i uint32, cancel bool) app.IIN {
	t.Helper()
	at := app.AbsoluteTime{Time: app.TimestampOf(time.Now().Add(time.Hour))}
	if cancel {
		at = app.AbsoluteTime{Time: app.MaxTimestamp}
	}
	m.sendAsync(a, freezeReq(seq, at, app.IndexRange(app.G20V0, i, i)))
	select {
	case f := <-m.inbox(a):
		return f.IIN
	case <-time.After(5 * time.Second):
		t.Fatalf("no response to master %d", a)
		return 0
	}
}

// TestFreezeSchedulesShare: an association holds at most its share of the
// FREEZE_AT_TIME schedules (2 by default), as does the source of the
// associations a frame made; a schedule another association replaces moves
// to it, and a cancelled one frees the place; the pool's total holds as
// before.
func TestFreezeSchedulesShare(t *testing.T) {
	for _, share := range []int{0, 15} {
		var opts []Option
		if share > 0 {
			opts = append(opts, WithMaxScheduledFreezesPerAssociation(share))
		}
		srv, err := New(opts...)
		if err != nil {
			t.Fatal(err)
		}
		for i := range uint32(20) {
			_ = srv.Database().AddCounter(i, PointConfig{}, app.Counter{Flags: app.FlagOnline})
			_ = srv.Database().AddFrozenCounter(i, PointConfig{}, app.Counter{Flags: app.FlagOnline})
		}
		a := newPipeMastersFrom(t, srv, tcpFrom("192.0.2.1", 1))
		b := newPipeMastersFrom(t, srv, tcpFrom("198.51.100.7", 1))
		refused := func(iin app.IIN) bool { return iin.Has(app.IINParameterError) }
		if share == 0 {
			if refused(freezeOf(t, a, 1, 1, 0, false)) || refused(freezeOf(t, a, 1, 2, 1, false)) {
				t.Fatal("schedules within the share refused")
			}
			if !refused(freezeOf(t, a, 1, 3, 2, false)) {
				t.Fatal("a third schedule of one association accepted")
			}
			if !refused(freezeOf(t, a, 2, 1, 3, false)) {
				t.Fatal("a schedule of another association of the same source accepted beyond the source's share")
			}
			if refused(freezeOf(t, b, 3, 1, 4, false)) {
				t.Fatal("another source's schedule refused")
			}
			// Master 3 replaces master 1's schedule of counter 0: it moves.
			if refused(freezeOf(t, b, 3, 2, 0, false)) {
				t.Fatal("a replacement within the share refused")
			}
			if refused(freezeOf(t, a, 1, 4, 5, false)) {
				t.Fatal("the place of the schedule that moved was not given back")
			}
			if !refused(freezeOf(t, b, 3, 3, 6, false)) {
				t.Fatal("master 3 holds more than its share")
			}
			if refused(freezeOf(t, b, 3, 4, 4, true)) || refused(freezeOf(t, b, 3, 5, 6, false)) {
				t.Fatal("a cancelled schedule did not free its place")
			}
		} else {
			for i := range uint32(15) {
				if refused(freezeOf(t, a, 1, uint8(i), i, false)) {
					t.Fatalf("schedule %d within the share refused", i)
				}
			}
			if refused(freezeOf(t, b, 3, 1, 15, false)) {
				t.Fatal("the pool's last schedule refused")
			}
			if !refused(freezeOf(t, b, 3, 2, 16, false)) {
				t.Fatal("a schedule beyond MaxScheduledFreezes accepted")
			}
		}
		_ = srv.Close()
	}
}

// TestFreezeSchedulesShareWithMasters: an association of WithMasters holds
// at most its share; it is charged to no source.
func TestFreezeSchedulesShareWithMasters(t *testing.T) {
	m := newMaster(t)
	for i := range uint32(3) {
		_ = m.srv.Database().AddCounter(i, PointConfig{}, app.Counter{Flags: app.FlagOnline})
		_ = m.srv.Database().AddFrozenCounter(i, PointConfig{}, app.Counter{Flags: app.FlagOnline})
	}
	in := app.AbsoluteTime{Time: app.TimestampOf(time.Now().Add(time.Hour))}
	for i := range uint32(3) {
		m.send(freezeReq(uint8(i), in, app.IndexRange(app.G20V0, i, i)))
		if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) != (i == 2) {
			t.Fatalf("schedule %d: %v", i, f.IIN)
		}
	}
}

var _ = errors.New

// gatedFramingMetrics blocks in OnFrameReceived (blockedMetrics) and counts the
// framing and decode errors made.
type gatedFramingMetrics struct {
	blockedMetrics
	framing, decode *atomic.Int64
}

func (m gatedFramingMetrics) OnFramingError(net.Addr, error) { m.framing.Add(1) }
func (m gatedFramingMetrics) OnDecodeError(net.Addr, error)  { m.decode.Add(1) }

// TestFramingErrorsAdmittedPastOrdinaryObservations (OBS-R03): with the
// metrics blocked in OnFrameReceived and a master's traffic filling the
// ordinary lane until it drops, the framing and decode errors that follow,
// input that breaks framing or structure (OBS-R02), are delivered through
// the security lane, and the drops are ordinary ones only.
func TestFramingErrorsAdmittedPastOrdinaryObservations(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	defer g.open()
	var framing, decode atomic.Int64
	srv, err := New(WithMasters(1), WithMetrics(gatedFramingMetrics{blockedMetrics{g: g}, &framing, &decode}),
		WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	m := newPipeMasters(t, srv)
	m.read(1, 0)
	g.wait(t)
	for i := 1; srv.Observations().Dropped == 0; i++ {
		if i > 2*logx.LaneDepth {
			t.Fatal("the lane did not fill")
		}
		m.read(1, uint8(i&0x0F))
	}
	srv.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	srv.opts.metrics.OnDecodeError(nil, errors.New("bad header"))
	eventually(t, "the framing and decode errors", func() bool { return framing.Load() == 1 && decode.Load() == 1 })
	o := srv.Observations()
	if o.Dropped == 0 || o.SecurityDropped != 0 || o.SecurityDelivered < 2 {
		t.Fatalf("Observations %+v: want the two errors delivered, ordinary drops only", o)
	}
}

// TestRefusalBatchesDiscardedAtClose (OBS-R03, shutdown): refusals counted
// into a batched event that Close discards are counted as security
// discards, each of them, and a refusal after Close is discarded and
// counted, not counted into a batch no one delivers.
func TestRefusalBatchesDiscardedAtClose(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	defer g.open()
	srv, err := New(WithCloseTimeout(50*time.Millisecond), WithSecurityEvents(func(SecurityEvent) { g.hit() }))
	if err != nil {
		t.Fatal(err)
	}
	srv.observe(SecurityEvent{Kind: EventConnectionOpened})
	g.wait(t)
	for i := range 10 {
		srv.observe(SecurityEvent{Kind: EventMasterRefused, Master: link.Address(i), Err: errSourceAssociations})
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if o := srv.Observations(); o.SecurityDiscarded != 10 {
		t.Fatalf("Observations %+v: want the 10 refusals discarded", o)
	}
	for i := range 3 {
		srv.observe(SecurityEvent{Kind: EventMasterRefused, Master: link.Address(i), Err: errSourceAssociations})
	}
	if o := srv.Observations(); o.SecurityDiscarded != 13 {
		t.Fatalf("Observations %+v: want 13 refusals discarded", o)
	}
}

// TestFramingFloodLeavesSecurityEventsRoom (OBS-R03): framing errors, one
// per frame a peer sends at will, take at most SharedDepth places of the
// security lane: with its consumer blocked and a flood of them dropped
// beyond that share, a security event that follows is still admitted.
func TestFramingFloodLeavesSecurityEventsRoom(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	defer g.open()
	var framing, decode atomic.Int64
	events := make(chan SecurityEvent, 4)
	srv, err := New(WithCloseTimeout(100*time.Millisecond),
		WithMetrics(gatedFramingMetrics{blockedMetrics{g: newGate()}, &framing, &decode}),
		WithSecurityEvents(func(e SecurityEvent) {
			g.hit()
			events <- e
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	srv.observe(SecurityEvent{Kind: EventConnectionOpened})
	g.wait(t)
	const extra = 100
	for range logx.SharedDepth + extra {
		srv.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	}
	if o := srv.Observations(); o.SecurityDropped != extra {
		t.Fatalf("Observations %+v: want %d framing errors dropped beyond the share", o, extra)
	}
	srv.observe(SecurityEvent{Kind: EventKeyChange})
	if o := srv.Observations(); o.SecurityDropped != extra {
		t.Fatalf("Observations %+v: the security event was dropped", o)
	}
	g.open()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case e := <-events:
			if e.Kind == EventKeyChange {
				return
			}
		case <-deadline:
			t.Fatal("the security event was not delivered")
		}
	}
}
