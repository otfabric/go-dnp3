// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
)

// gate blocks the first call made after it is armed, until it is opened.
type gate struct {
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGate() *gate { return &gate{entered: make(chan struct{}), release: make(chan struct{})} }

func (g *gate) hit() {
	if g.armed.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.release
	}
}

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

func (g *gate) wait(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the application's code was not called")
	}
}

// session returns master a's session on the pipe, adding it.
func (m *pipeMasters) session(a link.Address) *channel.Session {
	in := m.inbox(a)
	if sess := m.ch.Session(a, 10); sess != nil {
		return sess
	}
	return m.ch.AddSession(channel.SessionConfig{Local: a, Remote: 10, Master: true,
		OnFragment: func(b []byte, _ link.Address) {
			if f, err := app.Decode(b); err == nil && f.Function == app.FuncResponse {
				in <- f
			}
		}})
}

// sendAsync sends f from master a without waiting for the write: on a
// net.Pipe the write waits for the outstation's reader.
func (m *pipeMasters) sendAsync(a link.Address, f *app.Fragment) {
	m.t.Helper()
	b, err := f.Encode()
	if err != nil {
		m.t.Fatal(err)
	}
	sess := m.session(a)
	go func() { _ = sess.Send(context.Background(), b) }()
}

// answered sends a READ of class 0 from master a and reports whether it
// is answered within d.
func (m *pipeMasters) answered(a link.Address, seq uint8, d time.Duration) bool {
	m.t.Helper()
	m.sendAsync(a, req(seq, app.FuncRead, app.ClassHeaders(0)...))
	select {
	case <-m.inbox(a):
		return true
	case <-time.After(d):
		return false
	}
}

type frameGateMetrics struct {
	dnp3.NopMetrics
	g *gate
}

func (m frameGateMetrics) OnFrameReceived(net.Addr, *link.Frame, int) { m.g.hit() }

// TestReaderMetricsHoldNoMaster (C1): a Metrics.OnFrameReceived that
// blocks on a frame of master 1 does not hold the channel's reader, which
// every master on the stream shares: master 2 is answered meanwhile.
func TestReaderMetricsHoldNoMaster(t *testing.T) {
	g := newGate()
	srv, err := New(WithMasters(1, 2), WithMetrics(frameGateMetrics{g: g}), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	defer g.open()
	m.read(1, 0)
	m.read(2, 0)
	g.armed.Store(true)
	m.sendAsync(1, req(1, app.FuncRead, app.ClassHeaders(0)...))
	g.wait(t)
	if !m.answered(2, 1, 2*time.Second) {
		t.Fatal("master 2 not answered while a metric of master 1's frame runs")
	}
}

// TestRefusedMasterEventHoldsNoReader (C1, C8): the security event of a
// frame from a master the outstation does not serve is delivered off the
// channel's reader: while WithSecurityEvents blocks on it, the configured
// master is answered.
func TestRefusedMasterEventHoldsNoReader(t *testing.T) {
	g := newGate()
	srv, err := New(WithMasters(1), WithCloseTimeout(100*time.Millisecond), WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind == EventMasterRefused {
			g.hit()
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	defer g.open()
	m.read(1, 0)
	g.armed.Store(true)
	m.sendAsync(77, req(0, app.FuncRead, app.ClassHeaders(0)...))
	g.wait(t)
	if !m.answered(1, 1, 2*time.Second) {
		t.Fatal("the configured master not answered while the event of an unknown master's frame is delivered")
	}
}

// blockingFields is a FieldLogger whose With blocks for master 2's
// association.
type blockingFields struct {
	g *gate
}

func (b blockingFields) Debugf(string, ...any)  {}
func (b blockingFields) Infof(string, ...any)   {}
func (b blockingFields) Warnf(string, ...any)   {}
func (b blockingFields) Errorf(string, ...any)  {}
func (b blockingFields) DebugKV(string, ...any) {}
func (b blockingFields) InfoKV(string, ...any)  {}
func (b blockingFields) WarnKV(string, ...any)  {}
func (b blockingFields) ErrorKV(string, ...any) {}
func (b blockingFields) DebugEnabled() bool     { return false }
func (b blockingFields) With(kv ...any) dnp3.FieldLogger {
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] == "master" && kv[i+1] == link.Address(2) {
			b.g.hit()
		}
	}
	return b
}

// TestLoggerWithHoldsNoReader (C1): the application's FieldLogger.With
// for the association of a master that speaks first is called off the
// channel's reader.
func TestLoggerWithHoldsNoReader(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	srv, err := New(WithMasters(1, 2), WithLogger(blockingFields{g: g}), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	defer g.open()
	m.read(1, 0)
	if !m.answered(2, 0, 2*time.Second) {
		t.Fatal("master 2 not answered while its logger's With runs")
	}
	if !m.answered(1, 1, 2*time.Second) {
		t.Fatal("master 1 not answered while master 2's logger's With runs")
	}
}

// TestObservationsBoundedAndCounted (C6, C8, C11): what waits for a blocked
// WithSecurityEvents is bounded; the rest is counted as dropped, and what
// still waits at Close as discarded, and the blocked goroutine as
// abandoned.
func TestObservationsBoundedAndCounted(t *testing.T) {
	g := newGate()
	g.armed.Store(true)
	srv, err := New(WithMasters(1), WithCloseTimeout(50*time.Millisecond), WithSecurityEvents(func(e SecurityEvent) { g.hit() }))
	if err != nil {
		t.Fatal(err)
	}
	defer g.open()
	for range 3000 {
		srv.observe(SecurityEvent{Kind: EventMasterRefused})
	}
	g.wait(t)
	_ = srv.Close()
	o := srv.Observations()
	if o.Dropped == 0 || o.Discarded == 0 || o.Delivered != 0 || o.Dropped+o.Discarded != 2999 {
		t.Fatalf("Observations %+v: want drops and discards summing to 2999", o)
	}
	if srv.Abandoned() != 1 || srv.AbandonedRunning() != 1 {
		t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1, 1", srv.Abandoned(), srv.AbandonedRunning())
	}
	g.open()
	srv.lane.Settle()
	if srv.AbandonedRunning() != 0 {
		t.Fatalf("AbandonedRunning %d after the call returned", srv.AbandonedRunning())
	}
}

// TestCloseBoundedWhileHandlerBlocks (C11): Close returns within
// WithCloseTimeout while an Operate blocks, and counts its goroutine as
// abandoned: AbandonedRunning until the Operate returns, Abandoned for
// good.
func TestCloseBoundedWhileHandlerBlocks(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var relOnce sync.Once
	returned := make(chan struct{})
	h := handlerFuncs{operate: func(context.Context, Command, OperateType) app.CommandStatus {
		defer close(returned)
		close(entered)
		<-release
		return app.StatusSuccess
	}}
	srv, err := New(WithMasters(1), WithHandler(h), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryOutput(0, PointConfig{}, app.Binary{Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	defer relOnce.Do(func() { close(release) })
	m.sendAsync(1, directOperate(0, 0))
	<-entered
	done := make(chan struct{})
	go func() { _ = srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while Operate blocks")
	}
	if srv.Abandoned() != 1 || srv.AbandonedRunning() != 1 {
		t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1, 1", srv.Abandoned(), srv.AbandonedRunning())
	}
	relOnce.Do(func() { close(release) })
	<-returned
	deadline := time.Now().Add(5 * time.Second)
	for srv.AbandonedRunning() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if srv.Abandoned() != 1 || srv.AbandonedRunning() != 0 {
		t.Fatalf("after the Operate returned: Abandoned %d, AbandonedRunning %d; want 1, 0", srv.Abandoned(), srv.AbandonedRunning())
	}
}

// TestCloseFromHandler (C4): Close called from a Handler method returns
// without waiting for the goroutine it is called on, and counts it as
// abandoned until the Handler method returns (since v1.24.0; recognised
// by its frame, appframe.InServe).
func TestCloseFromHandler(t *testing.T) {
	var srv *Server
	closed, release := make(chan struct{}), make(chan struct{})
	h := handlerFuncs{operate: func(context.Context, Command, OperateType) app.CommandStatus {
		_ = srv.Close()
		close(closed)
		<-release
		return app.StatusSuccess
	}}
	var err error
	srv, err = New(WithMasters(1), WithHandler(h), WithCloseTimeout(MaxCloseTimeout))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryOutput(0, PointConfig{}, app.Binary{Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	m.sendAsync(1, directOperate(0, 0))
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close from a Handler method waited for its own goroutine")
	}
	if srv.Abandoned() != 1 || srv.AbandonedRunning() != 1 {
		t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1, 1", srv.Abandoned(), srv.AbandonedRunning())
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for srv.AbandonedRunning() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if srv.Abandoned() != 1 || srv.AbandonedRunning() != 0 {
		t.Fatalf("after the Handler returned: Abandoned %d, AbandonedRunning %d; want 1, 0", srv.Abandoned(), srv.AbandonedRunning())
	}
}

// TestRestartAndReconnectWaitForNoAssociation (C1): with master 1's
// Operate blocked and its association's queue filled by its own requests,
// Restart returns, and a new connection of master 1 does not hold the
// reader of that connection: master 2 on it is answered.
func TestRestartAndReconnectWaitForNoAssociation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h := handlerFuncs{operate: func(context.Context, Command, OperateType) app.CommandStatus {
		once.Do(func() { close(entered); <-release })
		return app.StatusSuccess
	}}
	srv, err := New(WithMasters(1, 2), WithHandler(h), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
	_ = srv.Database().AddBinaryOutput(0, PointConfig{}, app.Binary{Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	defer close(release)
	m.sendAsync(1, directOperate(0, 0))
	<-entered
	sess := m.session(1)
	for i := range 40 {
		b, _ := req(uint8(1+i), app.FuncRead, app.ClassHeaders(0)...).Encode()
		_ = sess.Send(context.Background(), b)
	}
	// The session's goroutine hands the READs to the association, whose
	// queue fills: wait until it is full (bounded).
	deadline := time.Now().Add(5 * time.Second)
	a := srv.associations()[0]
	for len(a.fn) < cap(a.fn) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	done := make(chan struct{})
	go func() { srv.Restart(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Restart waited for the association")
	}
	m2 := newPipeMasters(t, srv)
	m2.sendAsync(1, req(0, app.FuncRead, app.ClassHeaders(0)...))
	for len(m2.ch.Sessions()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !m2.answered(2, 0, 2*time.Second) {
		t.Fatal("master 2 on master 1's new connection not answered: its reader waits for master 1's association")
	}
}

// overflowGate blocks the first "event buffer overflow" entry after it is
// armed.
type overflowGate struct{ g *gate }

func (h overflowGate) Enabled(context.Context, slog.Level) bool { return true }
func (h overflowGate) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "event buffer overflow" {
		h.g.hit()
	}
	return nil
}
func (h overflowGate) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h overflowGate) WithGroup(string) slog.Handler      { return h }

// TestEventsInCommitOrder (C8): two updates of a point, committed one after
// the other, reach every association in that order, also when the
// logger blocks on the first commit's overflow: every master's last
// event is the outstation's value.
func TestEventsInCommitOrder(t *testing.T) {
	g := newGate()
	srv, err := New(WithMasters(1, 2), WithEventLimits(map[PointType]int{BinaryInput: 1}),
		WithLogger(dnp3.NewSlogLogger(overflowGate{g: g})), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	db := srv.Database()
	_ = db.AddBinaryInput(0, PointConfig{Class: 1}, app.Binary{Value: false, Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	defer g.open()
	m.read(1, 0)
	m.read(2, 0)
	if err := db.UpdateBinaryInput(0, app.Binary{Value: true, Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	g.armed.Store(true)
	first := make(chan struct{})
	go func() {
		_ = db.UpdateBinaryInput(0, app.Binary{Value: false, Flags: app.FlagOnline})
		close(first)
	}()
	g.wait(t)
	select {
	case <-first:
	case <-time.After(2 * time.Second):
		t.Fatal("the update waits for the logger")
	}
	if err := db.UpdateBinaryInput(0, app.Binary{Value: true, Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	g.open()
	for i, a := range []link.Address{1, 2} {
		m.sendAsync(a, req(uint8(2+i), app.FuncRead, app.ClassHeaders(1)...))
		var f *app.Fragment
		select {
		case f = <-m.inbox(a):
		case <-time.After(5 * time.Second):
			t.Fatalf("master %d: no response", a)
		}
		evs := eventsOf(f)
		if len(evs) == 0 {
			t.Fatalf("master %d: no event", a)
		}
		if last := evs[len(evs)-1].value.(app.Binary).Value; !last {
			t.Errorf("master %d: last event reports false, the outstation's value is true (%v)", a, evs)
		}
	}
}

// blockingOverflowLog blocks every "event buffer overflow" entry until
// release, counting the goroutines inside.
type blockingOverflowLog struct {
	inside  *atomic.Int64
	release chan struct{}
}

func (h blockingOverflowLog) Enabled(context.Context, slog.Level) bool { return true }
func (h blockingOverflowLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "event buffer overflow" {
		h.inside.Add(1)
		<-h.release
		h.inside.Add(-1)
	}
	return nil
}
func (h blockingOverflowLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h blockingOverflowLog) WithGroup(string) slog.Handler      { return h }

// TestFreezeTimersAfterClose (C11): FREEZE_AT_TIME schedules run no
// application code on their timers: once Close returned, the only
// goroutine still in the logger is the abandoned one it counted.
func TestFreezeTimersAfterClose(t *testing.T) {
	var inside atomic.Int64
	release := make(chan struct{})
	m := newMaster(t, WithEventLimits(map[PointType]int{FrozenCounter: 1}), WithCloseTimeout(100*time.Millisecond),
		WithLogger(dnp3.NewSlogLogger(blockingOverflowLog{inside: &inside, release: release})))
	defer close(release)
	db := m.srv.Database()
	for i := range uint32(MaxScheduledFreezes) {
		_ = db.AddCounter(i, PointConfig{}, app.Counter{Value: 1, Flags: app.FlagOnline})
		_ = db.AddFrozenCounter(i, PointConfig{Class: 1}, app.Counter{Value: 1, Flags: app.FlagOnline})
	}
	for i := range MaxScheduledFreezes {
		m.send(freezeAt(uint8(i), time.Now().Add(20*time.Millisecond), 50*time.Millisecond, app.IndexRange(app.G20V0, uint32(i), uint32(i))))
		m.recvFunc(app.FuncResponse)
	}
	deadline := time.Now().Add(5 * time.Second)
	for inside.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // several periods of every schedule
	_ = m.srv.Close()
	if n := inside.Load(); n > int64(m.srv.Abandoned()) || n > 1 {
		t.Fatalf("Close returned with %d goroutines in the logger, %d abandoned", n, m.srv.Abandoned())
	}
}

// TestCloseTimeoutOption: WithCloseTimeout takes positive durations up to
// MaxCloseTimeout only (the upper bound since v1.24.0).
func TestCloseTimeoutOption(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, MaxCloseTimeout + 1} {
		if _, err := New(WithCloseTimeout(d)); !errors.Is(err, dnp3.ErrInvalidOption) {
			t.Errorf("WithCloseTimeout(%v): %v, want ErrInvalidOption", d, err)
		}
	}
	if _, err := New(WithCloseTimeout(MaxCloseTimeout)); err != nil {
		t.Errorf("WithCloseTimeout(MaxCloseTimeout): %v", err)
	}
}

// TestGroupCloseFromMember (C4): Group.Close called from a member's
// Handler, or from its security events, returns without waiting for the
// goroutine it is called on, counts that one as abandoned, and closes
// every member.
func TestGroupCloseFromMember(t *testing.T) {
	for _, from := range []string{"handler", "security events"} {
		t.Run(from, func(t *testing.T) {
			var g *Group
			var once sync.Once
			closed := make(chan struct{})
			closeGroup := func() { once.Do(func() { _ = g.Close(); close(closed) }) }
			opts := []Option{WithAddress(20), WithMasters(1), WithCloseTimeout(MaxCloseTimeout)}
			if from == "handler" {
				opts = append(opts, WithHandler(handlerFuncs{operate: func(context.Context, Command, OperateType) app.CommandStatus {
					closeGroup()
					return app.StatusSuccess
				}}))
			} else {
				opts = append(opts, WithSecurityEvents(func(e SecurityEvent) {
					if e.Kind == EventConnectionOpened {
						closeGroup()
					}
				}))
			}
			a, err := New(opts...)
			if err != nil {
				t.Fatal(err)
			}
			_ = a.Database().AddBinaryOutput(0, PointConfig{}, app.Binary{Flags: app.FlagOnline})
			b, err := New(WithAddress(21), WithMasters(1), WithCloseTimeout(MaxCloseTimeout))
			if err != nil {
				t.Fatal(err)
			}
			g, err = NewGroup(a, b)
			if err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = g.Serve(l) }()
			m := newMultidrop(t, l.Addr().String(), 20)
			if from == "handler" {
				enc, _ := directOperate(0, 0).Encode()
				go func() { _ = m.sess[20].Send(context.Background(), enc) }()
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatalf("Group.Close from a member's %s waited for its own goroutine", from)
			}
			// The member's goroutine Close was called on (its
			// association, or the one of its security events) is counted;
			// nothing else.
			if a.Abandoned() != 1 || b.Abandoned() != 0 || g.Abandoned() != 0 {
				t.Fatalf("Abandoned %d, %d and of the group %d; want 1, 0, 0", a.Abandoned(), b.Abandoned(), g.Abandoned())
			}
			if err := b.Serve(l); !errors.Is(err, dnp3.ErrClosed) {
				t.Fatalf("the other member after Group.Close: %v, want dnp3.ErrClosed", err)
			}
		})
	}
}
