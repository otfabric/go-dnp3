// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
)

func freezeAt(seq uint8, at time.Time, interval time.Duration, hs ...app.Header) *app.Fragment {
	ts := app.Timestamp(0)
	if !at.IsZero() {
		ts = app.TimestampOf(at)
	}
	return req(seq, app.FuncFreezeAtTime, append([]app.Header{app.Counted(app.G50V2,
		app.AbsoluteTime{Time: ts, Interval: ms32(interval)})}, hs...)...)
}

func TestFreezeAtTime(t *testing.T) {
	m := newMaster(t, WithMaxScheduledFreezesPerAssociation(MaxScheduledFreezes-1))
	db := m.srv.Database()
	_ = db.AddCounter(0, PointConfig{}, app.Counter{Value: 1, Flags: app.FlagOnline})
	_ = db.AddFrozenCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline})
	frozen := func() uint32 {
		v, _ := db.Get(FrozenCounter, 0)
		return v.(app.Counter).Value
	}
	waitFrozen := func(want uint32) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for frozen() != want {
			if time.Now().After(deadline) {
				t.Fatalf("frozen counter %d, want %d", frozen(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	counters := app.AllObjects(app.G20V0)

	// Every 30 ms from a start that has passed: the next occurrences.
	m.send(freezeAt(1, time.Now().Add(-time.Hour), 30*time.Millisecond, counters))
	if f := m.recvFunc(app.FuncResponse); f.IIN&(app.IINParameterError|app.IINObjectUnknown) != 0 {
		t.Fatalf("periodic freeze: %v", f)
	}
	waitFrozen(1)
	_ = db.UpdateCounter(0, app.Counter{Value: 2, Flags: app.FlagOnline})
	waitFrozen(2)

	// At most the association's share of MaxScheduledFreezes point sets
	// have a schedule of its; a new one for a point set replaces its old
	// one (Table 4-11), and Close stops them.
	for i := range MaxScheduledFreezes - 2 {
		m.send(freezeAt(uint8(2+i), time.Now().Add(time.Hour), 0, app.IndexRange(app.G20V0, uint32(i), uint32(i))))
		if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) {
			t.Fatalf("schedule %d refused", i+2)
		}
	}
	m.send(freezeAt(20, time.Now().Add(time.Hour), 0, app.IndexRange(app.G20V0, 100, 100)))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatal("a schedule past the limit was accepted")
	}
	m.send(freezeAt(19, time.Now().Add(time.Hour), 0, counters))
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) {
		t.Fatal("a schedule replacing one at the limit was refused")
	}
	// Headers that cannot be frozen, and a request without the time.
	m.send(freezeAt(21, time.Now().Add(time.Hour), 0, app.AllObjects(app.G1V0)))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINObjectUnknown) {
		t.Fatalf("freeze of binary inputs: %v", f)
	}
	m.send(freezeAt(22, time.Now().Add(time.Hour), 0, app.CountOf(app.G20V0, 1)))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("freeze with a count qualifier: %v", f)
	}
	m.send(req(23, app.FuncFreezeAtTime, counters))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("FREEZE_AT_TIME without the time: %v", f)
	}
	_ = m.srv.Close()
	if n := len(m.srv.freezes); n != 0 {
		t.Fatalf("%d scheduled freezes after Close", n)
	}
	m.srv.mu.Lock()
	m.srv.scheduleFreeze("k", time.Now().Add(time.Hour), 0, nil)
	m.srv.mu.Unlock()
	if n := len(m.srv.freezes); n != 0 {
		t.Fatal("a freeze scheduled on a closed server")
	}
}

func TestAttributeSetReadWrite(t *testing.T) {
	m := newMaster(t, WithAttributeSet(1, map[uint8]app.Attribute{
		1: app.StringAttribute("fixed"), 10: app.StringAttribute("text"),
	}, 10), WithAttributeSet(2, map[uint8]app.Attribute{1: app.UintAttribute(5)}))
	m.send(req(1, app.FuncRead, app.IndexRange(app.GV(0, app.AttrAllAttributes), 1, 2)))
	f := m.recvFunc(app.FuncResponse)
	sets := map[uint32]int{}
	for _, h := range f.Headers {
		sets[h.Start]++
	}
	if sets[1] != 2 || sets[2] != 1 {
		t.Fatalf("read of sets 1 and 2: %v", f)
	}
	m.send(req(2, app.FuncRead, app.IndexRange(app.GV(0, 7), 1, 1)))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINObjectUnknown) {
		t.Fatalf("unknown variation: %v", f)
	}
	m.send(req(3, app.FuncRead, app.IndexRange(app.GV(0, app.AttrAllAttributes), 3, 3)))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("unknown set: %v", f)
	}
	// A write by index prefix and by range; the handler is no
	// AttributeSetWriteHandler, so the outstation only stores it.
	m.send(req(4, app.FuncWrite, app.Indexed(app.GV(0, 10), app.Object{Index: 1, Value: app.StringAttribute("new")})))
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) {
		t.Fatalf("indexed write: %v", f)
	}
	m.send(req(5, app.FuncRead, app.IndexRange(app.GV(0, 10), 1, 1)))
	if f := m.recvFunc(app.FuncResponse); string(f.Headers[0].Objects[0].Value.(app.Attribute).Data) != "new" {
		t.Fatalf("after the write: %v", f)
	}
	m.send(req(6, app.FuncWrite, app.Ranged(app.GV(0, 1), 2, app.UintAttribute(9))))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("write of a read-only attribute: %v", f)
	}
}

// attrRecorder is a handler with both attribute write interfaces.
type attrRecorder struct {
	NopHandler
	set0, sets []string
}

func (r *attrRecorder) WriteAttribute(_ context.Context, _ uint8, a app.Attribute) error {
	if string(a.Data) == "no" {
		return errors.New("refused")
	}
	r.set0 = append(r.set0, string(a.Data))
	return nil
}
func (r *attrRecorder) WriteOctetString(context.Context, uint32, []byte) error { return nil }
func (r *attrRecorder) WriteAttributeSet(_ context.Context, _ uint16, _ uint8, a app.Attribute) error {
	if string(a.Data) == "no" {
		return errors.New("refused")
	}
	r.sets = append(r.sets, string(a.Data))
	return nil
}

func TestAttributeWriteHandlers(t *testing.T) {
	h := &attrRecorder{}
	m := newMaster(t, WithHandler(h), WithAttributes(map[uint8]app.Attribute{app.AttrManufacturerName: app.StringAttribute("m")}),
		WithAttributeSet(1, map[uint8]app.Attribute{10: app.StringAttribute("t"), 11: app.StringAttribute("r")}, 10))
	write := func(seq uint8, set uint32, v uint8, val string) app.IIN {
		m.send(req(seq, app.FuncWrite, app.Ranged(app.GV(0, v), set, app.StringAttribute(val))))
		return m.recvFunc(app.FuncResponse).IIN
	}
	if iin := write(1, 0, app.AttrManufacturerName, "new"); iin.Has(app.IINParameterError) || len(h.set0) != 1 {
		t.Fatalf("set 0 write: %s %v", iin, h.set0)
	}
	if iin := write(2, 0, app.AttrManufacturerName, "no"); !iin.Has(app.IINParameterError) {
		t.Fatal("set 0 write refused by the handler was accepted")
	}
	if iin := write(3, 1, 10, "fine"); iin.Has(app.IINParameterError) || len(h.sets) != 1 {
		t.Fatalf("set 1 write: %s %v", iin, h.sets)
	}
	if iin := write(4, 1, 10, "no"); !iin.Has(app.IINParameterError) {
		t.Fatal("set 1 write refused by the handler was accepted")
	}
	if iin := write(5, 7, 10, "x"); !iin.Has(app.IINParameterError) {
		t.Fatal("write to an unknown set accepted")
	}
	// The list of variations says which are writable: set 0 all (the
	// handler is a WriteHandler), set 1 the ones named.
	for _, c := range []struct {
		set  uint32
		want map[uint8]bool
	}{{0, map[uint8]bool{app.AttrManufacturerName: true}}, {1, map[uint8]bool{10: true, 11: false}}} {
		m.send(req(6, app.FuncRead, app.IndexRange(app.GV(0, app.AttrListOfVariations), c.set, c.set)))
		entries, _ := m.recvFunc(app.FuncResponse).Headers[0].Objects[0].Value.(app.Attribute).List()
		for _, e := range entries {
			if e.Writable != c.want[e.Variation] {
				t.Errorf("set %d variation %d writable %v", c.set, e.Variation, e.Writable)
			}
		}
	}
	if _, err := New(WithAttributeSet(1, map[uint8]app.Attribute{1: app.UintAttribute(1)}, 2)); err == nil {
		t.Fatal("a writable variation that does not exist was accepted")
	}
}

func TestFreezeEdges(t *testing.T) {
	m := newMaster(t)
	db := m.srv.Database()
	_ = db.AddFrozenCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline})
	counters := app.AllObjects(app.G20V0)
	// An immediate freeze.
	m.send(req(1, app.FuncImmediateFreeze, counters))
	m.recvFunc(app.FuncResponse)
	if v, _ := db.Get(FrozenCounter, 0); v.(app.Counter).Value != 1 {
		t.Fatalf("immediate freeze: %v", v)
	}
	// A time that has passed, without an interval: refused.
	m.send(freezeAt(2, time.Now().Add(-time.Minute), 0, counters))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("past time without an interval: %v", f)
	}
	// Once, soon: done, it is no longer waiting.
	_ = db.UpdateCounter(0, app.Counter{Value: 2, Flags: app.FlagOnline})
	m.send(freezeAt(4, time.Now().Add(30*time.Millisecond), 0, counters))
	m.recvFunc(app.FuncResponse)
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.srv.mu.Lock()
		n := len(m.srv.freezes)
		m.srv.mu.Unlock()
		if v, _ := db.Get(FrozenCounter, 0); v.(app.Counter).Value == 2 && n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("one-shot freeze: %d waiting", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Time 0 with an interval: from now, every interval.
	_ = db.UpdateCounter(0, app.Counter{Value: 3, Flags: app.FlagOnline})
	m.send(freezeAt(3, time.Time{}, 20*time.Millisecond, counters))
	m.recvFunc(app.FuncResponse)
	deadline = time.Now().Add(3 * time.Second)
	for {
		if v, _ := db.Get(FrozenCounter, 0); v.(app.Counter).Value == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the periodic freeze from time 0 did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestBroadcastFirst: a broadcast as the master's first request.
func TestBroadcastFirst(t *testing.T) {
	h := &countingHandler{}
	srv, err := New(WithHandler(h))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	defer func() { _ = srv.Close() }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ch := channel.New(conn, channel.Config{})
	sess := ch.AddSession(channel.SessionConfig{Local: 1, Remote: 10, Master: true})
	other := ch.AddSession(channel.SessionConfig{Local: 1, Remote: 99, Master: true})
	ch.Start()
	defer func() { ch.Close(nil); <-ch.Done() }()
	// A request to an address that is not the outstation's: no session.
	b0, _ := req(0, app.FuncRead, app.ClassHeaders(0)...).Encode()
	if err := other.Send(context.Background(), b0); err != nil {
		t.Fatal(err)
	}
	b, _ := req(0, app.FuncDirectOperateNoAck, app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})).Encode()
	if err := sess.SendBroadcast(context.Background(), b, link.BroadcastNoConfirm); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for h.count() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("broadcast as the first frame not executed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAttributeHugeRange(t *testing.T) {
	m := newMaster(t, WithAttributeSet(1, map[uint8]app.Attribute{1: app.UintAttribute(1)}))
	m.send(req(1, app.FuncRead, app.Header{GV: app.GV(0, app.AttrAllAttributes), Qualifier: app.Qual4ByteStartStop, Start: 0, Stop: 0xFFFFFFFF}))
	f := m.recvFunc(app.FuncResponse)
	if !f.IIN.Has(app.IINParameterError) || len(f.Headers) != 1 {
		t.Fatalf("read of every set: %v", f)
	}
}

// TestHugeRanges: a READ, deadband read or freeze naming four billion
// indexes is answered at once.
func TestHugeRanges(t *testing.T) {
	m := newMaster(t)
	huge := func(gv app.GroupVariation) app.Header {
		return app.Header{GV: gv, Qualifier: app.Qual4ByteStartStop, Start: 0, Stop: 0xFFFFFFFF}
	}
	for i, h := range []app.Header{huge(app.G30V0), huge(app.G34V0), huge(app.G121V1), huge(app.G1V0)} {
		start := time.Now()
		m.send(req(uint8(i), app.FuncRead, h))
		if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) && h.GV != app.G121V1 {
			t.Errorf("%s over every index: %v", h.GV, f)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s over every index took %v", h.GV, d)
		}
	}
}

// TestFreezeKinds: analog freeze, freeze and clear, headers that cannot be
// frozen, and a WRITE of an octet string, in the outstation's package.
func TestFreezeKinds(t *testing.T) {
	m := newMaster(t)
	db := m.srv.Database()
	_ = db.AddFrozenCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline})
	_ = db.AddFrozenAnalogInput(0, PointConfig{}, app.Analog{Flags: app.FlagOnline})
	_ = db.Add(OctetString, 0, PointConfig{}, app.OctetString{Data: []byte{1}})
	m.send(req(1, app.FuncImmediateFreeze, app.AllObjects(app.G30V0)))
	m.recvFunc(app.FuncResponse)
	if v, _ := db.Get(FrozenAnalogInput, 0); v.(app.Analog).Value != 5 {
		t.Fatalf("analog freeze: %v", v)
	}
	m.send(req(2, app.FuncFreezeClear, app.AllObjects(app.G20V0)))
	m.recvFunc(app.FuncResponse)
	if c, _ := db.Get(Counter, 0); c.(app.Counter).Value != 0 {
		t.Fatalf("freeze and clear left the counter at %v", c)
	}
	if f, _ := db.Get(FrozenCounter, 0); f.(app.Counter).Value != 1 {
		t.Fatalf("freeze and clear froze %v", f)
	}
	m.send(req(3, app.FuncImmediateFreeze, app.AllObjects(app.G1V0), app.CountOf(app.G20V0, 1)))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINObjectUnknown) || !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("freeze of binary inputs and with a count: %v", f)
	}
	m.send(req(4, app.FuncWrite, app.Ranged(app.GV(110, 2), 0, app.OctetString{Data: []byte{7, 8}})))
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) {
		t.Fatalf("octet string write: %v", f)
	}
	if v, _ := db.Get(OctetString, 0); !bytes.Equal(v.(app.OctetString).Data, []byte{7, 8}) {
		t.Fatalf("octet string after the write: %v", v)
	}
}

// TestFittingSmallRoom: when not even the header fits the room left in a
// fragment, no object fits; pack then starts a new fragment instead of
// slicing out of range (a panic seen once in CI).
func TestFittingSmallRoom(t *testing.T) {
	h := app.Ranged(app.G30V5, 300, app.Analog{Value: 1}, app.Analog{Value: 2})
	for room := 1; room < 12; room++ {
		if k := fitting(h, room); k < 0 || k > 2 {
			t.Fatalf("room %d: %d objects fit", room, k)
		}
	}
	// A fragment left with a few octets of room: pack does not panic and
	// keeps every object.
	items := []item{
		{h: app.Ranged(app.G30V5, 0, app.Analog{Value: 1}, app.Analog{Value: 2}, app.Analog{Value: 3})},
		{h: app.Ranged(app.G30V5, 300, app.Analog{Value: 4}, app.Analog{Value: 5})},
	}
	first, _ := items[0].h.EncodedLen()
	for slack := range 12 {
		plans, dropped := pack(items, responseHeaderLen+first+slack)
		n := 0
		for _, p := range plans {
			for _, h := range p.headers {
				n += len(h.Objects)
			}
		}
		if dropped != 0 || n != 5 {
			t.Fatalf("slack %d: %d objects in %d fragments, %d dropped", slack, n, len(plans), dropped)
		}
	}
}

// frozenEvents polls class 3 and returns the frozen counter events (g23), by
// index, with the counter events of the same response. It confirms what it
// got, so that the next poll sees only new events.
func frozenEvents(m *master, seq uint8) (map[uint32]app.Counter, []app.Header) {
	m.t.Helper()
	m.send(req(seq, app.FuncRead, app.AllObjects(app.G60V4)))
	f := m.recvFunc(app.FuncResponse)
	got := map[uint32]app.Counter{}
	for _, h := range f.Headers {
		if h.GV.Group() != 23 {
			continue
		}
		for _, o := range h.Objects {
			if _, again := got[o.Index]; again {
				m.t.Fatalf("two frozen counter events of point %d in one response: %v", o.Index, f.Headers)
			}
			got[o.Index] = o.Value.(app.Counter)
		}
	}
	if f.Control.CON {
		m.send(confirm(seq, false))
	}
	return got, f.Headers
}

// TestFrozenCounterEventsAtEveryFreeze: every freeze raises a frozen counter
// event for each frozen counter with a class, also when its value and flags
// did not change (IEEE 1815-2012 11.9.5.2, p. 341; 11.9.1.2, p. 333 for
// frozen analog inputs), with the time of the freeze. A change of a counter
// raises no frozen counter event until the next freeze.
func TestFrozenCounterEventsAtEveryFreeze(t *testing.T) {
	m := newMaster(t)
	db := m.srv.Database()
	on := app.FlagOnline
	if err := db.AddCounter(1, PointConfig{}, app.Counter{Value: 7, Flags: on}); err != nil {
		t.Fatal(err)
	}
	for i := range uint32(2) {
		if err := db.AddFrozenCounter(i, PointConfig{Class: 3}, app.Counter{Flags: on}); err != nil {
			t.Fatal(err)
		}
	}
	freeze := func(seq uint8, fc app.FunctionCode) {
		t.Helper()
		m.send(req(seq, fc, app.AllObjects(app.G20V0)))
		if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) {
			t.Fatalf("freeze: %v", f)
		}
	}
	frozen := func(i uint32) app.Counter {
		t.Helper()
		v, ok := db.Get(FrozenCounter, i)
		if !ok {
			t.Fatalf("no frozen counter %d", i)
		}
		return v.(app.Counter)
	}

	// The first freeze changes both frozen values, from 0.
	freeze(1, app.FuncImmediateFreeze)
	got, hs := frozenEvents(m, 2)
	if len(got) != 2 || got[0].Value != 1 || got[1].Value != 7 {
		t.Fatalf("first freeze: %v", hs)
	}
	stamped := frozen(0).Time

	// Nothing changed: the points are frozen again, at a new time, and
	// each raises its event.
	time.Sleep(5 * time.Millisecond)
	freeze(3, app.FuncImmediateFreeze)
	if got, hs := frozenEvents(m, 4); len(got) != 2 || got[0].Value != 1 || got[1].Value != 7 || got[0].Time <= stamped {
		t.Fatalf("a freeze of unchanged counters: %v", hs)
	}
	if f := frozen(0); f.Value != 1 || f.Time <= stamped {
		t.Fatalf("a second freeze left %+v, frozen before at %d", f, stamped)
	}

	// A counter changed: no frozen counter event before the freeze; then
	// both, with the time of the freeze.
	if err := db.UpdateCounter(0, app.Counter{Value: 6, Flags: on}); err != nil {
		t.Fatal(err)
	}
	if got, hs := frozenEvents(m, 5); len(got) != 0 {
		t.Fatalf("a change of a counter raised a frozen counter event before a freeze: %v", hs)
	}
	if f := frozen(0); f.Value != 1 {
		t.Fatalf("a change of a counter reached the frozen value before a freeze: %+v", f)
	}
	before := app.Now()
	freeze(6, app.FuncImmediateFreeze)
	after := app.Now()
	got, hs = frozenEvents(m, 7)
	if len(got) != 2 || got[0].Value != 6 || got[1].Value != 7 {
		t.Fatalf("a freeze with one change: %v", hs)
	}
	if at := got[0].Time; at < before || at > after {
		t.Fatalf("frozen counter event at %d, freeze between %d and %d", at, before, after)
	}

	// The flags are frozen with the value.
	if err := db.UpdateCounter(1, app.Counter{Value: 7, Flags: on | app.FlagRestart}); err != nil {
		t.Fatal(err)
	}
	freeze(8, app.FuncImmediateFreeze)
	if got, hs := frozenEvents(m, 9); len(got) != 2 || got[1].Value != 7 || got[1].Flags != on|app.FlagRestart {
		t.Fatalf("a freeze of new flags: %v", hs)
	}

	// FREEZE AND CLEAR: the frozen counter events and the counters' own
	// clear events. The next freeze carries the clear over.
	freeze(10, app.FuncFreezeClear)
	got, hs = frozenEvents(m, 11)
	if len(got) != 2 || got[0].Value != 6 || got[1].Value != 7 {
		t.Fatalf("freeze and clear: %v", hs)
	}
	if !slices.ContainsFunc(hs, func(h app.Header) bool { return h.GV.Group() == 22 }) {
		t.Fatalf("no counter event of the clear: %v", hs)
	}
	freeze(12, app.FuncImmediateFreeze)
	if got, hs := frozenEvents(m, 13); len(got) != 2 || got[0].Value != 0 || got[1].Value != 0 {
		t.Fatalf("a freeze after a clear: %v", hs)
	}
}

// frozenSetup adds a frozen counter over the counter of newMaster, at index 0.
func frozenSetup(t *testing.T, cfg PointConfig) (*master, *Database) {
	t.Helper()
	m := newMaster(t)
	db := m.srv.Database()
	if err := db.AddFrozenCounter(0, cfg, app.Counter{Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	return m, db
}

// TestFrozenCounterEventClass: the event goes in the frozen counter's class,
// and a frozen counter without a class raises none, whatever the value does.
func TestFrozenCounterEventClass(t *testing.T) {
	groupsOf := func(f *app.Fragment) (n int) {
		for _, h := range f.Headers {
			if h.GV.Group() == 23 {
				n += len(h.Objects)
			}
		}
		return n
	}
	m, _ := frozenSetup(t, PointConfig{Class: 2})
	m.send(req(1, app.FuncImmediateFreeze, app.AllObjects(app.G20V0)))
	m.recvFunc(app.FuncResponse)
	for seq, class := range map[uint8]app.GroupVariation{2: app.G60V2, 3: app.G60V4} {
		m.send(req(seq, app.FuncRead, app.AllObjects(class)))
		if f := m.recvFunc(app.FuncResponse); groupsOf(f) != 0 {
			t.Fatalf("frozen counter event of class 2 in a poll of %s: %v", class, f.Headers)
		}
	}
	m.send(req(4, app.FuncRead, app.AllObjects(app.G60V3)))
	if f := m.recvFunc(app.FuncResponse); groupsOf(f) != 1 {
		t.Fatalf("poll of class 2: %v", f.Headers)
	}

	m, _ = frozenSetup(t, PointConfig{})
	m.send(req(1, app.FuncImmediateFreeze, app.AllObjects(app.G20V0)))
	m.recvFunc(app.FuncResponse)
	m.send(req(2, app.FuncRead, app.AllObjects(app.G60V2), app.AllObjects(app.G60V3), app.AllObjects(app.G60V4)))
	if f := m.recvFunc(app.FuncResponse); groupsOf(f) != 0 {
		t.Fatalf("frozen counter without a class: %v", f.Headers)
	}
}

// TestFrozenCounterEventConfirm: an event comes again, the same, until it is
// confirmed, and never after.
func TestFrozenCounterEventConfirm(t *testing.T) {
	m, _ := frozenSetup(t, PointConfig{Class: 3})
	m.send(req(1, app.FuncImmediateFreeze, app.AllObjects(app.G20V0)))
	m.recvFunc(app.FuncResponse)
	read := func(seq uint8) (*app.Fragment, app.Counter) {
		t.Helper()
		m.send(req(seq, app.FuncRead, app.AllObjects(app.G23V0)))
		f := m.recvFunc(app.FuncResponse)
		if len(f.Headers) != 1 || len(f.Headers[0].Objects) != 1 {
			t.Fatalf("read of g23: %v", f.Headers)
		}
		return f, f.Headers[0].Objects[0].Value.(app.Counter)
	}
	f, first := read(2)
	if !f.Control.CON {
		t.Fatalf("an event without a confirm request: %+v", f.Control)
	}
	_, again := read(3) // not confirmed
	if again != first {
		t.Fatalf("resent as %+v, was %+v", again, first)
	}
	m.send(confirm(3, false))
	m.send(req(4, app.FuncRead, app.AllObjects(app.G23V0)))
	if f := m.recvFunc(app.FuncResponse); len(f.Headers) != 0 {
		t.Fatalf("a confirmed event came again: %v", f.Headers)
	}
}

// TestFrozenCounterTimes: each variation with a time carries the time of the
// freeze, in the event and in the static object; the variations without one
// carry none. A freeze of an unchanged value raises an event and moves
// the static time.
func TestFrozenCounterTimes(t *testing.T) {
	for _, tc := range []struct {
		evar     uint8
		gv       app.GroupVariation
		withTime bool
	}{{5, app.G23V5, true}, {6, app.G23V6, true}, {1, app.G23V1, false}, {2, app.G23V2, false}} {
		t.Run(tc.gv.String(), func(t *testing.T) {
			m, _ := frozenSetup(t, PointConfig{Class: 3, EventVariation: tc.evar})
			before := app.Now()
			m.send(req(1, app.FuncImmediateFreeze, app.AllObjects(app.G20V0)))
			m.recvFunc(app.FuncResponse)
			after := app.Now()
			m.send(req(2, app.FuncRead, app.AllObjects(app.G23V0)))
			f := m.recvFunc(app.FuncResponse)
			if len(f.Headers) != 1 || f.Headers[0].GV != tc.gv {
				t.Fatalf("event: %v", f.Headers)
			}
			at := f.Headers[0].Objects[0].Value.(app.Counter).Time
			if tc.withTime && (at < before || at > after) {
				t.Fatalf("event at %d, freeze between %d and %d", at, before, after)
			}
			if !tc.withTime && at != 0 {
				t.Fatalf("a time in %s: %d", tc.gv, at)
			}
			m.send(confirm(2, false))

			time.Sleep(5 * time.Millisecond)
			before = app.Now()
			m.send(req(3, app.FuncImmediateFreeze, app.AllObjects(app.G20V0)))
			m.recvFunc(app.FuncResponse)
			after = app.Now()
			// An unchanged freeze raises its event too (11.9.5.2), with
			// the new time.
			m.send(req(4, app.FuncRead, app.AllObjects(app.G23V0)))
			f = m.recvFunc(app.FuncResponse)
			if len(f.Headers) != 1 || f.Headers[0].GV != tc.gv {
				t.Fatalf("an unchanged freeze raised %v", f.Headers)
			}
			if at := f.Headers[0].Objects[0].Value.(app.Counter).Time; tc.withTime && (at < before || at > after) {
				t.Fatalf("second event at %d, freeze between %d and %d", at, before, after)
			}
			m.send(confirm(4, false))
			m.send(req(5, app.FuncRead, app.AllObjects(app.G21V5)))
			f = m.recvFunc(app.FuncResponse)
			if len(f.Headers) != 1 || f.Headers[0].GV != app.G21V5 {
				t.Fatalf("static: %v", f.Headers)
			}
			c := f.Headers[0].Objects[0].Value.(app.Counter)
			if c.Value != 1 || c.Time < before || c.Time > after {
				t.Fatalf("static %+v, newer freeze between %d and %d", c, before, after)
			}
		})
	}
}

// ms32 is d in milliseconds as a uint32 field, from 0 to math.MaxUint32.
func ms32(d time.Duration) uint32 { return uint32(min(max(d.Milliseconds(), 0), math.MaxUint32)) }
