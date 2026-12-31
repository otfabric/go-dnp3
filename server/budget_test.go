// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"runtime"
	"slices"
	"testing"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
	"github.com/otfabric/go-dnp3/transport"
)

// Resource budgets of the outstation for hostile requests (hardening
// dimension 3). Method: each case is one exchange of the scripted master
// over loopback TCP in this process, the master's side included. A run is
// a collection (runtime.GC) and then perRun exchanges; its cost is the
// TotalAlloc difference divided by perRun. There are budgetRuns runs after
// one exchange to warm up; the test reports the median and the highest
// run and asserts the bound on the highest. Retained memory is HeapAlloc
// after two collections, before and after retainedRounds more exchanges:
// a request whose memory stays behind (an association, a buffer per
// request) grows it in proportion to the count. Run alone (go test -run
// '^TestOutstationRequestBudget$' -count=1), so that other tests do not
// allocate meanwhile; MemStats counts the whole process.
const (
	budgetRuns     = 7
	perRun         = 5
	retainedRounds = 60
)

// requestBudget is the bound on the octets allocated in one exchange of a
// request of at most the fragment limit (transport.DefaultMaxFragment,
// 2048 octets; a request is one fragment, LIMITATIONS.md "Multi-fragment
// requests"): 64 octets per octet of the limit. A decoded object costs up
// to 56 octets (an index, an interface value and its boxed value) and a
// request of 2048 octets carries at most a few hundred objects; the rest
// covers the response, which the outstation encodes into one fragment of
// the same limit, both channels' frames and the master's decode of it.
// Measured on darwin/arm64 with Go 1.27 the highest case (READ of an
// unknown group, 682 headers, each answered) is 106 000 octets.
const requestBudget = 64 * transport.DefaultMaxFragment

// readObjectBudget is the bound per object of the READ limit: 512 octets.
// An object reported costs its plan item, its encoding and, at the
// master, its decode (up to 56 octets, app.TestDecodeAllocationPerOctet)
// and its frames. Measured on darwin/arm64 with Go 1.27: 330 octets per
// object for 5000 objects in 13 fragments (1000 points), 430 for 1052 objects planned
// from 682 headers.
const readObjectBudget = 512

// retainedBudget is the bound on what retainedRounds exchanges may leave
// behind: 64 KiB, half an octet per request octet. A request that left
// its fragment behind would keep 120 KiB.
const retainedBudget = 64 << 10

// allocationRuns returns the octets allocated per call of f in each of
// budgetRuns runs of perRun calls, sorted.
func allocationRuns(f func()) []float64 {
	f()
	out := make([]float64, budgetRuns)
	var before, after runtime.MemStats
	for i := range out {
		runtime.GC()
		runtime.ReadMemStats(&before)
		for range perRun {
			f()
		}
		runtime.ReadMemStats(&after)
		out[i] = float64(after.TotalAlloc-before.TotalAlloc) / perRun
	}
	slices.Sort(out)
	return out
}

// retained returns the growth of the live heap over n calls of f.
func retained(n int, f func()) int64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range n {
		f()
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	return int64(after.HeapAlloc) - int64(before.HeapAlloc)
}

// fill returns as many copies of h as fit a request fragment of the
// default limit after the two octets of its application header.
func fill(h app.Header) []app.Header {
	one, err := (&app.Fragment{Headers: []app.Header{h}}).Encode()
	if err != nil {
		panic(err)
	}
	n := (transport.DefaultMaxFragment - 2) / (len(one) - 2)
	hs := make([]app.Header, n)
	for i := range hs {
		hs[i] = h
	}
	return hs
}

// budgetCROBs returns n CROBs at indexes 0..n-1 in one header.
func budgetCROBs(n int) app.Header {
	objs := make([]app.Object, n)
	for i := range objs {
		objs[i] = app.Object{Index: uint32(i), Value: app.CROB{Op: app.OpLatchOn, Count: 1}}
	}
	return app.Indexed(app.G12V1, objs...)
}

// TestOutstationRequestBudget: hostile requests of the largest fragment
// the outstation accepts (many headers, the widest ranges, many controls,
// long octet strings, unknown objects, secure authentication exchanges
// that fail) cost the outstation at most requestBudget octets each, and
// retain nothing in proportion to their number.
func TestOutstationRequestBudget(t *testing.T) {
	longOctets := make([]app.Object, 7)
	for i := range longOctets {
		longOctets[i] = app.Object{Index: uint32(i), Value: app.OctetString{Data: make([]byte, 255)}}
	}
	plain := []struct {
		name string
		hs   []app.Header
		fc   app.FunctionCode
	}{
		{"READ of an unknown group, repeated", fill(app.AllObjects(app.GV(99, 1))), app.FuncRead},
		{"SELECT of 150 CROBs", []app.Header{budgetCROBs(150)}, app.FuncSelect},
		{"DIRECT_OPERATE of 150 CROBs", []app.Header{budgetCROBs(150)}, app.FuncDirectOperate},
		{"WRITE of 7 octet strings of 255 octets", []app.Header{app.Indexed(app.GV(110, 255), longOctets...)}, app.FuncWrite},
		{"ASSIGN_CLASS of the widest range, repeated", fill(app.IndexRange(app.G30V0, 0, 0xFFFFFFFF)), app.FuncAssignClass},
	}
	for _, c := range plain {
		t.Run(c.name, func(t *testing.T) {
			m := newMaster(t)
			var seq uint8
			exchange := func() {
				seq = app.NextSeq(seq)
				m.send(req(seq, c.fc, c.hs...))
				m.response()
			}
			check(t, exchange, requestBudget)
		})
	}

	// A READ costs in proportion to what it reports: at most four reads
	// of the database plus 1024 objects (LIMITATIONS.md "A READ plans at
	// most four reads of the database"), over as many fragments as that
	// takes. The bound is requestBudget and readObjectBudget octets for
	// each object of that limit.
	for _, points := range []int{4, 300} {
		for _, c := range []struct {
			name string
			hs   []app.Header
		}{
			{"READ of every analog input, repeated", fill(app.AllObjects(app.G30V0))},
			{"READ of the widest range, repeated", fill(app.IndexRange(app.G30V1, 0, 0xFFFFFFFF))},
		} {
			t.Run(fmt.Sprintf("%s, %d points", c.name, points), func(t *testing.T) {
				m := newMaster(t)
				for i := range points {
					_ = m.srv.Database().AddAnalogInput(uint32(i), PointConfig{}, app.Analog{Flags: app.FlagOnline})
				}
				// newMaster adds an analog input, two binary inputs and a counter.
				limit := 4*(max(points, 1)+3) + 1024
				var seq uint8
				objects, fragments := 0, 0
				exchange := func() {
					seq = app.NextSeq(seq)
					m.send(req(seq, app.FuncRead, c.hs...))
					objects, fragments = m.response()
				}
				check(t, exchange, float64(requestBudget+readObjectBudget*limit))
				t.Logf("%d objects in %d fragments; READ limit %d objects", objects, fragments, limit)
			})
		}
	}

	// Secure authentication: a critical request challenged and answered
	// with a wrong MAC, and an aggressive mode request with a wrong MAC,
	// each followed by a READ that waits for the outstation (the error
	// message stops after Max Error Messages Sent, clause 7.5.2.4). Past
	// Max Authentication Failures the session keys become invalid, and
	// later the connection is closed (Table 7-8 rows 10..12), which bounds
	// what a master can make the outstation keep: each run has a master of
	// its own and stays below it, so retained memory is not measured.
	sa := []Option{WithHandler(&countingHandler{}), WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}})}
	t.Run("SAv5 challenge answered with a wrong MAC", func(t *testing.T) {
		checkFresh(t, func() func() {
			m := newMaster(t, sa...)
			var seq uint8
			return func() {
				seq = app.NextSeq(seq)
				chf, _, _ := m.challenge(req(seq, app.FuncDirectOperate, budgetCROBs(1)))
				m.badReply(chf)
				seq = app.NextSeq(seq)
				m.send(req(seq, app.FuncRead, app.AllObjects(app.G1V0)))
				for f := m.recvFunc(app.FuncResponse); f.Control.Seq != seq; f = m.recvFunc(app.FuncResponse) {
				}
			}
		})
	})
	t.Run("SAv5 aggressive mode with a wrong MAC", func(t *testing.T) {
		checkFresh(t, func() func() {
			m := newMaster(t, sa...)
			var seq uint8
			var csq uint32
			return func() {
				seq, csq = app.NextSeq(seq), csq+1
				m.send(req(seq, app.FuncDirectOperate,
					app.Counted(app.G120V3, app.AuthAggressiveMode{CSQ: csq, User: 1}), budgetCROBs(1),
					app.FreeFormat(app.G120V9, app.AuthMAC{MAC: make([]byte, 16)})))
				seq = app.NextSeq(seq)
				m.send(req(seq, app.FuncRead, app.AllObjects(app.G1V0)))
				for f := m.recvFunc(app.FuncResponse); f.Control.Seq != seq; f = m.recvFunc(app.FuncResponse) {
				}
			}
		})
	})
}

// freshExchanges is the number of exchanges of a run of checkFresh after
// one to warm up: four failures in all, within the default Max
// Authentication Failures.
const freshExchanges = 3

// checkFresh measures the exchanges setup returns, with a master of their
// own for each run, and asserts requestBudget on the highest run.
func checkFresh(t *testing.T, setup func() func()) {
	t.Helper()
	runs := make([]float64, budgetRuns)
	var before, after runtime.MemStats
	for i := range runs {
		exchange := setup()
		exchange()
		runtime.GC()
		runtime.ReadMemStats(&before)
		for range freshExchanges {
			exchange()
		}
		runtime.ReadMemStats(&after)
		runs[i] = float64(after.TotalAlloc-before.TotalAlloc) / freshExchanges
	}
	slices.Sort(runs)
	median, highest := runs[len(runs)/2], runs[len(runs)-1]
	t.Logf("allocated per exchange: median %.0f, highest %.0f octets (budget %d)", median, highest, requestBudget)
	if highest > requestBudget {
		t.Errorf("an exchange allocated %.0f octets in its highest run (median %.0f), budget %d", highest, median, requestBudget)
	}
}

// response reads a response to its last fragment, confirming the
// fragments that ask for it, and returns its objects and fragments.
func (m *master) response() (objects, fragments int) {
	m.t.Helper()
	for {
		f := m.recvFunc(app.FuncResponse)
		fragments++
		for _, h := range f.Headers {
			objects += len(h.Objects)
		}
		if f.Control.CON {
			m.send(confirm(f.Control.Seq, false))
		}
		if f.Control.FIN {
			return objects, fragments
		}
	}
}

// check measures exchange and asserts budget and retainedBudget.
func check(t *testing.T, exchange func(), budget float64) {
	t.Helper()
	runs := allocationRuns(exchange)
	median, highest := runs[len(runs)/2], runs[len(runs)-1]
	kept := retained(retainedRounds, exchange)
	t.Logf("allocated per exchange: median %.0f, highest %.0f octets (budget %.0f); retained after %d exchanges: %d octets (budget %d)",
		median, highest, budget, retainedRounds, kept, retainedBudget)
	if highest > budget {
		t.Errorf("an exchange allocated %.0f octets in its highest run (median %.0f), budget %.0f", highest, median, budget)
	}
	if kept > retainedBudget {
		t.Errorf("%d exchanges retained %d octets, budget %d", retainedRounds, kept, retainedBudget)
	}
}

// TestEventFloodBudget: an event flood, far beyond the event buffer of
// the association (WithEventLimits, DefaultEventLimit events of a type;
// LIMITATIONS.md: the event buffer limits bound the events), keeps the
// memory of a full buffer and no more, and costs a bounded number of
// octets per update. Octet string events carry their 255 octets. Method
// as for TestOutstationRequestBudget: the buffer is filled first, the
// retained heap measured after two collections, then flood more updates
// are made and it is measured again; allocation runs of perRun updates.
func TestEventFloodBudget(t *testing.T) {
	const flood = 20 * DefaultEventLimit
	long := make([]byte, 255)
	for _, c := range []struct {
		name   string
		update func(db *Database, i int) error
		// perEvent bounds the octets a buffered event keeps; perUpdate
		// those allocated by an update.
		perEvent, perUpdate float64
	}{
		{"analog input", func(db *Database, i int) error {
			return db.UpdateAnalogInput(0, app.Analog{Value: float64(i), Flags: app.FlagOnline})
		}, 512, 1024},
		{"octet string of 255 octets", func(db *Database, i int) error {
			long[0] = byte(i)
			return db.UpdateOctetString(0, long)
		}, 1024, 2048},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, err := New(WithMasters(1))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			db := srv.Database()
			_ = db.AddAnalogInput(0, PointConfig{Class: 1}, app.Analog{Flags: app.FlagOnline})
			_ = db.Add(OctetString, 0, PointConfig{Class: 1}, app.OctetString{Data: []byte{0}})
			i := 0
			update := func() {
				i++
				if err := c.update(db, i); err != nil {
					t.Fatal(err)
				}
			}
			full := retained(DefaultEventLimit, update)
			more := retained(flood, update)
			runs := allocationRuns(update)
			median, highest := runs[len(runs)/2], runs[len(runs)-1]
			t.Logf("a full buffer of %d events retains %d octets (%.0f per event, budget %.0f); %d more updates retain %d octets (budget %d); allocated per update: median %.0f, highest %.0f octets (budget %.0f)",
				DefaultEventLimit, full, float64(full)/DefaultEventLimit, c.perEvent, flood, more, retainedBudget, median, highest, c.perUpdate)
			if float64(full) > c.perEvent*DefaultEventLimit {
				t.Errorf("a full buffer retains %d octets, budget %.0f", full, c.perEvent*DefaultEventLimit)
			}
			if more > retainedBudget {
				t.Errorf("%d updates beyond a full buffer retained %d octets, budget %d", flood, more, retainedBudget)
			}
			if highest > c.perUpdate {
				t.Errorf("an update allocated %.0f octets in its highest run (median %.0f), budget %.0f", highest, median, c.perUpdate)
			}
		})
	}
}
