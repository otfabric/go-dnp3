// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
)

// counterDB returns a server of masters 1 and 2 with counter 0 at value
// (no event class) and frozen counter 0, and the masters on a pipe.
func counterDB(t *testing.T, value uint32) (*Database, *pipeMasters) {
	t.Helper()
	srv, err := New(WithMasters(1, 2), WithHandler(handlerFuncs{}))
	if err != nil {
		t.Fatal(err)
	}
	db := srv.Database()
	if err := db.AddCounter(0, PointConfig{}, app.Counter{Value: value, Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddFrozenCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	m := newPipeMasters(t, srv)
	m.read(1, 0)
	return db, m
}

// answeredWithin sends f from master 1 and reports whether a response
// arrives within a second.
func answeredWithin(m *pipeMasters, f *app.Fragment) bool {
	m.sendAsync(1, f)
	select {
	case <-m.inbox(1):
		return true
	case <-time.After(time.Second):
		return false
	}
}

// returnsWithin runs f and reports whether it returned within d.
func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// TestBatchReplacedPointInvalidated (C8): a point replaced (Add of its
// index, or Remove and Add) while a Batch function runs, before the
// function stages its update, refuses the commit with ErrBatchInvalidated,
// and the new point's value stays. Before v1.24.0 the commit applied the
// function's value, computed from the replaced point.
func TestBatchReplacedPointInvalidated(t *testing.T) {
	for _, c := range []struct {
		name    string
		replace func(db *Database) error
	}{
		{"replaced (Add of an existing index)", func(db *Database) error {
			return db.AddCounter(0, PointConfig{}, app.Counter{Value: 1000, Flags: app.FlagOnline})
		}},
		{"removed and added again", func(db *Database) error {
			if !db.Remove(Counter, 0) {
				return errors.New("no counter 0")
			}
			return db.AddCounter(0, PointConfig{}, app.Counter{Value: 1000, Flags: app.FlagOnline})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			db, _ := counterDB(t, 7)
			var err, rerr error
			var replacedInTime bool
			ok := returnsWithin(5*time.Second, func() {
				err = db.Batch(func(b *Batch) error {
					v, _ := db.Get(Counter, 0) // 7
					replacedInTime = returnsWithin(time.Second, func() { rerr = c.replace(db) })
					if !replacedInTime {
						return errors.New("the replacement waited for the Batch function")
					}
					cv := v.(app.Counter)
					cv.Value++
					return b.Update(Counter, 0, cv, EventOnChange)
				})
			})
			if !ok {
				t.Fatal("Batch did not return")
			}
			if !replacedInTime {
				t.Fatalf("the point could not be replaced while a Batch function ran (Batch: %v)", err)
			}
			if rerr != nil {
				t.Fatal(rerr)
			}
			v, _ := db.Get(Counter, 0)
			if !errors.Is(err, ErrBatchInvalidated) || v.(app.Counter).Value != 1000 {
				t.Errorf("the point was %s while the function ran: Batch returned %v and the value is %d; "+
					"want ErrBatchInvalidated and the new point's value 1000 (the function's value 8 was computed from the replaced point)",
					c.name, err, v.(app.Counter).Value)
			}
		})
	}
}

// blockedCounterBatch starts a Batch whose function reads counter 0,
// blocks until release is closed, and stages value v (the time of now).
// It returns once the function runs.
func blockedCounterBatch(t *testing.T, db *Database, v uint32) (release func(), result <-chan error) {
	t.Helper()
	entered, rel, res := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	closed := false
	release = func() {
		if !closed {
			closed = true
			close(rel)
		}
	}
	t.Cleanup(release)
	go func() {
		res <- db.Batch(func(b *Batch) error {
			_, _ = db.Get(Counter, 0)
			close(entered)
			<-rel
			return b.Update(Counter, 0, app.Counter{Value: v, Flags: app.FlagOnline, Time: app.TimestampOf(time.Now())}, EventOnChange)
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the Batch function was not called")
	}
	return release, res
}

// TestBatchFreezeClearOfZeroCounterNoConflict (C8): FREEZE_CLEAR of a
// counter at 0 leaves what can be read of it as it was (only its time
// changes): a Batch that updates the counter and spans any number of such
// clears commits. Before v1.24.0 every clear refused it with
// ErrBatchConflict.
func TestBatchFreezeClearOfZeroCounterNoConflict(t *testing.T) {
	db, m := counterDB(t, 0)
	release, result := blockedCounterBatch(t, db, 0)
	for i := range uint8(3) {
		if !answeredWithin(m, req(1+i, app.FuncFreezeClear, app.AllObjects(app.G20V0))) {
			t.Fatal("FREEZE_CLEAR not answered while a Batch function runs")
		}
	}
	release()
	if err := <-result; err != nil {
		t.Fatalf("Batch spanning FREEZE_CLEARs of a counter at 0: %v, want nil", err)
	}
	if st := db.BatchStats(); st.Committed != 1 || st.Conflicted != 0 {
		t.Errorf("BatchStats %+v, want 1 committed, 0 conflicted", st)
	}
}

// TestBatchFreezeClearOfNonzeroCounterConflicts (C8): FREEZE_CLEAR of a
// counter that is not 0 changes it: a Batch that read the counter before
// the clear and updates it after is refused with ErrBatchConflict, and
// the clear stays. Never exempted: the Batch's value would overwrite the
// clear.
func TestBatchFreezeClearOfNonzeroCounterConflicts(t *testing.T) {
	db, m := counterDB(t, 7)
	release, result := blockedCounterBatch(t, db, 8)
	if !answeredWithin(m, req(1, app.FuncFreezeClear, app.AllObjects(app.G20V0))) {
		t.Fatal("FREEZE_CLEAR not answered while a Batch function runs")
	}
	release()
	if err := <-result; !errors.Is(err, ErrBatchConflict) {
		t.Fatalf("Batch spanning a FREEZE_CLEAR of 7: %v, want ErrBatchConflict", err)
	}
	if v, _ := db.Get(Counter, 0); v.(app.Counter).Value != 0 {
		t.Errorf("counter %v after the refused Batch, want the clear's 0", v)
	}
	if v, _ := db.Get(FrozenCounter, 0); v.(app.Counter).Value != 7 {
		t.Errorf("frozen counter %v, want 7", v)
	}
}

// TestBatchRepeatedFreezeClearsLeaveCounterBatches (C8): while a master
// repeats FREEZE_CLEAR of a counter that stays at 0, the application's
// Batches that refresh the counter (its time, after their own work) all
// commit. Before v1.24.0 each clear refused every Batch that spanned it:
// all of them, when the clears came faster than the functions ran.
func TestBatchRepeatedFreezeClearsLeaveCounterBatches(t *testing.T) {
	db, m := counterDB(t, 0)
	stop := make(chan struct{})
	sent := make(chan int, 1)
	go func() {
		n := 0
		for seq := uint8(1); ; seq++ {
			select {
			case <-stop:
				sent <- n
				return
			default:
			}
			if answeredWithin(m, req(seq&0x0F, app.FuncFreezeClear, app.AllObjects(app.G20V0))) {
				n++
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	attempts, refused := 0, 0
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		attempts++
		err := db.Batch(func(b *Batch) error {
			time.Sleep(20 * time.Millisecond) // the application's own work
			return b.Update(Counter, 0, app.Counter{Flags: app.FlagOnline, Time: app.TimestampOf(time.Now())}, EventOnChange)
		})
		if errors.Is(err, ErrBatchConflict) {
			refused++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	n := <-sent
	if n == 0 {
		t.Fatal("no FREEZE_CLEAR answered")
	}
	if refused != 0 {
		t.Errorf("%d FREEZE_CLEAR of a counter at 0 answered; %d of %d Batches of the counter refused with ErrBatchConflict, want 0",
			n, refused, attempts)
	}
}

// TestSameReading: a reading is the value and flags of a point, not its
// time; for a time point (TimeAndInterval) the time is the value.
func TestSameReading(t *testing.T) {
	ts := app.Timestamp(1000)
	for _, c := range []struct {
		old, v app.Value
		same   bool
	}{
		{app.Binary{Value: true, Flags: 1}, app.Binary{Value: true, Flags: 1, Time: ts}, true},
		{app.Binary{Value: true, Flags: 1}, app.Binary{Flags: 1}, false},
		{app.DoubleBitBinary{Value: app.DoubleBitOn}, app.DoubleBitBinary{Value: app.DoubleBitOn, Time: ts}, true},
		{app.DoubleBitBinary{Value: app.DoubleBitOn}, app.DoubleBitBinary{Value: app.DoubleBitOff}, false},
		{app.Counter{Value: 0, Flags: 1}, app.Counter{Value: 0, Flags: 1, Time: ts}, true},
		{app.Counter{Value: 7, Flags: 1}, app.Counter{Value: 0, Flags: 1}, false},
		{app.Counter{Value: 7, Flags: 1}, app.Counter{Value: 7, Flags: 3}, false},
		{app.Analog{Value: math.NaN()}, app.Analog{Value: math.NaN(), Time: ts}, true},
		{app.Analog{Value: 1.5}, app.Analog{Value: 2.5}, false},
		{app.OctetString{Data: []byte("ab")}, app.OctetString{Data: []byte("ab")}, true},
		{app.OctetString{Data: []byte("ab")}, app.OctetString{Data: []byte("ac")}, false},
		{app.AbsoluteTime{Time: 1}, app.AbsoluteTime{Time: 1}, true},
		{app.AbsoluteTime{Time: 1}, app.AbsoluteTime{Time: 2}, false},
		{app.Counter{}, app.Binary{}, false},
		{app.CROB{}, app.CROB{}, false},
	} {
		if got := sameReading(c.old, c.v); got != c.same {
			t.Errorf("sameReading(%+v, %+v) = %v, want %v", c.old, c.v, got, c.same)
		}
	}
}
