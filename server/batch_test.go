// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/link"
)

// The tests of the staged Database.Batch: its function runs without the
// database locked, within bounded capacity, and its updates are applied
// at a commit that checks them, or not at all.

// batchDB returns a server with the associations of masters 1 and 2 and
// binary inputs 0 and 1 of class 1, off.
func batchDB(t *testing.T, opts ...Option) (*Server, *Database) {
	t.Helper()
	srv, err := New(append([]Option{WithMasters(1, 2)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	db := srv.Database()
	for i := range uint32(2) {
		if err := db.AddBinaryInput(i, PointConfig{Class: 1}, app.Binary{Flags: app.FlagOnline}); err != nil {
			t.Fatal(err)
		}
	}
	return srv, db
}

var binOn, binOff = app.Binary{Value: true, Flags: app.FlagOnline}, app.Binary{Flags: app.FlagOnline}

// within waits for ch to close, or fails the test with what after 5 s.
func within(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

// bufferedEvents returns the events master m's association holds, in
// order.
func bufferedEvents(srv *Server, m link.Address) []*bufEvent {
	return srv.association(m).events.snapshot(func(*bufEvent) bool { return true }, 0)
}

// binaryState returns the state of binary input i.
func binaryState(t *testing.T, db *Database, i uint32) bool {
	t.Helper()
	v, ok := db.Get(BinaryInput, i)
	if !ok {
		t.Fatalf("no binary input %d", i)
	}
	return v.(app.Binary).Value
}

// TestBatchFunctionHoldsNoRead (C1): a Batch function that blocks holds
// no lock of the database: masters' READs are answered while it runs, and
// what it staged is applied only when it returns.
func TestBatchFunctionHoldsNoRead(t *testing.T) {
	srv, db := batchDB(t)
	m := newPipeMasters(t, srv)
	m.read(1, 0)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	var err error
	go func() {
		defer close(done)
		err = db.Batch(func(b *Batch) error {
			if err := b.Update(BinaryInput, 0, binOn, EventOnChange); err != nil {
				return err
			}
			close(entered)
			<-release
			return nil
		})
	}()
	within(t, entered, "the Batch function was not called")
	for i, a := range []link.Address{1, 2} {
		if !m.answered(a, uint8(1+i), 5*time.Second) {
			t.Fatalf("master %d's READ not answered while a Batch function runs", a)
		}
	}
	if binaryState(t, db, 0) {
		t.Fatal("a staged update was applied before the Batch function returned")
	}
	once.Do(func() { close(release) })
	within(t, done, "Batch did not return")
	if err != nil {
		t.Fatal(err)
	}
	if !binaryState(t, db, 0) {
		t.Fatal("the update was not applied at the commit")
	}
}

// TestBatchFunctionCallsDatabase (C2, C3): a Batch function may call the
// Database: Get, Update and a nested Batch return without a deadlock.
// Get returns the committed value, not the staged one.
func TestBatchFunctionCallsDatabase(t *testing.T) {
	_, db := batchDB(t)
	done := make(chan struct{})
	var err error
	var staged, nested bool
	go func() {
		defer close(done)
		err = db.Batch(func(b *Batch) error {
			if err := b.Update(BinaryInput, 0, binOn, EventOnChange); err != nil {
				return err
			}
			staged = binaryState(t, db, 0)
			if err := db.Update(BinaryInput, 1, binOn, EventOnChange); err != nil {
				return err
			}
			return db.Batch(func(b *Batch) error {
				nested = true
				return b.Update(BinaryInput, 1, binOff, EventOnChange)
			})
		})
	}()
	within(t, done, "a Batch function that calls the Database did not return")
	if err != nil {
		t.Fatal(err)
	}
	if staged {
		t.Error("Get in the Batch function returned the staged value")
	}
	if !nested || !binaryState(t, db, 0) || binaryState(t, db, 1) {
		t.Errorf("after the batches: nested %t, point 0 %t (want binOn), point 1 %t (want binOff)",
			nested, binaryState(t, db, 0), binaryState(t, db, 1))
	}
}

// TestBatchCapacityBounded (C5, C6): at most MaxConcurrentBatches
// functions run at once; one more Batch is refused at once with
// ErrBatchBusy, without calling its function. A Batch stages at most
// MaxBatchUpdates updates; one more is refused with ErrBatchFull and the
// Batch commits nothing. Both are counted.
func TestBatchCapacityBounded(t *testing.T) {
	_, db := batchDB(t)
	var entered sync.WaitGroup
	entered.Add(MaxConcurrentBatches)
	release, all := make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	var running sync.WaitGroup
	errs := make(chan error, MaxConcurrentBatches)
	for range MaxConcurrentBatches {
		running.Go(func() {
			errs <- db.Batch(func(*Batch) error {
				entered.Done()
				<-release
				return nil
			})
		})
	}
	go func() { entered.Wait(); close(all) }()
	within(t, all, "MaxConcurrentBatches Batch functions did not run at once")

	refused, called := make(chan struct{}), false
	var err error
	go func() {
		defer close(refused)
		err = db.Batch(func(*Batch) error { called = true; return nil })
	}()
	within(t, refused, "a Batch beyond MaxConcurrentBatches did not return")
	if !errors.Is(err, ErrBatchBusy) || called {
		t.Fatalf("Batch beyond MaxConcurrentBatches: %v, function called %t; want ErrBatchBusy, not called", err, called)
	}
	once.Do(func() { close(release) })
	running.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	// Staging: MaxBatchUpdates fit, one more does not.
	var full error
	err = db.Batch(func(b *Batch) error {
		for range MaxBatchUpdates - 1 {
			if err := b.Update(BinaryInput, 1, binOff, EventOnChange); err != nil {
				return err
			}
		}
		if err := b.Update(BinaryInput, 0, binOn, EventOnChange); err != nil {
			return err
		}
		full = b.Update(BinaryInput, 1, binOn, EventOnChange)
		return nil // the function ignores the refusal: the Batch still commits nothing
	})
	if !errors.Is(full, ErrBatchFull) || !errors.Is(err, ErrBatchFull) {
		t.Fatalf("update beyond MaxBatchUpdates: %v, Batch: %v; want ErrBatchFull", full, err)
	}
	if binaryState(t, db, 0) {
		t.Error("a Batch beyond MaxBatchUpdates applied its updates")
	}
	want := BatchStats{Committed: MaxConcurrentBatches, Refused: 1, Overflowed: 1}
	if got := db.BatchStats(); got != want {
		t.Errorf("BatchStats %+v, want %+v", got, want)
	}
}

// TestBatchFailureAppliesNothing (C8, C10): a Batch function that returns
// an error, panics or ends its goroutine applies nothing of what it
// staged and reports no event; the capacity it held is free again.
func TestBatchFailureAppliesNothing(t *testing.T) {
	logs := newCallbackLog()
	srv, db := batchDB(t, WithLogger(logs.logger()))
	fail := errors.New("the application's own error")
	cases := []struct {
		name string
		end  func() error
		want func(error) bool
	}{
		{"error", func() error { return fail }, func(err error) bool { return errors.Is(err, fail) }},
		{"panic", func() error { panic("batch function of the application") }, func(err error) bool {
			var ce *logx.CallbackError
			return errors.As(err, &ce)
		}},
		{"goexit", func() error { runtime.Goexit(); return nil }, nil},
	}
	for i, c := range cases {
		done := make(chan struct{})
		var err error
		returned := false
		go func() {
			defer close(done)
			err = db.Batch(func(b *Batch) error {
				if err := b.Update(BinaryInput, 0, binOn, EventForce); err != nil {
					return err
				}
				if err := b.Update(BinaryInput, 1, binOn, EventForce); err != nil {
					return err
				}
				return c.end()
			})
			returned = true
		}()
		within(t, done, c.name+": Batch did not end")
		if c.want == nil {
			if returned {
				t.Errorf("%s: Batch returned after its function ended the goroutine", c.name)
			}
		} else if !returned || !c.want(err) {
			t.Errorf("%s: Batch returned %t with %v", c.name, returned, err)
		}
		if binaryState(t, db, 0) || binaryState(t, db, 1) {
			t.Errorf("%s: the updates of a Batch whose function failed were applied", c.name)
		}
		for _, m := range []link.Address{1, 2} {
			if n := len(bufferedEvents(srv, m)); n != 0 {
				t.Errorf("%s: master %d holds %d events of a Batch whose function failed", c.name, m, n)
			}
		}
		if n := db.running.Load(); n != 0 {
			t.Errorf("%s: %d Batch functions counted as running", c.name, n)
		}
		if got := db.BatchStats().Failed; got != uint64(i+1) {
			t.Errorf("%s: Failed %d, want %d", c.name, got, i+1)
		}
	}
	srv.lane.Settle()
	logs.mu.Lock()
	_, logged := logs.stack["Database.Batch function"]
	logs.mu.Unlock()
	if !logged {
		t.Error("the Batch function that panicked was not logged")
	}
	if err := db.Batch(func(b *Batch) error { return b.Update(BinaryInput, 0, binOn, EventOnChange) }); err != nil {
		t.Fatal(err)
	}
	if !binaryState(t, db, 0) {
		t.Fatal("the Batch after the failures was not applied")
	}
}

// TestBatchConflictOneCommits (C8): of two Batches whose functions run at
// once and update the same point, the first to commit applies its update
// and the other is refused with ErrBatchConflict; a Database.Update made
// while a function runs refuses its Batch alike. Every master gets the
// events in commit order, and only those of the commits.
func TestBatchConflictOneCommits(t *testing.T) {
	srv, db := batchDB(t)
	type run struct {
		entered, release, done chan struct{}
		err                    error
	}
	start := func(v app.Value) *run {
		r := &run{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}
		go func() {
			defer close(r.done)
			r.err = db.Batch(func(b *Batch) error {
				if err := b.Update(BinaryInput, 0, v, EventForce); err != nil {
					return err
				}
				close(r.entered)
				<-r.release
				return nil
			})
		}()
		return r
	}
	var runs []*run
	t.Cleanup(func() {
		for _, r := range runs {
			select {
			case <-r.release:
			default:
				close(r.release)
			}
		}
	})
	first := start(binOff)
	runs = append(runs, first)
	within(t, first.entered, "the first Batch function was not called")
	second := start(binOn) // a change of the reading: binOff before
	runs = append(runs, second)
	within(t, second.entered, "the second Batch function did not run while the first one ran")
	close(second.release)
	within(t, second.done, "the second Batch did not commit")
	close(first.release)
	within(t, first.done, "the first Batch did not return")
	if second.err != nil {
		t.Fatalf("the Batch that committed first: %v", second.err)
	}
	if !errors.Is(first.err, ErrBatchConflict) {
		t.Fatalf("the Batch that committed second: %v, want ErrBatchConflict", first.err)
	}
	if !binaryState(t, db, 0) {
		t.Fatal("the value is the refused Batch's")
	}

	// A Database.Update while a function runs is a commit too.
	third := start(binOff)
	runs = append(runs, third)
	within(t, third.entered, "the third Batch function was not called")
	updated := make(chan struct{})
	go func() {
		defer close(updated)
		_ = db.Update(BinaryInput, 0, app.Binary{Value: true, Flags: app.FlagOnline | app.FlagLocalForced}, EventOnChange)
	}()
	within(t, updated, "Database.Update waited for a Batch function")
	close(third.release)
	within(t, third.done, "the third Batch did not return")
	if !errors.Is(third.err, ErrBatchConflict) {
		t.Fatalf("Batch after a Database.Update of its point: %v, want ErrBatchConflict", third.err)
	}

	// The commits, in order: the second Batch (binOn), the Update (binOn,
	// forced). Nothing of the refused Batches.
	for _, m := range []link.Address{1, 2} {
		evs := bufferedEvents(srv, m)
		if len(evs) != 2 {
			t.Fatalf("master %d holds %d events, want 2", m, len(evs))
		}
		if a, b := evs[0].value.(app.Binary), evs[1].value.(app.Binary); !a.Value || a.Flags&app.FlagLocalForced != 0 ||
			!b.Value || b.Flags&app.FlagLocalForced == 0 {
			t.Errorf("master %d: events %v, %v; want binOn, then on forced", m, a, b)
		}
	}
	want := BatchStats{Committed: 1, Conflicted: 2}
	if got := db.BatchStats(); got != want {
		t.Errorf("BatchStats %+v, want %+v", got, want)
	}
}

// TestBatchInvalidated (C8): a Batch that updates a point removed or
// replaced while its function ran is refused with ErrBatchInvalidated and
// applies nothing; an update staged after the function returned is
// refused alike.
func TestBatchInvalidated(t *testing.T) {
	srv, db := batchDB(t)
	for _, change := range []struct {
		name string
		do   func() error
	}{
		{"removed", func() error {
			if !db.Remove(BinaryInput, 1) {
				return errors.New("no point to remove")
			}
			return nil
		}},
		{"replaced", func() error { return db.AddBinaryInput(1, PointConfig{Class: 2}, binOff) }},
	} {
		if _, ok := db.Get(BinaryInput, 1); !ok {
			if err := db.AddBinaryInput(1, PointConfig{Class: 1}, binOff); err != nil {
				t.Fatal(err)
			}
		}
		done, changed := make(chan struct{}), make(chan struct{})
		var err, cerr error
		go func() {
			defer close(done)
			err = db.Batch(func(b *Batch) error {
				if err := b.Update(BinaryInput, 0, binOn, EventForce); err != nil {
					return err
				}
				if err := b.Update(BinaryInput, 1, binOn, EventForce); err != nil {
					return err
				}
				go func() { defer close(changed); cerr = change.do() }()
				select {
				case <-changed:
				case <-time.After(2 * time.Second):
					t.Errorf("%s: the point could not change while a Batch function ran", change.name)
				}
				return nil
			})
		}()
		within(t, done, change.name+": Batch did not return")
		if cerr != nil {
			t.Fatal(cerr)
		}
		if !errors.Is(err, ErrBatchInvalidated) {
			t.Fatalf("%s: Batch %v, want ErrBatchInvalidated", change.name, err)
		}
		if binaryState(t, db, 0) {
			t.Fatalf("%s: the refused Batch applied an update", change.name)
		}
		if n := len(bufferedEvents(srv, 1)); n != 0 {
			t.Fatalf("%s: %d events of the refused Batch", change.name, n)
		}
	}

	// The Batch a function kept: its updates after the function returned
	// are refused.
	var kept *Batch
	if err := db.Batch(func(b *Batch) error { kept = b; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := kept.Update(BinaryInput, 0, binOn, EventForce); !errors.Is(err, ErrBatchInvalidated) {
		t.Fatalf("update after the function returned: %v, want ErrBatchInvalidated", err)
	}
	if binaryState(t, db, 0) {
		t.Fatal("an update after the function returned was applied")
	}
	want := BatchStats{Committed: 1, Invalidated: 2}
	if got := db.BatchStats(); got != want {
		t.Errorf("BatchStats %+v, want %+v", got, want)
	}
}

// TestBatchNotRetried (C7): a Batch refused at its commit does not call
// its function again: the application decides.
func TestBatchNotRetried(t *testing.T) {
	_, db := batchDB(t)
	var calls atomic.Int32
	err := db.Batch(func(b *Batch) error {
		calls.Add(1)
		if err := b.Update(BinaryInput, 0, binOn, EventOnChange); err != nil {
			return err
		}
		updated := make(chan struct{})
		go func() {
			defer close(updated)
			_ = db.Update(BinaryInput, 0, app.Binary{Flags: app.FlagOnline | app.FlagLocalForced}, EventOnChange)
		}()
		select {
		case <-updated:
		case <-time.After(2 * time.Second):
			t.Error("Database.Update waited for the Batch function")
		}
		return nil
	})
	if !errors.Is(err, ErrBatchConflict) {
		t.Fatalf("Batch: %v, want ErrBatchConflict", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the function was called %d times, want once", n)
	}
	if binaryState(t, db, 0) {
		t.Fatal("the refused Batch applied its update")
	}
}

// TestBatchUpdateChecksAtOnce: Batch.Update refuses a point that does not
// exist and a value of another type when it is called, as before; the
// updates the function staged are committed.
func TestBatchUpdateChecksAtOnce(t *testing.T) {
	_, db := batchDB(t)
	var missing, wrong error
	err := db.Batch(func(b *Batch) error {
		missing = b.Update(BinaryInput, 7, binOn, EventOnChange)
		wrong = b.Update(BinaryInput, 1, app.Analog{Value: 1}, EventOnChange)
		return b.Update(BinaryInput, 0, binOn, EventOnChange)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(missing, dnp3.ErrInvalidOption) || !errors.Is(wrong, dnp3.ErrInvalidOption) {
		t.Fatalf("missing point: %v; wrong type: %v; want dnp3.ErrInvalidOption", missing, wrong)
	}
	if !binaryState(t, db, 0) || binaryState(t, db, 1) {
		t.Fatal("the staged update was not committed alone")
	}
}
