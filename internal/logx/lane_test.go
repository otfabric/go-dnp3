// SPDX-License-Identifier: MIT

package logx

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/internal/appframe"
)

// TestLaneDeliversInOrder: observations are delivered one at a time, in
// the order they were made, on a goroutine other than the caller's.
func TestLaneDeliversInOrder(t *testing.T) {
	l := NewLane()
	var mu sync.Mutex
	var got []int
	for i := range 100 {
		l.Add(func() {
			if !appframe.InObserve() {
				t.Error("observation not delivered on the lane's goroutine")
			}
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
		})
	}
	if l.Close(5*time.Second, false) {
		t.Fatal("Close abandoned the lane")
	}
	for i, v := range got {
		if v != i {
			t.Fatalf("observation %d delivered as %d", v, i)
		}
	}
	if st := l.Stats(); st.Delivered != 100 || st.Dropped != 0 || st.Discarded != 0 || st.Abandoned {
		t.Fatalf("Stats %+v", st)
	}
}

// TestLaneBounded (C6, C11): while an observation blocks, at most
// LaneDepth wait; one beyond is dropped and counted, and Add never waits.
// Close returns at its deadline, abandons the blocked goroutine, and
// counts what waited as discarded and what came after as discarded too.
func TestLaneBounded(t *testing.T) {
	l := NewLane()
	entered, release := make(chan struct{}), make(chan struct{})
	l.Add(func() { close(entered); <-release })
	<-entered
	start := time.Now()
	for range LaneDepth + 10 {
		l.Add(func() {})
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Add waited %v", d)
	}
	if st := l.Stats(); st.Dropped != 10 {
		t.Fatalf("dropped %d, want 10", st.Dropped)
	}
	if !l.Close(10*time.Millisecond, false) {
		t.Fatal("Close did not report the goroutine in the application's code as abandoned")
	}
	if l.Close(time.Second, false) != true {
		t.Fatal("a second Close does not report the abandonment")
	}
	l.Add(func() { t.Error("observation after Close delivered") })
	close(release)
	st := l.Stats()
	if st.Discarded != LaneDepth+1 || !st.Abandoned {
		t.Fatalf("Stats %+v, want %d discarded and abandoned", st, LaneDepth+1)
	}
}

// TestLaneCloseFromObservation (C4): Close called from an observation
// does not wait for its own goroutine, reports it as abandoned, and
// discards what waits; Left reports it until the observation returns.
// Called from an observation of another lane, it treats one of this
// lane's in progress the same way: it may be its caller's.
func TestLaneCloseFromObservation(t *testing.T) {
	l := NewLane()
	done := make(chan bool, 1)
	release := make(chan struct{})
	l.Add(func() {
		done <- l.Close(time.Hour, appframe.InObserve())
		<-release
	})
	l.Add(func() {})
	select {
	case abandoned := <-done:
		if !abandoned || !l.Left() {
			t.Errorf("Close from an observation: abandoned %v, Left %v; want true, true", abandoned, l.Left())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close from an observation waited for its own goroutine")
	}
	close(release)
	l.Settle()
	if l.Left() || l.Stats().Discarded != 1 {
		t.Errorf("after the observation returned: Left %v, %+v; want false, 1 discarded", l.Left(), l.Stats())
	}

	// From an observation of another lane: one inside an observation may
	// be the caller's, so it is reported as abandoned all the same.
	other, mine := NewLane(), NewLane()
	entered, rel := make(chan struct{}), make(chan struct{})
	mine.Add(func() { close(entered); <-rel })
	<-entered
	closed := make(chan bool, 1)
	other.Add(func() { closed <- mine.Close(time.Hour, appframe.InObserve()) })
	select {
	case abandoned := <-closed:
		if !abandoned || !mine.Left() {
			t.Errorf("Close from another lane's observation: abandoned %v, Left %v; want true, true", abandoned, mine.Left())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close from another lane's observation waited for an observation")
	}
	close(rel)
	mine.Settle()
	other.Close(5*time.Second, false)
}

// TestLaneGoexit (C10): an observation that ends the goroutine loses
// itself only; a new goroutine delivers the rest.
func TestLaneGoexit(t *testing.T) {
	l := NewLane()
	var n atomic.Int32
	l.Add(runtime.Goexit)
	l.Add(func() { n.Add(1) })
	if l.Close(5*time.Second, false) {
		t.Fatal("abandoned")
	}
	if n.Load() != 1 {
		t.Fatal("the observation after the one that ended the goroutine was not delivered")
	}
}

// TestLaneNil: a nil Lane delivers at once, on the caller's goroutine.
func TestLaneNil(t *testing.T) {
	var l *Lane
	ran, tried := false, false
	l.Add(func() { ran = true })
	queued := l.TryAdd(func() { tried = true })
	if !ran || !tried || !queued || l.Close(0, false) || l.Stats() != (LaneStats{}) || l.Left() {
		t.Fatal("nil Lane")
	}
	l.Settle()
	l.Refresh()
}

type levelLogger struct{ debug atomic.Bool }

func (*levelLogger) Debugf(string, ...any) {}
func (*levelLogger) Infof(string, ...any)  {}
func (*levelLogger) Warnf(string, ...any)  {}
func (*levelLogger) Errorf(string, ...any) {}

func (l *levelLogger) DebugEnabled() bool { return l.debug.Load() }

// TestLaneRefreshesLevel: the logger's level is read on the lane's
// goroutine, after each observation and at most once a second when asked.
func TestLaneRefreshesLevel(t *testing.T) {
	base := &levelLogger{}
	lane := NewLane()
	log := New(base, "test").On(lane)
	if log.DebugEnabled() {
		t.Fatal("debug enabled")
	}
	base.debug.Store(true)
	lane.read.Store(0) // the last read long ago
	deadline := time.Now().Add(5 * time.Second)
	for !log.DebugEnabled() {
		if time.Now().After(deadline) {
			t.Fatal("level not read again")
		}
		time.Sleep(time.Millisecond)
	}
	if st := lane.Stats(); st.Delivered != 0 {
		t.Fatalf("a read of the level counted as an observation: %+v", st)
	}
	lane.Close(time.Second, false)
	lane.Refresh() // after Close: nothing
}

// TestAddSharedAfterClose: an observation of AddShared after Close is
// discarded and counted as discarded, whatever the shared observations
// Close discarded.
func TestAddSharedAfterClose(t *testing.T) {
	l := NewLane()
	block := make(chan struct{})
	in := make(chan struct{})
	l.Add(func() { close(in); <-block })
	<-in
	for range SharedDepth {
		l.AddShared(func() {})
	}
	l.Close(10*time.Millisecond, false) // abandons the goroutine; discards SharedDepth
	before := l.Stats()
	l.AddShared(func() {})
	after := l.Stats()
	if after.Discarded != before.Discarded+1 || after.Dropped != before.Dropped {
		t.Errorf("AddShared after Close: before %+v after %+v, want one more discarded", before, after)
	}
	close(block)
}

// TestAddSharedQueueFull: an AddShared that finds the queue full while
// its share has room is dropped and counted once, and gives its place in
// the share back.
func TestAddSharedQueueFull(t *testing.T) {
	l := NewLane()
	block, in := make(chan struct{}), make(chan struct{})
	l.Add(func() { close(in); <-block })
	<-in
	for range LaneDepth {
		l.Add(func() {})
	}
	before := l.Stats()
	l.AddShared(func() { t.Error("observation of a full queue delivered") })
	after := l.Stats()
	if after.Dropped != before.Dropped+1 || l.shared.Load() != 0 {
		t.Fatalf("Stats %+v after %+v, shared %d; want one more drop and no place held", after, before, l.shared.Load())
	}
	close(block)
	l.Settle()
}
