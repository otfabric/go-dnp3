// SPDX-License-Identifier: MIT

package logx

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLaneDeliversInOrder: observations are delivered one at a time, in
// the order they were made, on a goroutine other than the caller's.
func TestLaneDeliversInOrder(t *testing.T) {
	l := NewLane()
	caller := GoID()
	var mu sync.Mutex
	var got []int
	for i := range 100 {
		l.Add(func() {
			if GoID() == caller {
				t.Error("observation delivered on the caller's goroutine")
			}
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
		})
	}
	if l.Close(5 * time.Second) {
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
	if !l.Close(10 * time.Millisecond) {
		t.Fatal("Close did not report the goroutine in the application's code as abandoned")
	}
	if l.Close(time.Second) != true {
		t.Fatal("a second Close does not report the abandonment")
	}
	l.Add(func() { t.Error("observation after Close delivered") })
	close(release)
	st := l.Stats()
	if st.Discarded != LaneDepth+1 || !st.Abandoned {
		t.Fatalf("Stats %+v, want %d discarded and abandoned", st, LaneDepth+1)
	}
}

// TestLaneCloseFromObservation: Close called from an observation does
// not wait for its own goroutine, and discards what waits.
func TestLaneCloseFromObservation(t *testing.T) {
	l := NewLane()
	done := make(chan bool, 1)
	l.Add(func() {
		if !l.Runs(GoID()) {
			t.Error("Runs is false on the lane's goroutine")
		}
		done <- l.Close(time.Hour)
	})
	l.Add(func() {})
	select {
	case abandoned := <-done:
		if abandoned {
			t.Error("Close from an observation reports its own goroutine as abandoned")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close from an observation waited for its own goroutine")
	}
	if l.Runs(GoID()) {
		t.Error("Runs is true on another goroutine")
	}
}

// TestLaneGoexit (C10): an observation that ends the goroutine loses
// itself only; a new goroutine delivers the rest.
func TestLaneGoexit(t *testing.T) {
	l := NewLane()
	var n atomic.Int32
	l.Add(runtime.Goexit)
	l.Add(func() { n.Add(1) })
	if l.Close(5 * time.Second) {
		t.Fatal("abandoned")
	}
	if n.Load() != 1 {
		t.Fatal("the observation after the one that ended the goroutine was not delivered")
	}
}

// TestLaneNil: a nil Lane delivers at once, on the caller's goroutine.
func TestLaneNil(t *testing.T) {
	var l *Lane
	ran := false
	l.Add(func() { ran = true })
	if !ran || l.Close(0) || l.Stats() != (LaneStats{}) || l.Runs(GoID()) {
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
	lane.Close(time.Second)
	lane.Refresh() // after Close: nothing
}
