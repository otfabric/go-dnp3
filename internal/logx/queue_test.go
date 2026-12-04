// SPDX-License-Identifier: MIT

package logx

import (
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
)

// queueRig is a Queue whose goroutines a WaitGroup counts, recording what
// it writes and delivers.
type queueRig struct {
	q       *Queue
	wg      sync.WaitGroup
	refuse  bool
	mu      sync.Mutex
	writes  []Entry
	kinds   []int
	events  []int
	dropped int
	// gate, when not nil, holds each write until it is closed.
	gate chan struct{}
	// exits ends the goroutine of that many writes (runtime.Goexit).
	exits int
}

func newQueueRig(depth int) *queueRig {
	r := &queueRig{}
	r.q = NewQueue(QueueConfig{
		Kinds: 2,
		Depth: depth,
		Spawn: func(f func()) bool {
			r.mu.Lock()
			refuse := r.refuse
			r.mu.Unlock()
			if refuse {
				return false
			}
			r.wg.Go(f)
			return true
		},
		Write: func(kind int, e Entry) {
			if r.gate != nil {
				<-r.gate
			}
			r.mu.Lock()
			if r.exits > 0 {
				r.exits--
				r.mu.Unlock()
				runtime.Goexit()
			}
			r.kinds = append(r.kinds, kind)
			r.writes = append(r.writes, e)
			r.mu.Unlock()
		},
		Dropped: func(n int) {
			r.mu.Lock()
			r.dropped += n
			r.mu.Unlock()
		},
	})
	return r
}

func (r *queueRig) event(i int) {
	r.q.Event(func() {
		r.mu.Lock()
		r.events = append(r.events, i)
		r.mu.Unlock()
	})
}

// TestQueueCombinesEntriesAndKeepsEventsInOrder: while a write waits, the
// entries of one kind are combined into one with the latest details and
// the count; the events are delivered in order, at most Depth waiting, and
// those beyond are counted.
func TestQueueCombinesEntriesAndKeepsEventsInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newQueueRig(3)
		r.gate = make(chan struct{})
		r.q.Report(0, Entry{Remote: "a"}) // in hand while the others wait
		synctest.Wait()
		r.q.Report(0, Entry{Remote: "b"})
		r.q.Report(0, Entry{Remote: "c"})
		r.q.Report(1, Entry{Limit: 7})
		for i := range 5 {
			r.event(i)
		}
		close(r.gate)
		r.wg.Wait()
		want := []Entry{{Count: 1, Remote: "a"}, {Count: 2, Remote: "c"}, {Count: 1, Limit: 7}}
		if len(r.writes) != len(want) {
			t.Fatalf("writes %+v, want %+v", r.writes, want)
		}
		for i, w := range want {
			if r.writes[i] != w {
				t.Errorf("write %d: %+v, want %+v", i, r.writes[i], w)
			}
		}
		if len(r.events) != 3 || r.events[0] != 0 || r.events[1] != 1 || r.events[2] != 2 {
			t.Errorf("events %v, want [0 1 2]", r.events)
		}
		if r.dropped != 2 {
			t.Errorf("dropped %d, want 2", r.dropped)
		}
	})
}

// TestQueueAfterItsOwnerClosed: when Spawn refuses, what waits is dropped,
// and a later report is tried again.
func TestQueueAfterItsOwnerClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newQueueRig(1)
		r.mu.Lock()
		r.refuse = true
		r.mu.Unlock()
		r.q.Report(0, Entry{Remote: "a"})
		r.event(1)
		r.mu.Lock()
		r.refuse = false
		r.mu.Unlock()
		r.q.Report(1, Entry{Limit: 1})
		r.wg.Wait()
		if len(r.writes) != 1 || r.writes[0] != (Entry{Count: 1, Limit: 1}) || len(r.events) != 0 {
			t.Errorf("writes %+v, events %v: want only the report after Spawn took it", r.writes, r.events)
		}
	})
}

// TestQueueAfterAWriteEndsItsGoroutine: a write that ends the goroutine
// loses what was in hand; what was reported since is written by another
// goroutine. When Spawn then refuses, the rest is dropped.
func TestQueueAfterAWriteEndsItsGoroutine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newQueueRig(1)
		r.gate = make(chan struct{})
		r.exits = 1
		r.q.Report(0, Entry{Remote: "lost"})
		synctest.Wait()
		r.q.Report(1, Entry{Limit: 2})
		close(r.gate)
		r.wg.Wait()
		if len(r.writes) != 1 || r.writes[0] != (Entry{Count: 1, Limit: 2}) {
			t.Errorf("writes %+v, want the entry reported after the lost one", r.writes)
		}

		r.gate = make(chan struct{})
		r.exits = 1
		r.q.Report(0, Entry{Remote: "lost"})
		synctest.Wait()
		r.q.Report(1, Entry{Limit: 3})
		r.mu.Lock()
		r.refuse = true
		r.mu.Unlock()
		close(r.gate)
		r.wg.Wait()
		if len(r.writes) != 1 {
			t.Errorf("writes %+v: the owner closed, nothing more is written", r.writes)
		}
	})
}
