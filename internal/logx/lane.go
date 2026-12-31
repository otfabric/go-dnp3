// SPDX-License-Identifier: MIT

package logx

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-dnp3/internal/appframe"
)

// LaneDepth is how many observations wait in a Lane at most; one beyond
// it is dropped and counted.
const LaneDepth = 1024

// Lane delivers observations, the calls of the application's logger and
// metrics, on a goroutine of its own, so that no goroutine of the protocol
// (a channel's reader, a session, an association, an accept or reconnect
// loop, a timer) runs the application's code for them or waits for it.
//
// What waits is bounded: at most LaneDepth observations, in the order they
// were made; one beyond is dropped and counted. The goroutine runs only
// while something waits. One that the application's code ends
// (runtime.Goexit) loses the observation in hand, and a new one delivers
// the rest. Close drains what waits within a bound; what is left then, and
// what is made after Close, is discarded and counted. A nil *Lane
// delivers at once, on the caller's goroutine.
type Lane struct {
	mu sync.Mutex
	// queue is a ring of the observations that wait: n of them from
	// head. It grows up to LaneDepth places and keeps them; the memory of
	// a lane is bounded however long it stays saturated.
	queue   []func()
	head, n int
	running bool // a goroutine of run is started or runs
	inApp   bool // it is inside an observation
	closed  bool
	idle    chan struct{} // closed when no goroutine runs

	delivered, dropped, discarded atomic.Uint64
	// shared counts the observations of AddShared that wait or run.
	shared    atomic.Int32
	abandoned atomic.Bool
	// read is when refresh was last asked for (UnixNano): Refresh.
	read atomic.Int64

	// refresh, when set, runs on the goroutine after each observation:
	// the logger's level is read there (Logger.DebugEnabled).
	refresh atomic.Pointer[func()]
}

// NewLane returns an empty Lane.
func NewLane() *Lane {
	l := &Lane{idle: make(chan struct{})}
	close(l.idle)
	return l
}

// refreshEvery is how often Refresh has the logger's level read again at
// most.
const refreshEvery = time.Second

// Refresh has the logger's level read again on the lane's goroutine, at
// most once per refreshEvery: a logger whose level changes while nothing
// is logged at the levels it writes is read again all the same.
func (l *Lane) Refresh() {
	if l == nil || l.refresh.Load() == nil {
		return
	}
	now := time.Now().UnixNano()
	last := l.read.Load()
	if now-last < int64(refreshEvery) || !l.read.CompareAndSwap(last, now) {
		return
	}
	l.add(nil)
}

// Add queues f, or drops and counts it when LaneDepth observations wait,
// or discards and counts it after Close.
func (l *Lane) Add(f func()) {
	if l == nil {
		f()
		return
	}
	l.add(f)
}

// SharedDepth is how many observations of AddShared wait in a Lane at
// most: the other LaneDepth-SharedDepth places stay for those of Add.
const SharedDepth = LaneDepth / 4

// AddShared is Add for an observation of a class that one peer can make
// at will, one per frame (framing and decode errors, late responses): at
// most SharedDepth of them wait at once, one beyond is dropped and
// counted, so that they cannot take the places of the others.
func (l *Lane) AddShared(f func()) {
	if l == nil {
		f()
		return
	}
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		l.discarded.Add(1)
		return
	}
	if l.shared.Add(1) > SharedDepth {
		l.shared.Add(-1)
		l.dropped.Add(1)
		return
	}
	if !l.add(func() {
		defer l.shared.Add(-1)
		f()
	}) {
		l.shared.Add(-1)
	}
}

// Discard counts n observations that were not made because Close
// discarded what they had been counted into (a batch of them).
func (l *Lane) Discard(n uint64) {
	if l != nil {
		l.discarded.Add(n)
	}
}

// TryAdd is Add, and reports whether f was queued: false when it was
// dropped or discarded (and counted). A nil *Lane runs f at once and
// reports true.
func (l *Lane) TryAdd(f func()) bool {
	if l == nil {
		f()
		return true
	}
	return l.add(f)
}

// add is Add; a nil f only has the level read (Refresh), and counts
// nowhere.
func (l *Lane) add(f func()) bool {
	l.mu.Lock()
	switch {
	case l.closed:
		l.mu.Unlock()
		if f != nil {
			l.discarded.Add(1)
		}
		return false
	case l.n >= LaneDepth:
		l.mu.Unlock()
		if f != nil {
			l.dropped.Add(1)
		}
		return false
	}
	if l.n == len(l.queue) {
		l.grow()
	}
	l.queue[(l.head+l.n)%len(l.queue)] = f
	l.n++
	start := !l.running
	if start {
		l.running = true
		l.idle = make(chan struct{})
	}
	l.mu.Unlock()
	if start {
		go l.run()
	}
	return true
}

// grow doubles the places of the ring, at most to LaneDepth, keeping the
// order of what waits. The caller holds mu, and the ring is full.
func (l *Lane) grow() {
	q := make([]func(), min(max(2*len(l.queue), 16), LaneDepth))
	n := copy(q, l.queue[l.head:])
	copy(q[n:], l.queue[:l.head])
	l.queue, l.head = q, 0
}

// next hands out the oldest observation, marking the goroutine as inside
// it, or ends the goroutine's run when nothing waits.
func (l *Lane) next() (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n == 0 {
		l.head = 0
		l.running = false
		close(l.idle)
		return nil, false
	}
	f := l.queue[l.head]
	l.queue[l.head] = nil
	l.head = (l.head + 1) % len(l.queue)
	l.n--
	l.inApp = true
	return f, true
}

func (l *Lane) done() {
	l.mu.Lock()
	l.inApp = false
	l.mu.Unlock()
}

// run delivers what waits until nothing does, under the frame that tells
// a Close from an observation (appframe.InObserve).
func (l *Lane) run() { appframe.Observe(l.deliver) }

func (l *Lane) deliver() {
	returned := false
	defer func() {
		if !returned {
			// The application's code ended the goroutine: the
			// observation in hand is lost, a new goroutine goes on.
			l.done()
			go l.run()
		}
	}()
	for {
		f, ok := l.next()
		if !ok {
			returned = true
			return
		}
		if f != nil {
			f()
		}
		if r := l.refresh.Load(); r != nil {
			(*r)()
		}
		l.done()
		if f != nil {
			l.delivered.Add(1)
		}
	}
}

// Close stops taking observations and waits at most d for those that
// wait to be delivered. It reports whether the goroutine was still inside
// the application's code when it returned: that goroutine is abandoned,
// ends when the code returns, and delivers nothing more (Left counts it
// until then). What was not delivered is discarded and counted.
//
// observing says that Close is called from an observation, of this lane
// or of another one (appframe.InObserve): Close then does not wait for the
// goroutine while it is inside an observation, as it may be its caller's,
// and reports it as abandoned.
func (l *Lane) Close(d time.Duration, observing bool) (abandoned bool) {
	if l == nil {
		return false
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return l.abandoned.Load()
	}
	skip := observing && l.running && l.inApp
	idle := l.idle
	l.mu.Unlock()
	if !skip {
		t := time.NewTimer(d)
		select {
		case <-idle:
		case <-t.C:
		}
		t.Stop()
	}
	l.mu.Lock()
	l.closed = true
	left := 0
	for i := range l.n {
		j := (l.head + i) % len(l.queue)
		if l.queue[j] != nil {
			left++
		}
		l.queue[j] = nil
	}
	l.head, l.n = 0, 0
	inApp := l.running && l.inApp
	idle = l.idle
	l.mu.Unlock()
	l.discarded.Add(uint64(left))
	if inApp {
		l.abandoned.Store(true)
		return true
	}
	// Between two observations: nothing more is handed out, and the
	// goroutine ends at once.
	<-idle
	return false
}

// Left reports whether the goroutine Close abandoned (it returned true)
// still runs: it is inside the application's code.
func (l *Lane) Left() bool {
	if l == nil || !l.abandoned.Load() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

// Settle waits until no observation waits or is being delivered: for
// tests, and for a caller that must see the observations it made.
func (l *Lane) Settle() {
	if l == nil {
		return
	}
	for {
		l.mu.Lock()
		idle, running := l.idle, l.running
		l.mu.Unlock()
		if !running {
			return
		}
		<-idle
	}
}

// LaneStats is what a Lane counts.
type LaneStats struct {
	Delivered, Dropped, Discarded uint64
	Abandoned                     bool
}

// Stats returns the counts.
func (l *Lane) Stats() LaneStats {
	if l == nil {
		return LaneStats{}
	}
	return LaneStats{
		Delivered: l.delivered.Load(),
		Dropped:   l.dropped.Load(),
		Discarded: l.discarded.Load(),
		Abandoned: l.abandoned.Load(),
	}
}
