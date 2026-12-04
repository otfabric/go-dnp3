// SPDX-License-Identifier: MIT

package logx

import "sync"

// Entry is what waits of one kind of log entry in a Queue: how many times
// it happened since its last entry, and the details of the latest.
type Entry struct {
	Count  int
	Remote string
	Limit  int
	Err    error
	Fail   *Failure
}

// QueueConfig configures a Queue.
type QueueConfig struct {
	// Kinds is the number of kinds of log entry, numbered from 0.
	Kinds int
	// Depth is the number of events that wait at most; an event beyond it
	// is dropped and counted.
	Depth int
	// Spawn runs f on a goroutine its owner waits for, or reports false,
	// without running it, once the owner is closed.
	Spawn func(f func()) bool
	// Write writes the entry of kind for e.
	Write func(kind int, e Entry)
	// Dropped reports n events dropped since the last report of them.
	Dropped func(n int)
}

// Queue carries what a loop that must not wait for the application, such
// as an accept loop, reports to the application's code: log entries and
// events, written and delivered by a goroutine of their own. Reporting
// never calls the application's code and never waits for it.
//
// What waits is bounded. Log entries of one kind are combined: the next
// entry carries the details of the latest and Count, the occurrences since
// the last entry of its kind. Events, which a receiver may need one by
// one, wait in order, at most Depth besides the one being delivered; one
// beyond is dropped and counted, and the count is reported (Dropped) after
// the events that were kept. Each round writes the entries that wait, then
// delivers the oldest event.
//
// The goroutine runs only while something waits (Spawn starts it). One
// that the application's code ends (runtime.Goexit) loses what it had in
// hand; what was reported since is written by a new one. When Spawn
// refuses, the owner is closed: what waits is discarded.
type Queue struct {
	cfg     QueueConfig
	mu      sync.Mutex
	entries []Entry
	events  []func()
	dropped int
	// running is set while the goroutine of run is started or runs (one at
	// most).
	running bool
}

// NewQueue returns a Queue for cfg.
func NewQueue(cfg QueueConfig) *Queue {
	return &Queue{cfg: cfg, entries: make([]Entry, cfg.Kinds)}
}

// Report records an occurrence of the log entry of kind, with the details
// of latest (its Count is ignored).
func (q *Queue) Report(kind int, latest Entry) {
	q.mu.Lock()
	latest.Count = q.entries[kind].Count + 1
	q.entries[kind] = latest
	q.start()
}

// Event queues f, the delivery of an event, or drops and counts it when
// Depth events wait.
func (q *Queue) Event(f func()) {
	q.mu.Lock()
	if len(q.events) >= q.cfg.Depth {
		q.dropped++
	} else {
		q.events = append(q.events, f)
	}
	q.start()
}

// start starts the goroutine unless it runs; q.mu is held, and released.
func (q *Queue) start() {
	start := !q.running
	q.running = true
	q.mu.Unlock()
	if start && !q.cfg.Spawn(q.run) {
		q.discard()
	}
}

// discard drops what waits: the owner is closed.
func (q *Queue) discard() {
	q.mu.Lock()
	clear(q.entries)
	q.events, q.dropped, q.running = nil, 0, false
	q.mu.Unlock()
}

// run writes and delivers what waits until nothing does. Each round
// writes the entries that wait and delivers the oldest event; the count of
// dropped events is reported once the events kept before it are
// delivered.
func (q *Queue) run() {
	returned := false
	defer func() {
		if !returned && !q.cfg.Spawn(q.run) {
			q.discard()
		}
	}()
	batch := make([]Entry, len(q.entries))
	for {
		q.mu.Lock()
		copy(batch, q.entries)
		clear(q.entries)
		var event func()
		if len(q.events) > 0 {
			event = q.events[0]
			q.events[0] = nil
			q.events = q.events[1:]
		}
		dropped := 0
		if len(q.events) == 0 {
			dropped, q.dropped = q.dropped, 0
		}
		empty := event == nil && dropped == 0
		for _, e := range batch {
			empty = empty && e.Count == 0
		}
		if empty {
			q.events = nil
			q.running = false
		}
		q.mu.Unlock()
		if empty {
			returned = true
			return
		}
		for kind, e := range batch {
			if e.Count > 0 {
				q.cfg.Write(kind, e)
			}
		}
		if event != nil {
			event()
		}
		if dropped > 0 {
			q.cfg.Dropped(dropped)
		}
	}
}
