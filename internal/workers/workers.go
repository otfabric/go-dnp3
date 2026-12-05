// SPDX-License-Identifier: MIT

// Package workers counts the goroutines of a client or a server that its
// Close waits for, within a bound.
package workers

import (
	"sync"
	"time"
)

// Group counts the goroutines a Close waits for. It is a sync.WaitGroup
// that Close can stop waiting for at a deadline, and that need not wait
// for the goroutine Close is called on.
type Group struct {
	mu   sync.Mutex
	n    int
	less chan struct{} // closed, and replaced, when n decreases
}

// Add adds d to the count.
func (w *Group) Add(d int) {
	w.mu.Lock()
	w.n += d
	if d < 0 && w.less != nil {
		close(w.less)
		w.less = nil
	}
	w.mu.Unlock()
}

// Done is Add(-1).
func (w *Group) Done() { w.Add(-1) }

// Go runs f in a goroutine that counts.
func (w *Group) Go(f func()) {
	w.Add(1)
	go func() {
		defer w.Done()
		f()
	}()
}

// Wait waits until no goroutine counts.
func (w *Group) Wait() { w.WaitUntil(0, nil) }

// WaitUntil waits until at most keep goroutines count, or until expired
// is closed, and returns how many count then beyond keep.
func (w *Group) WaitUntil(keep int, expired <-chan time.Time) int {
	for {
		w.mu.Lock()
		if w.n <= keep {
			w.mu.Unlock()
			return 0
		}
		if w.less == nil {
			w.less = make(chan struct{})
		}
		less := w.less
		w.mu.Unlock()
		select {
		case <-less:
		case <-expired:
			w.mu.Lock()
			n := w.n
			w.mu.Unlock()
			return max(n-keep, 0)
		}
	}
}
