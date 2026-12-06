// SPDX-License-Identifier: MIT

// Package workers counts the goroutines of a client or a server that its
// Close waits for, within a bound.
package workers

import (
	"context"
	"sync"
	"time"
)

// Group counts the goroutines a Close waits for. It is a sync.WaitGroup
// that Close can stop waiting for at a deadline, and that need not wait
// for the goroutine Close is called on. After WaitUntil, it goes on
// counting the goroutines it returned without until they end (Left).
type Group struct {
	mu sync.Mutex
	n  int
	// inApp counts the goroutines inside the application's code (App).
	inApp   int
	less    chan struct{} // closed, and replaced, when n decreases or inApp increases
	stopped bool          // WaitUntil returned
}

// Add adds d to the count.
func (w *Group) Add(d int) {
	w.mu.Lock()
	w.n += d
	if d < 0 {
		w.signal()
	}
	w.mu.Unlock()
}

// signal wakes the waits; w.mu is held.
func (w *Group) signal() {
	if w.less != nil {
		close(w.less)
		w.less = nil
	}
}

// App runs f, the application's code, on a goroutine of the group,
// counted as inside it: WaitUntil with keep does not wait for it when it
// is the last one (or one of the last keep).
func (w *Group) App(f func()) {
	w.Enter()
	defer w.Leave()
	f()
}

// Enter counts the calling goroutine of the group as inside the
// application's code until Leave (App).
func (w *Group) Enter() {
	w.mu.Lock()
	w.inApp++
	w.signal()
	w.mu.Unlock()
}

// Leave ends what Enter began.
func (w *Group) Leave() {
	w.mu.Lock()
	w.inApp--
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
func (w *Group) Wait() { w.wait(0, nil) }

// WaitUntil waits until no goroutine counts, until at most keep count and
// each of them is inside the application's code (App), or until expired
// is closed. It returns how many count then: the goroutines its caller
// returns without, which Left counts from then on until they end.
func (w *Group) WaitUntil(keep int, expired <-chan time.Time) int {
	n := w.wait(keep, expired)
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
	return n
}

func (w *Group) wait(keep int, expired <-chan time.Time) int {
	for {
		w.mu.Lock()
		n := w.n
		if n == 0 || (n <= keep && w.inApp >= n) {
			w.mu.Unlock()
			return n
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
			n = w.n
			w.mu.Unlock()
			return n
		}
	}
}

// Left returns how many goroutines count after WaitUntil returned: those
// it returned without that have not ended yet. It is zero before
// WaitUntil.
func (w *Group) Left() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopped {
		return 0
	}
	return w.n
}

// Detached counts goroutines that run the application's code that the
// library can neither end nor usefully wait for (an Accept on the
// application's listener): Close counts those running as abandoned at
// once, without waiting (Close), and one that starts after Close as it
// starts.
type Detached struct {
	mu        sync.Mutex
	n         int
	closed    bool
	abandoned func(int)
	// done is closed by Close.
	done chan struct{}
}

// NewDetached returns a Detached that reports the goroutines it abandons
// to abandoned.
func NewDetached(abandoned func(int)) *Detached {
	return &Detached{abandoned: abandoned, done: make(chan struct{})}
}

// Closed returns a channel that Close closes: a goroutine it counts that
// holds something for the client, such as an accepted connection, lets go
// of it there. Nil (never ready) for a nil Detached.
func (d *Detached) Closed() <-chan struct{} {
	if d == nil {
		return nil
	}
	return d.done
}

// Start counts a goroutine that starts; Done counts it out.
func (d *Detached) Start() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.n++
	late := d.closed
	d.mu.Unlock()
	if late {
		d.abandoned(1)
	}
}

// Done counts out a goroutine that Start counted.
func (d *Detached) Done() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.n--
	d.mu.Unlock()
}

// Close reports the goroutines running as abandoned, and every one that
// starts later as it starts.
func (d *Detached) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	n := d.n
	close(d.done)
	d.mu.Unlock()
	if n > 0 {
		d.abandoned(n)
	}
}

// Left returns how many goroutines run after Close: those it reported as
// abandoned that have not ended yet. It is zero before Close.
func (d *Detached) Left() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		return 0
	}
	return d.n
}

type detachedKey struct{}

// NewContext returns ctx carrying d: an opener of the application's
// streams that the library provides (client.Accept) counts its goroutines
// there.
func NewContext(ctx context.Context, d *Detached) context.Context {
	return context.WithValue(ctx, detachedKey{}, d)
}

// FromContext returns the Detached of ctx, or nil.
func FromContext(ctx context.Context) *Detached {
	d, _ := ctx.Value(detachedKey{}).(*Detached)
	return d
}
