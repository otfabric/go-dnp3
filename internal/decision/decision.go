// SPDX-License-Identifier: MIT

// Package decision runs the application's decision hooks (an outstation's
// Authorizer and SecureAuth.Classify, a client's dual end point allow)
// with a bound of the library's: each call runs on a goroutine of its own,
// and the caller waits for it at most that bound. A call that has not
// returned by then is abandoned and counted, and fails closed; its
// decision is discarded and counted when it returns.
package decision

import (
	"errors"
	"sync/atomic"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/appframe"
)

// ErrStopped is the outcome of a call the caller stopped waiting for
// because its stop channel was closed (the server or client closed), or
// that was not started because the caller's goroutines are closed.
var ErrStopped = errors.New("decision: stopped")

// Hook is one decision hook of the application, with its bound and counts.
type Hook struct {
	name  string
	bound time.Duration

	running, abandoned   atomic.Int64
	abandonedTotal, late atomic.Uint64
	notCalled            atomic.Uint64

	// afterWait, when set (in tests), runs once the wait has ended without
	// the call, before the call is abandoned.
	afterWait func()
}

// New returns the Hook name, bounded by bound.
func New(name string, bound time.Duration) *Hook { return &Hook{name: name, bound: bound} }

// Name returns the hook's name.
func (h *Hook) Name() string { return h.name }

// Bound returns the hook's bound.
func (h *Hook) Bound() time.Duration { return h.bound }

// Stats returns the counts.
func (h *Hook) Stats() dnp3.DecisionStats {
	return dnp3.DecisionStats{
		Running:        int(h.running.Load()),
		Abandoned:      int(h.abandoned.Load()),
		AbandonedTotal: h.abandonedTotal.Load(),
		Late:           h.late.Load(),
		NotCalled:      h.notCalled.Load(),
	}
}

// NotCalled counts a decision made without calling the hook, and returns
// its error.
func (h *Hook) NotCalled() error {
	h.notCalled.Add(1)
	return &dnp3.DecisionError{Hook: h.name, Timeout: h.bound, NotCalled: true}
}

// The states of a Call.
const (
	waiting int32 = iota
	returned
	abandoned
)

// Call is one call of a hook. Done is closed when it has returned or ended
// its goroutine.
type Call struct {
	h      *Hook
	state  atomic.Int32
	done   chan struct{}
	exited bool
}

// Done is closed when the call has returned, or ended its goroutine.
func (c *Call) Done() <-chan struct{} { return c.done }

// Exited reports whether the call ended its goroutine (runtime.Goexit)
// instead of returning; read it after Done.
func (c *Call) Exited() bool { return c.exited }

// Running reports whether the call has not returned yet.
func (c *Call) Running() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// Decide runs fn, which calls the hook through the library's guard and
// keeps its decision, on a goroutine that start starts (under
// appframe.Serve: a Close called from the hook does not wait for it), and
// waits for it at most the hook's bound, or until stop is closed. It
// returns the call, and:
//   - nil once fn returned or ended its goroutine (Call.Exited);
//   - a *dnp3.DecisionError (ErrDecisionTimedOut) at the bound;
//   - ErrStopped when stop was closed first, or when start refused to
//     start the goroutine (a nil call).
//
// With a non-nil error fn's decision is not to be read: the call is
// abandoned, counted, and its decision discarded when it returns (Late).
// The caller may wait for Call.Done to hold its capacity until then.
func (h *Hook) Decide(start func(func()) bool, stop <-chan struct{}, fn func()) (*Call, error) {
	c := &Call{h: h, done: make(chan struct{})}
	h.running.Add(1)
	if !start(func() { appframe.Serve(func() { c.run(fn) }) }) {
		h.running.Add(-1)
		return nil, ErrStopped
	}
	t := time.NewTimer(h.bound)
	defer t.Stop()
	var err error
	select {
	case <-c.done:
		return c, nil
	case <-t.C:
		err = &dnp3.DecisionError{Hook: h.name, Timeout: h.bound}
	case <-stop:
		err = ErrStopped
	}
	if h.afterWait != nil {
		h.afterWait()
	}
	if !c.state.CompareAndSwap(waiting, abandoned) {
		// It returned as the wait ended.
		<-c.done
		return c, nil
	}
	h.abandoned.Add(1)
	h.abandonedTotal.Add(1)
	return c, err
}

func (c *Call) run(fn func()) {
	ok := false
	defer func() {
		c.exited = !ok
		if !c.state.CompareAndSwap(waiting, returned) {
			// Abandoned: its decision is discarded.
			c.h.abandoned.Add(-1)
			c.h.late.Add(1)
		}
		c.h.running.Add(-1)
		close(c.done)
	}()
	fn()
	ok = true
}

// Pending keeps the calls of hooks that were abandoned and still run, for
// a caller that refuses further decisions of a hook while one does. It is
// owned by one goroutine (an association's).
type Pending struct {
	calls []*Call
}

// Add keeps c, an abandoned call; a nil c is not kept.
func (p *Pending) Add(c *Call) {
	if c != nil {
		p.calls = append(p.calls, c)
	}
}

// Runs reports whether an abandoned call of h still runs, and forgets the
// calls that have returned.
func (p *Pending) Runs(h *Hook) bool {
	kept := p.calls[:0]
	runs := false
	for _, c := range p.calls {
		if c.Running() {
			kept = append(kept, c)
			runs = runs || c.h == h
		}
	}
	clear(p.calls[len(kept):])
	p.calls = kept
	return runs
}
