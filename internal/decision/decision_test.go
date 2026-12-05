// SPDX-License-Identifier: MIT

package decision

import (
	"errors"
	"runtime"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/appframe"
)

func goStart(f func()) bool { go f(); return true }

// TestDecide: a call that returns within the bound is read; one that ends
// its goroutine is reported; one that does not return within the bound,
// or before stop, is abandoned, fails with its error and is counted late
// when it returns; one that is not started fails with ErrStopped; a call
// that returns as the wait ends is read.
func TestDecide(t *testing.T) {
	h := New("hook", 20*time.Millisecond)
	var inServe bool
	c, err := h.Decide(goStart, nil, func() { inServe = appframe.InServe() })
	if err != nil || c.Exited() || !inServe {
		t.Fatalf("returned: %v, exited %v, under Serve %v", err, c.Exited(), inServe)
	}
	if c, err = h.Decide(goStart, nil, runtime.Goexit); err != nil || !c.Exited() {
		t.Fatalf("Goexit: %v, exited %v", err, c.Exited())
	}
	release := make(chan struct{})
	c, err = h.Decide(goStart, nil, func() { <-release })
	var de *dnp3.DecisionError
	if !errors.Is(err, dnp3.ErrDecisionTimedOut) || !errors.As(err, &de) || de.NotCalled || de.Timeout != h.Bound() || de.Hook != h.Name() {
		t.Fatalf("at the bound: %v", err)
	}
	var p Pending
	p.Add(c)
	p.Add(nil)
	if !p.Runs(h) || p.Runs(New("other", time.Second)) {
		t.Fatal("Pending: the abandoned call of h not found, or found for another hook")
	}
	if st := h.Stats(); st != (dnp3.DecisionStats{Running: 1, Abandoned: 1, AbandonedTotal: 1}) {
		t.Fatalf("Stats %+v while the abandoned call runs", st)
	}
	close(release)
	<-c.Done()
	if p.Runs(h) || len(p.calls) != 0 {
		t.Fatal("Pending keeps a call that returned")
	}
	if st := h.Stats(); st != (dnp3.DecisionStats{AbandonedTotal: 1, Late: 1}) {
		t.Fatalf("Stats %+v after it returned", st)
	}
	stop, slow := make(chan struct{}), make(chan struct{})
	close(stop)
	c, err = New("slow", time.Hour).Decide(goStart, stop, func() { <-slow })
	if !errors.Is(err, ErrStopped) || c == nil {
		t.Fatalf("stopped: %v", err)
	}
	close(slow)
	if c, err = h.Decide(func(func()) bool { return false }, nil, func() {}); !errors.Is(err, ErrStopped) || c != nil {
		t.Fatalf("not started: %v, %v", c, err)
	}
	if err := h.NotCalled(); !errors.As(err, &de) || !de.NotCalled || h.Stats().NotCalled != 1 {
		t.Fatalf("NotCalled: %v, %+v", err, h.Stats())
	}
	// It returns as the wait ends: read, not abandoned.
	late := make(chan struct{})
	h.afterWait = func() {
		close(late)
		for h.running.Load() != 0 {
			runtime.Gosched()
		}
	}
	c, err = h.Decide(goStart, nil, func() { <-late })
	if err != nil || c.Exited() {
		t.Fatalf("returned as the wait ended: %v", err)
	}
	if st := h.Stats(); st.AbandonedTotal != 1 || st.Late != 1 {
		t.Fatalf("Stats %+v: the call that returned as the wait ended was counted", st)
	}
}

// TestDecisionErrorText: the messages say what happened.
func TestDecisionErrorText(t *testing.T) {
	if got := (&dnp3.DecisionError{Hook: "Authorizer", Timeout: time.Second}).Error(); got != "dnp3: Authorizer did not return within 1s" {
		t.Errorf("timed out: %q", got)
	}
	if got := (&dnp3.DecisionError{Hook: "Authorizer", Timeout: time.Second, NotCalled: true}).Error(); got != "dnp3: Authorizer was not called: a call of it that did not return within 1s still runs" {
		t.Errorf("not called: %q", got)
	}
}
