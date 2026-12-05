// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
)

// TestAuthorizerBoundedByDecisionTimeout (C11): an Authorizer that does
// not return within WithDecisionTimeout refuses its request with an error
// that matches dnp3.ErrDecisionTimedOut; while that call runs, the
// master's next request is refused without calling it; the allow it
// returns late is discarded and counted; then the Authorizer decides
// again. Before v1.24.0 the request waited for the Authorizer without a
// bound of the library's.
func TestAuthorizerBoundedByDecisionTimeout(t *testing.T) {
	const bound = 100 * time.Millisecond
	h := &spyHandler{}
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var relOnce sync.Once
	defer relOnce.Do(func() { close(release) })
	var hasDeadline atomic.Bool
	var events []SecurityEvent
	var mu sync.Mutex
	m := newMaster(t, WithHandler(h), WithDecisionTimeout(bound),
		WithSecurityEvents(func(e SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }),
		WithAuthorizer(func(ctx context.Context, _ Request) error {
			if calls.Add(1) == 1 {
				_, ok := ctx.Deadline()
				hasDeadline.Store(ok)
				close(entered)
				<-release // ignores ctx, then allows: too late
			}
			return nil
		}))
	crob := app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
	status := func(f *app.Fragment) app.CommandStatus { return f.Headers[0].Objects[0].Value.(app.CROB).Status }
	start := time.Now()
	m.send(req(1, app.FuncDirectOperate, crob))
	if r := m.recvFunc(app.FuncResponse); status(r) != app.StatusNotAuthorized || time.Since(start) < bound {
		t.Fatalf("request 1 answered after %v with %s, want NOT_AUTHORIZED after the bound %v", time.Since(start), r, bound)
	}
	<-entered
	if !hasDeadline.Load() {
		t.Error("the Authorizer's ctx has no deadline")
	}
	m.send(req(2, app.FuncDirectOperate, crob))
	if r := m.recvFunc(app.FuncResponse); status(r) != app.StatusNotAuthorized {
		t.Fatalf("request 2 while the late call runs: %s, want NOT_AUTHORIZED", r)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("Authorizer called %d times while its late call runs, want 1", n)
	}
	if st := m.srv.DecisionStats().Authorizer; st != (dnp3.DecisionStats{Running: 1, Abandoned: 1, AbandonedTotal: 1, NotCalled: 1}) {
		t.Errorf("DecisionStats %+v while the late call runs", st)
	}
	relOnce.Do(func() { close(release) })
	deadline := time.Now().Add(5 * time.Second)
	for m.srv.DecisionStats().Authorizer.Running != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if st := m.srv.DecisionStats().Authorizer; st != (dnp3.DecisionStats{AbandonedTotal: 1, Late: 1, NotCalled: 1}) {
		t.Errorf("DecisionStats %+v after the late call returned", st)
	}
	m.send(req(3, app.FuncDirectOperate, crob))
	if r := m.recvFunc(app.FuncResponse); status(r) != app.StatusSuccess {
		t.Fatalf("request 3: %s, want SUCCESS", r)
	}
	if n := h.calls.Load(); n != 1 {
		t.Fatalf("%d controls carried out, want 1 (request 3)", n)
	}
	m.srv.lane.Settle()
	mu.Lock()
	defer mu.Unlock()
	var timedOut, notCalled bool
	for _, e := range events {
		var de *dnp3.DecisionError
		if e.Kind != EventDecision || !errors.Is(e.Err, dnp3.ErrDecisionTimedOut) || !errors.As(e.Err, &de) {
			continue
		}
		timedOut = timedOut || (e.Request == 1 && !de.NotCalled && de.Timeout == bound)
		notCalled = notCalled || (e.Request == 2 && de.NotCalled)
	}
	if !timedOut || !notCalled {
		t.Errorf("EventDecision of request 1 timed out %v, of request 2 not called %v; want both: %+v", timedOut, notCalled, events)
	}
}

// TestClassifyBoundedByDecisionTimeout (C11): a SecureAuth.Classify that
// does not return within WithDecisionTimeout refuses its request
// (AUTHORIZATION_FAILED); while it runs, the next request of the master
// is refused without calling it; once it has returned, Classify decides
// again. Before v1.24.0 the request waited for Classify without a bound
// of the library's.
func TestClassifyBoundedByDecisionTimeout(t *testing.T) {
	const bound = 100 * time.Millisecond
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var relOnce sync.Once
	defer relOnce.Do(func() { close(release) })
	classify := func(r Request) (secauth.Permissions, bool) {
		if r.Function == app.FuncDirectOperate && calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return 0, r.Function == app.FuncDirectOperate
	}
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithDecisionTimeout(bound),
		WithSecureAuthentication(SecureAuth{Users: roleUsers(), Classify: classify,
			Thresholds: map[secauth.Statistic]uint16{secauth.StatErrorMessagesSent: 20}}))
	operator, _ := m.changeKeysAs(0, operatorUser, operatorKey, 0x20)
	answered := make(chan *app.Fragment, 1)
	go func() { answered <- m.as(operateReq(2), operatorUser, operator) }()
	select {
	case f := <-answered:
		authorizationFailed(t, f, operatorUser)
	case <-time.After(3 * time.Second):
		t.Fatal("a request whose Classify blocks is not answered")
	}
	<-entered
	authorizationFailed(t, m.as(operateReq(4), operatorUser, operator), operatorUser)
	if n := calls.Load(); n != 1 {
		t.Fatalf("Classify called %d times while its late call runs, want 1", n)
	}
	if st := m.srv.DecisionStats().Classify; st.AbandonedTotal != 1 || st.NotCalled != 1 || st.Running != 1 {
		t.Errorf("DecisionStats %+v while the late call runs", st)
	}
	relOnce.Do(func() { close(release) })
	deadline := time.Now().Add(5 * time.Second)
	for m.srv.DecisionStats().Classify.Running != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if f := m.as(operateReq(6), operatorUser, operator); f.Function != app.FuncResponse {
		t.Fatalf("OPERATOR's control after Classify returned: %s", f)
	}
	if st := m.srv.DecisionStats().Classify; st.Late != 1 {
		t.Errorf("DecisionStats %+v, want 1 late", st)
	}
	if h.count() != 1 {
		t.Fatalf("%d controls carried out, want 1", h.count())
	}
}

// TestDecisionTimeoutOption: WithDecisionTimeout takes a positive bound up
// to dnp3.MaxDecisionTimeout.
func TestDecisionTimeoutOption(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second, dnp3.MaxDecisionTimeout + 1} {
		if _, err := New(WithDecisionTimeout(d)); !errors.Is(err, dnp3.ErrInvalidOption) {
			t.Errorf("WithDecisionTimeout(%v): %v, want ErrInvalidOption", d, err)
		}
	}
	if _, err := New(WithDecisionTimeout(dnp3.MaxDecisionTimeout)); err != nil {
		t.Errorf("WithDecisionTimeout(MaxDecisionTimeout): %v", err)
	}
}

// TestCloseFromAuthorizer (C4): Server.Close called from the Authorizer
// returns without waiting for the call it is made from, which it counts
// as abandoned; the request is not carried out.
func TestCloseFromAuthorizer(t *testing.T) {
	h := &spyHandler{}
	var srv *Server
	closed := make(chan struct{})
	m := newMaster(t, WithHandler(h), WithCloseTimeout(MaxCloseTimeout),
		WithAuthorizer(func(context.Context, Request) error {
			_ = srv.Close()
			close(closed)
			return nil
		}))
	srv = m.srv
	m.send(req(1, app.FuncDirectOperate, app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})))
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close from the Authorizer waited for the call it is made from")
	}
	if n := srv.Abandoned(); n != 1 {
		t.Errorf("Abandoned %d, want 1: the Authorizer's call", n)
	}
	if n := h.calls.Load(); n != 0 {
		t.Errorf("%d controls carried out after Close", n)
	}
}
