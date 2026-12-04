// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
)

// reentrantMetrics issues a READ from the callback that hook names, the
// first time it is called once armed, and sends the READ's result on
// nested. It is a Metrics and a ClientMetrics.
type reentrantMetrics struct {
	dnp3.NopMetrics
	hook   string
	armed  atomic.Bool
	c      atomic.Pointer[Client]
	nested chan error
}

func newReentrantMetrics(hook string) *reentrantMetrics {
	return &reentrantMetrics{hook: hook, nested: make(chan error, 1)}
}

func (m *reentrantMetrics) call(hook string) {
	if hook != m.hook || !m.armed.CompareAndSwap(true, false) {
		return
	}
	_, err := m.c.Load().Read(context.Background(), app.AllObjects(app.G1V0))
	m.nested <- err
}

func (m *reentrantMetrics) OnFrameSent(net.Addr, *link.Frame, int)      { m.call("OnFrameSent") }
func (m *reentrantMetrics) OnFragmentSent(net.Addr, *app.Fragment, int) { m.call("OnFragmentSent") }
func (m *reentrantMetrics) OnLateResponse(net.Addr, app.FunctionCode)   { m.call("OnLateResponse") }
func (m *reentrantMetrics) OnTaskDropped(string)                        {}
func (m *reentrantMetrics) OnDecodeError(net.Addr, error)               { m.call("OnDecodeError") }

// TestRequestFromMetricsOfARequest (C2, C3; policy 1.8 DNP-4): a READ
// that a metric makes for the application's own READ, on its goroutine,
// runs once the client released the turn, sendMu and the session's send
// lock, and is answered: from OnFrameSent and OnFragmentSent of the
// request, and from OnLateResponse of an out-of-sequence fragment of its
// response.
func TestRequestFromMetricsOfARequest(t *testing.T) {
	for _, hook := range []string{"OnFrameSent", "OnFragmentSent", "OnLateResponse"} {
		t.Run(hook, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newReentrantMetrics(hook)
				var out atomic.Pointer[pipeOutstation]
				var stray atomic.Bool
				stray.Store(hook == "OnLateResponse")
				c, o := pipeClient(t, func(r *app.Fragment) []app.Header {
					if stray.CompareAndSwap(true, false) {
						// A first fragment with the next sequence number:
						// out of sequence for the request (Table 6-2 row 3).
						out.Load().send(&app.Fragment{Control: app.SingleControl(app.NextSeq(r.Control.Seq)), Function: app.FuncResponse})
					}
					return nil
				}, WithMetrics(m))
				out.Store(o)
				m.c.Store(c)
				m.armed.Store(true)
				if _, err := c.Read(context.Background(), app.AllObjects(app.G1V0)); err != nil {
					t.Fatalf("READ: %v", err)
				}
				select {
				case err := <-m.nested:
					if err != nil {
						t.Fatalf("READ from %s: %v", hook, err)
					}
				default:
					t.Fatalf("%s was not reported by the time the READ returned", hook)
				}
			})
		})
	}
}

// TestRequestFromOnFrameSentOfAConfirmation (C2, C3; DNP-4): OnFrameSent
// of the confirmation of an unsolicited response, which the session
// goroutine sends with sendMu held, is reported after sendMu: a READ from
// it does not wait for a lock its own goroutine holds. It cannot be
// answered while it holds the session goroutine, so it ends with the
// response timeout, and Close returns.
func TestRequestFromOnFrameSentOfAConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newReentrantMetrics("OnFrameSent")
		c, o := pipeClient(t, nil, WithMetrics(m))
		m.c.Store(c)
		m.armed.Store(true)
		o.send(unsolicitedNo(0, 0))
		if err := <-m.nested; !errors.Is(err, dnp3.ErrTimeout) {
			t.Fatalf("READ from OnFrameSent of a confirmation: %v, want dnp3.ErrTimeout", err)
		}
		synctest.Wait()
		if got := o.confirms.Load(); got != 1 {
			t.Fatalf("%d confirmations, want 1", got)
		}
		if _, err := c.Read(context.Background(), app.AllObjects(app.G1V0)); err != nil {
			t.Fatalf("READ after the callback: %v", err)
		}
	})
}

// TestRequestFromOnDecodeError (C2; DNP-4): OnDecodeError of a fragment
// the client cannot decode is reported after sendMu.
func TestRequestFromOnDecodeError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newReentrantMetrics("OnDecodeError")
		c, o := pipeClient(t, nil, WithMetrics(m))
		m.c.Store(c)
		m.armed.Store(true)
		_ = o.sess.Send(context.Background(), []byte{0xC0}) // a fragment too short to decode
		if err := <-m.nested; !errors.Is(err, dnp3.ErrTimeout) {
			t.Fatalf("READ from OnDecodeError: %v, want dnp3.ErrTimeout", err)
		}
	})
}

// stateLogger is a slog.Handler that reads the client's state for every
// entry, as a handler does that adds it to each line.
type stateLogger struct {
	c       atomic.Pointer[Client]
	entries atomic.Int32
}

func (h *stateLogger) Enabled(context.Context, slog.Level) bool { return true }
func (h *stateLogger) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *stateLogger) WithGroup(string) slog.Handler            { return h }
func (h *stateLogger) Handle(context.Context, slog.Record) error {
	if c := h.c.Load(); c != nil {
		_ = c.State()
	}
	h.entries.Add(1)
	return nil
}

// TestLoggerReadsStateOnAuthenticationPaths (C3; policy 1.8 DNP-9, c.mu):
// the entries of the secure authentication paths are logged after the
// client released c.mu, so a logger that reads Client.State (which takes
// c.mu) returns: aggressive mode not supported, an authentication failure
// past Max Authentication Rekeys, an outstation restart below and at Max
// Rekeys Due to Restarts, and the key change count reached.
func TestLoggerReadsStateOnAuthenticationPaths(t *testing.T) {
	h := &stateLogger{}
	c := authClient(t, secauth.User{Number: 1, UpdateKey: testUpdateKey}, WithLogger(dnp3.NewSlogLogger(h)))
	h.c.Store(c)
	logged := func(what string, f func()) {
		t.Helper()
		before := h.entries.Load()
		f()
		if h.entries.Load() == before {
			t.Errorf("%s: nothing logged", what)
		}
	}
	logged("aggressive mode not supported", func() {
		c.onAuthFailure(app.FuncDirectOperate, true, &dnp3.AuthError{Code: app.AuthErrAggressiveModeNotSupported})
	})
	for range 3 {
		c.onAuthFailure(app.FuncDirectOperate, false, &dnp3.AuthError{Code: app.AuthErrAuthenticationFailed})
	}
	logged("max authentication rekeys", func() {
		c.onAuthFailure(app.FuncDirectOperate, false, &dnp3.AuthError{Code: app.AuthErrAuthenticationFailed})
	})
	logged("restart rekey", func() {
		if !c.restartRekey(app.IINDeviceRestart) {
			t.Error("no session key change for a restart below the limit")
		}
	})
	c.mu.Lock()
	c.auth.restart = false
	c.counters.stats[secauth.StatRekeysDueToRestarts] = c.counters.maxRestartRekeys
	c.mu.Unlock()
	logged("max rekeys due to restarts", func() {
		if c.restartRekey(app.IINDeviceRestart) {
			t.Error("session key change past Max Rekeys Due to Restarts")
		}
	})
	c.opts.keyChangeCount = 1
	logged("key change count reached", func() {
		f := authResponse(2, authErrorHeader(app.AuthErrAuthenticationFailed))
		if _, err := c.onAuthResponse(context.Background(), nil, f, nil, nil); err == nil {
			t.Error("authentication error not returned")
		}
	})
	if c.State() != dnp3.StateDisconnected {
		t.Fatalf("state %v", c.State())
	}
}

// TestReceiveAllocationsWithoutMetrics (C12, policy 1.8 DNP-4): without
// metrics, the Reports that hold the metrics' calls until sendMu is
// released are not made: handling a fragment nobody waits for allocates
// what v1.18.1 did, the decoded fragment (2).
func TestReceiveAllocationsWithoutMetrics(t *testing.T) {
	c, err := New("127.0.0.1:1", WithStartup(Startup{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	data, err := (&app.Fragment{Control: app.SingleControl(3), Function: app.FuncResponse}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(200, func() { c.receive(nil, data) }); n > 2 {
		t.Errorf("a fragment nobody waits for: %v allocations, budget 2", n)
	}
}

// TestRequestWaitsForSendLockWithinItsContext (C1; policy 1.8 DNP-4):
// while a received fragment holds sendMu, a request waits for it only
// until its context ends, or the client closes, and takes no sequence
// number (IEEE 1815-2012 clause 4.3 Rule 14): the next request uses the
// one it would have taken.
func TestRequestWaitsForSendLockWithinItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, o := pipeClient(t, nil)
		c.mu.Lock()
		seq := c.seq
		c.mu.Unlock()
		c.proc.sendMu <- struct{}{} // as a fragment being handled holds it
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := c.Read(ctx, app.AllObjects(app.G1V0)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("READ while sendMu is held: %v, want context.DeadlineExceeded", err)
		}
		bctx, bcancel := context.WithTimeout(context.Background(), time.Second)
		defer bcancel()
		if err := c.Broadcast(bctx, link.BroadcastNoConfirm, app.FuncImmediateFreezeNoAck, app.AllObjects(app.G20V0)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("broadcast while sendMu is held: %v, want context.DeadlineExceeded", err)
		}
		c.mu.Lock()
		after := c.seq
		c.mu.Unlock()
		if after != seq {
			t.Fatalf("sequence number %d after the requests that were not sent, want %d", after, seq)
		}
		if n := o.requests.Load(); n != 0 {
			t.Fatalf("%d requests reached the outstation", n)
		}
		c.unlockSend()
		if _, err := c.Read(context.Background(), app.AllObjects(app.G1V0)); err != nil {
			t.Fatalf("READ once sendMu is free: %v", err)
		}
		// Close ends the wait too.
		c.proc.sendMu <- struct{}{}
		done := make(chan error, 1)
		go func() { done <- c.lockSend(context.Background()) }()
		synctest.Wait()
		_ = c.Close()
		if err := <-done; !errors.Is(err, dnp3.ErrClosed) {
			t.Fatalf("lockSend at Close: %v, want dnp3.ErrClosed", err)
		}
		c.unlockSend()
	})
}

// TestRequestFromOnDecodeErrorOfADroppedResponse (C2; DNP-4): OnDecodeError
// of an unsolicited response dropped while the handler's queue is full is
// reported after sendMu, as that of a fragment the client cannot decode:
// a READ from it does not wait for a lock its own goroutine holds, and
// ends with the response timeout. The response is not confirmed.
func TestRequestFromOnDecodeErrorOfADroppedResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		m := newReentrantMetrics("OnDecodeError")
		c, o := pipeClient(t, nil, WithMetrics(m), WithHandler(HandlerFunc(func(ResponseInfo, []Measurement) { <-release })))
		m.c.Store(c)
		for i := range maxNotices {
			o.send(unsolicitedNo(i, 0))
			synctest.Wait()
		}
		if !c.events.full() {
			t.Fatal("handler queue not full")
		}
		m.armed.Store(true)
		o.send(unsolicitedNo(maxNotices, 0))
		if err := <-m.nested; !errors.Is(err, dnp3.ErrTimeout) {
			t.Fatalf("READ from OnDecodeError of a dropped response: %v, want dnp3.ErrTimeout", err)
		}
		synctest.Wait()
		if got := o.confirms.Load(); got != maxNotices {
			t.Fatalf("%d confirmations, want the %d responses the handler's queue took", got, maxNotices)
		}
	})
}
