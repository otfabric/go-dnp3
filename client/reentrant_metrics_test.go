// SPDX-License-Identifier: MIT

// Regression tests for policy 1.8 DNP-4: the application's metrics are
// called after the master released its turn, sendMu and the session's
// send lock, and a request waits for sendMu only within its context. The
// four scenarios are those of the deterministic reproduction of DNP-4
// (variants (a) and (b), the bounded callback, and the request queued
// behind an automatic poll), run in a synctest bubble against an
// outstation over a net.Pipe, public API only. The barriers are channels
// in the application's own callbacks and synctest.Wait; time.Sleep in a
// bubble only advances its fake clock.
package client_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

// requestingMetrics issues the application's request from
// OnFragmentReceived for the first fragment match accepts once armed.
type requestingMetrics struct {
	dnp3.NopMetrics
	armed   atomic.Bool
	match   func(*app.Fragment) bool
	c       atomic.Pointer[client.Client]
	ctx     func() (context.Context, context.CancelFunc) // the nested request's context
	entered chan struct{}                                // closed when the callback runs
	proceed chan struct{}                                // the callback issues its request once this is closed
	nested  chan error                                   // the nested request's result
}

func newRequestingMetrics(match func(*app.Fragment) bool, ctx func() (context.Context, context.CancelFunc)) *requestingMetrics {
	return &requestingMetrics{match: match, ctx: ctx,
		entered: make(chan struct{}), proceed: make(chan struct{}), nested: make(chan error, 1)}
}

func (m *requestingMetrics) OnFragmentReceived(_ net.Addr, f *app.Fragment, _ int) {
	if !m.armed.Load() || !m.match(f) || !m.armed.CompareAndSwap(true, false) {
		return
	}
	close(m.entered)
	<-m.proceed
	ctx, cancel := m.ctx()
	defer cancel()
	_, err := m.c.Load().Read(ctx, app.AllObjects(app.G1V2))
	m.nested <- err
}

func background() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

// gateKey marks the context of the request gateHandler holds.
type gateKey struct{}

// gateHandler is a slog.Handler that holds the "request sent" debug entry
// of the request whose context carries gateKey: the client writes it on
// the request's goroutine with the turn held, before it takes sendMu.
type gateHandler struct {
	inLog   chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGate() *gateHandler {
	return &gateHandler{inLog: make(chan struct{}), release: make(chan struct{})}
}

func (h *gateHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *gateHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *gateHandler) WithGroup(string) slog.Handler            { return h }
func (h *gateHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message != "request sent" || ctx.Value(gateKey{}) == nil {
		return nil
	}
	h.once.Do(func() {
		close(h.inLog)
		<-h.release
	})
	return nil
}

// bubbleMaster connects a master to an outstation with one class 1 binary
// input over a net.Pipe, in the caller's synctest bubble. The master runs
// no automatic task that could take the turn unless opts add one.
func bubbleMaster(t *testing.T, srvOpts []server.Option, opts ...client.Option) (*server.Server, *client.Client) {
	t.Helper()
	srv, err := server.New(srvOpts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Database().AddBinaryInput(0, server.PointConfig{Class: 1}, app.Binary{Value: true, Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	served := make(chan error, 1)
	go func() { served <- srv.ServeConn(far, nil) }()
	var once sync.Once
	open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
		var s io.ReadWriteCloser
		once.Do(func() { s = near })
		if s == nil {
			return nil, nil, errors.New("one stream only")
		}
		return s, near.RemoteAddr(), nil
	}
	opts = append([]client.Option{
		client.WithStream(open),
		client.WithStartup(client.Startup{}),
		client.WithAutoClearRestart(false),
		client.WithAutoIntegrity(false),
		client.WithTimeSync(client.TimeSyncNone),
		client.WithResponseTimeout(2 * time.Second),
	}, opts...)
	c, err := client.New("outstation", opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Close()
		_ = srv.Close()
		if err := <-served; err != nil && !errors.Is(err, dnp3.ErrConnectionLost) {
			t.Errorf("ServeConn: %v", err)
		}
	})
	return srv, c
}

// closeReturns fails t unless c.Close returns once the bubble is idle.
func closeReturns(t *testing.T, c *client.Client) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = c.Close()
		close(done)
	}()
	synctest.Wait()
	select {
	case <-done:
	default:
		t.Fatal("Client.Close did not return")
	}
}

// TestRequestFromOnFragmentReceived (C2, C3; DNP-4 variant b): a request
// that OnFragmentReceived makes while no other request holds the turn
// does not wait for a lock its own goroutine holds. It runs on the session
// goroutine, which delivers its response, so it ends with the response
// timeout; Close returns.
func TestRequestFromOnFragmentReceived(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newRequestingMetrics(func(f *app.Fragment) bool { return f.Function == app.FuncResponse }, background)
		_, c := bubbleMaster(t, nil, client.WithMetrics(m))
		m.c.Store(c)

		m.armed.Store(true)
		pollCtx, cancelPoll := context.WithCancel(context.Background())
		pollErr := make(chan error, 1)
		go func() {
			_, err := c.IntegrityPoll(pollCtx)
			pollErr <- err
		}()
		<-m.entered // the poll's response is being reported
		cancelPoll()
		if err := <-pollErr; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("poll: %v", err)
		}
		close(m.proceed) // the turn is free: the callback's request takes it
		if err := <-m.nested; !errors.Is(err, dnp3.ErrTimeout) {
			t.Fatalf("request from OnFragmentReceived: %v, want dnp3.ErrTimeout", err)
		}
		// The session goroutine is free again: the next request is answered.
		if _, err := c.IntegrityPoll(context.Background()); err != nil {
			t.Fatalf("poll after the callback: %v", err)
		}
		closeReturns(t, c)
	})
}

// TestBlockedMetricDoesNotHoldRequestPastItsContext (C1; DNP-4 variant a):
// the application's poll holds the turn while OnFragmentReceived, for an
// unsolicited response, waits for the turn. The poll still takes sendMu
// and returns at its own deadline; the callback's request then gets the
// turn and ends; Close returns.
func TestBlockedMetricDoesNotHoldRequestPastItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newRequestingMetrics(func(f *app.Fragment) bool {
			return f.Function == app.FuncUnsolicitedResponse && len(f.Headers) > 0
		}, background)
		close(m.proceed)
		h := newGate()
		srv, c := bubbleMaster(t, []server.Option{server.WithUnsolicited(server.Unsolicited{Enabled: true, Classes: []server.Class{1}})},
			client.WithMetrics(m), client.WithLogger(dnp3.NewSlogLogger(h)))
		m.c.Store(c)
		if _, err := c.IntegrityPoll(context.Background()); err != nil { // the outstation binds the association
			t.Fatal(err)
		}
		synctest.Wait() // its null unsolicited response is confirmed

		m.armed.Store(true)
		const pollDeadline = time.Second
		pollCtx, cancelPoll := context.WithTimeout(context.WithValue(context.Background(), gateKey{}, true), pollDeadline)
		defer cancelPoll()
		pollErr := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := c.IntegrityPoll(pollCtx)
			pollErr <- err
		}()
		<-h.inLog // the poll holds the turn
		if err := srv.Database().Update(server.BinaryInput, 0, app.Binary{Flags: app.FlagOnline}, server.EventOnChange); err != nil {
			t.Fatal(err)
		}
		<-m.entered // the callback waits for the turn
		close(h.release)
		err := <-pollErr
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("poll: %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > pollDeadline {
			t.Fatalf("poll returned after %v, past its deadline %v", elapsed, pollDeadline)
		}
		if err := <-m.nested; !errors.Is(err, dnp3.ErrTimeout) {
			t.Fatalf("request from OnFragmentReceived: %v, want dnp3.ErrTimeout", err)
		}
		closeReturns(t, c)
	})
}

// TestBlockedMetricWithDeadlineDoesNotExtendPoll (C1; DNP-4 variant a with
// a bounded callback): the poll returns at its own deadline, before the
// callback's request has ended, not at the callback's deadline.
func TestBlockedMetricWithDeadlineDoesNotExtendPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const nestedDeadline, pollDeadline = 2 * time.Second, 500 * time.Millisecond
		m := newRequestingMetrics(func(f *app.Fragment) bool {
			return f.Function == app.FuncUnsolicitedResponse && len(f.Headers) > 0
		}, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), nestedDeadline)
		})
		close(m.proceed)
		h := newGate()
		srv, c := bubbleMaster(t, []server.Option{server.WithUnsolicited(server.Unsolicited{Enabled: true, Classes: []server.Class{1}})},
			client.WithMetrics(m), client.WithLogger(dnp3.NewSlogLogger(h)))
		m.c.Store(c)
		if _, err := c.IntegrityPoll(context.Background()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		m.armed.Store(true)
		pollCtx, cancelPoll := context.WithTimeout(context.WithValue(context.Background(), gateKey{}, true), pollDeadline)
		defer cancelPoll()
		pollErr := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := c.IntegrityPoll(pollCtx)
			pollErr <- err
		}()
		<-h.inLog
		if err := srv.Database().Update(server.BinaryInput, 0, app.Binary{Flags: app.FlagOnline}, server.EventOnChange); err != nil {
			t.Fatal(err)
		}
		<-m.entered
		close(h.release)
		if err := <-pollErr; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("poll: %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > pollDeadline {
			t.Fatalf("poll returned after %v, past its deadline %v", elapsed, pollDeadline)
		}
		select {
		case err := <-m.nested:
			t.Fatalf("the callback's request ended (%v) before the poll returned", err)
		default:
		}
		if err := <-m.nested; err == nil {
			t.Fatal("the callback's request succeeded on its own blocked session goroutine")
		}
		closeReturns(t, c)
	})
}

// TestRequestFromMetricBehindAutomaticPoll (C2; DNP-4, the ordering that
// masked variant b): an automatic poll waits for the turn first, the
// callback's request second. Both end, neither waits on a lock its own
// goroutine holds, and Close returns.
func TestRequestFromMetricBehindAutomaticPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const nestedDeadline = 2 * time.Second
		m := newRequestingMetrics(func(f *app.Fragment) bool { return f.Function == app.FuncResponse },
			func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), nestedDeadline)
			})
		h := newGate()
		_, c := bubbleMaster(t, nil, client.WithMetrics(m), client.WithLogger(dnp3.NewSlogLogger(h)),
			client.WithPoll(client.Poll{Interval: 50 * time.Millisecond, Headers: []app.Header{app.AllObjects(app.G1V2)}}))
		m.c.Store(c)

		pollCtx, cancelPoll := context.WithCancel(context.WithValue(context.Background(), gateKey{}, true))
		pollErr := make(chan error, 1)
		go func() {
			_, err := c.IntegrityPoll(pollCtx)
			pollErr <- err
		}()
		<-h.inLog                         // the application's poll holds the turn
		time.Sleep(60 * time.Millisecond) // fake clock: the automatic poll is due
		synctest.Wait()                   // and waits for the turn
		m.armed.Store(true)
		close(h.release)
		<-m.entered
		close(m.proceed)
		synctest.Wait() // the callback's request waits for the turn, second
		cancelPoll()
		if err := <-pollErr; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("poll: %v", err)
		}
		if err := <-m.nested; err == nil {
			t.Fatal("the callback's request succeeded on its own blocked session goroutine")
		}
		closeReturns(t, c)
	})
}
