// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/server"
)

// TestAllowedFunctions: a request outside WithAllowedFunctions is refused
// before anything is sent, a procedure before its first request; a listed
// one is sent.
func TestAllowedFunctions(t *testing.T) {
	var mu sync.Mutex
	sent := map[app.FunctionCode]int{}
	_, addr := outstation(t, server.WithAuthorizer(func(_ context.Context, r server.Request) error {
		mu.Lock()
		sent[r.Function]++
		mu.Unlock()
		return nil
	}))
	ctx := testCtx(t)
	c, err := Dial(ctx, addr, WithAllowedFunctions(app.FuncRead, app.FuncSelect), WithAutoClearRestart(false),
		WithStartup(Startup{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Read(ctx, app.AllObjects(app.G60V1)); err != nil {
		t.Fatal(err)
	}
	refused := map[string]error{}
	_, refused["direct operate"] = c.Operate(ctx, DirectOperate, CROB(0, app.OpLatchOn, 0, 0))
	_, refused["select-before-operate"] = c.Operate(ctx, SelectBeforeOperate, CROB(0, app.OpLatchOn, 0, 0))
	_, refused["write"] = c.Write(ctx, app.Ranged(app.G80V1, 7, app.Binary{}))
	refused["sync LAN"] = c.SyncTime(ctx, TimeSyncLAN)
	refused["sync non-LAN"] = c.SyncTime(ctx, TimeSyncNonLAN)
	refused["broadcast"] = c.Broadcast(ctx, link.BroadcastNoConfirm, app.FuncWrite, app.Ranged(app.G80V1, 7, app.Binary{}))
	for name, err := range refused {
		if !errors.Is(err, dnp3.ErrRefused) {
			t.Errorf("%s: %v, want dnp3.ErrRefused", name, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for fc, n := range sent {
		if fc != app.FuncRead {
			t.Errorf("%s sent %d times", fc, n)
		}
	}
	if sent[app.FuncRead] == 0 {
		t.Fatal("READ not sent")
	}
	if c2, err := New(addr, WithAllowedFunctions()); err != nil || c2.opts.allowed != nil {
		t.Fatal("an empty list restricts")
	}
}

// exitingHandler is a Handler whose first call ends its goroutine.
type exitingHandler struct {
	calls atomic.Int32
	how   string
}

func (h *exitingHandler) HandleMeasurements(ResponseInfo, []Measurement) {
	if h.calls.Add(1) == 1 {
		if h.how == "panic" {
			panic("handler")
		}
		runtime.Goexit()
	}
}

// TestHandlerGoexit: a Handler that panics or ends its goroutine loses
// the notice in hand; the others are delivered, and Close returns.
func TestHandlerGoexit(t *testing.T) {
	for _, how := range []string{"panic", "Goexit"} {
		t.Run(how, func(t *testing.T) {
			_, addr := outstation(t)
			h := &exitingHandler{how: how}
			ctx := testCtx(t)
			c, err := Dial(ctx, addr, WithHandler(h), WithStartup(Startup{}), WithAutoClearRestart(false))
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if _, err := c.IntegrityPoll(ctx); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, "deliveries after the handler ended its goroutine", func() bool { return h.calls.Load() >= 3 })
			done := make(chan struct{})
			go func() { _ = c.Close(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Close did not return")
			}
		})
	}
}

// TestDualEndpointAllowGoexit: an allow function that ends its goroutine
// refuses the connection in hand, and the end point goes on accepting.
func TestDualEndpointAllowGoexit(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	allow := func(net.Addr) bool {
		if calls.Add(1) == 1 {
			runtime.Goexit()
		}
		return false
	}
	c, err := New(deadAddr(t), WithDualEndpoint(l, allow), WithAutoIntegrity(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = c.Connect(ctx) }()
	for i := range 2 {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatalf("connection %d not closed", i)
		}
		_ = conn.Close()
	}
	if calls.Load() != 2 {
		t.Fatalf("allow called %d times, want 2", calls.Load())
	}
	cancel()
	_ = c.Close()
}

// exitingDialer ends the goroutine of the first dial after the client was
// connected once.
type exitingDialer struct {
	addr  string
	dials atomic.Int32
}

func (d *exitingDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if d.dials.Add(1) == 2 {
		runtime.Goexit()
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.addr)
}

// TestReconnectDialerGoexit: a dialer that ends the reconnection's
// goroutine leaves the client disconnected with dnp3.ErrCallbackExited,
// and Connect works again.
func TestReconnectDialerGoexit(t *testing.T) {
	srv, addr := outstation(t)
	d := &exitingDialer{addr: addr}
	states := make(chan error, 16)
	ctx := testCtx(t)
	c, err := Dial(ctx, "192.0.2.1:20000", WithDialer(d), WithReconnect(Reconnect{MinDelay: 10 * time.Millisecond}),
		WithStartup(Startup{}), WithAutoClearRestart(false),
		WithStateHandler(func(s dnp3.State, err error) {
			if s == dnp3.StateDisconnected {
				states <- err
			}
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// A request answered: the outstation serves the connection, so that
	// CloseConnections closes it.
	if _, err := c.Read(ctx, app.AllObjects(app.G60V1)); err != nil {
		t.Fatal(err)
	}
	srv.CloseConnections()
	select {
	case err := <-states:
		if !errors.Is(err, dnp3.ErrCallbackExited) {
			t.Fatalf("disconnected with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no state change after the dialer ended its goroutine")
	}
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect after the reconnection ended: %v", err)
	}
}

// TestAllowsExemptions: confirmations and secure authentication's own
// messages are sent whatever WithAllowedFunctions lists.
func TestAllowsExemptions(t *testing.T) {
	c := &Client{opts: options{allowed: map[app.FunctionCode]bool{app.FuncRead: true}}}
	if err := c.allows(app.FuncConfirm, app.FuncAuthRequest, app.FuncAuthRequestNoAck, app.FuncRead); err != nil {
		t.Fatal(err)
	}
	if err := c.allows(app.FuncRead, app.FuncWrite); !errors.Is(err, dnp3.ErrRefused) {
		t.Fatalf("WRITE: %v", err)
	}
}
