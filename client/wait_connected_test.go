// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
)

// waitConnected runs c.WaitConnected(ctx) on a goroutine of its own.
func waitConnected(ctx context.Context, c *Client) <-chan error {
	done := make(chan error, 1)
	go func() { done <- c.WaitConnected(ctx) }()
	return done
}

// notYet checks that done has not delivered within d.
func notYet(t *testing.T, done <-chan error, d time.Duration, what string) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("WaitConnected returned %v %s", err, what)
	case <-time.After(d):
	}
}

// delivered returns what done delivers within 5 seconds.
func delivered(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("WaitConnected did not return")
		return nil
	}
}

// TestWaitConnectedDualEndpoint: after a Connect whose own dial failed
// (IEEE 1815-2012 clause 13.2.3.1.3), WaitConnected returns once the
// outstation has connected to the dual end point and the startup sequence
// ended, and a request then succeeds without polling the state.
func TestWaitConnectedDualEndpoint(t *testing.T) {
	l := listenTCP(t)
	c, err := New(deadAddr(t), WithDualEndpoint(l, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Connect(testCtx(t)); !errors.Is(err, dnp3.ErrConnectFailed) {
		t.Fatalf("Connect to nobody: %v", err)
	}
	done := waitConnected(testCtx(t), c)
	notYet(t, done, 100*time.Millisecond, "before the outstation connected")
	dualServer(t, l)
	if err := delivered(t, done); err != nil {
		t.Fatalf("WaitConnected: %v", err)
	}
	if s := c.State(); s != dnp3.StateConnected {
		t.Fatalf("state after WaitConnected: %v", s)
	}
	readOne(t, c)
}

// TestWaitConnectedStartupFails: a connection of the outstation whose
// startup sequence fails does not end WaitConnected, although the client
// was connected while it ran; the next one that completes it does.
func TestWaitConnectedStartupFails(t *testing.T) {
	l := listenTCP(t)
	var connected atomic.Int32
	c, err := New(deadAddr(t), WithDualEndpoint(l, nil), WithResponseTimeout(200*time.Millisecond),
		WithStateHandler(func(s dnp3.State, _ error) {
			if s == dnp3.StateConnected {
				connected.Add(1)
			}
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Connect(testCtx(t)); !errors.Is(err, dnp3.ErrConnectFailed) {
		t.Fatalf("Connect to nobody: %v", err)
	}
	done := waitConnected(testCtx(t), c)
	// An outstation that never answers the startup's integrity poll.
	mute, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mute.Close() }()
	waitFor(t, "the mute outstation's channel", func() bool { return connected.Load() > 0 })
	notYet(t, done, 50*time.Millisecond, "during the startup sequence")
	// The client sends its requests and closes the connection when the
	// startup sequence fails.
	_ = mute.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, mute); err != nil {
		t.Fatalf("the mute outstation's connection: %v", err)
	}
	waitFor(t, "the failed startup to disconnect", func() bool { return c.State() == dnp3.StateDisconnected })
	notYet(t, done, 50*time.Millisecond, "after the startup sequence failed")
	dualServer(t, l)
	if err := delivered(t, done); err != nil {
		t.Fatalf("WaitConnected: %v", err)
	}
	readOne(t, c)
}

// TestWaitConnectedAlreadyConnected: WaitConnected returns nil at once on
// a connected client.
func TestWaitConnectedAlreadyConnected(t *testing.T) {
	_, addr := outstation(t)
	c, err := Dial(testCtx(t), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Connected wins over a done context: no wait is needed.
	if err := c.WaitConnected(ctx); err != nil {
		t.Fatalf("WaitConnected on a connected client: %v", err)
	}
}

// TestWaitConnectedReconnect: WaitConnected waits for a reconnect of
// WithReconnect after the channel was lost.
func TestWaitConnectedReconnect(t *testing.T) {
	srv, addr := outstation(t)
	c, err := Dial(testCtx(t), addr, WithAutoIntegrity(false),
		WithReconnect(Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	srv.CloseConnections()
	waitFor(t, "the lost channel", func() bool { return c.State() != dnp3.StateConnected })
	if err := c.WaitConnected(testCtx(t)); err != nil {
		t.Fatalf("WaitConnected: %v", err)
	}
	readOne(t, c)
}

// TestWaitConnectedContext: a context that ends first ends WaitConnected
// with its error.
func TestWaitConnectedContext(t *testing.T) {
	c, err := New(deadAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.WaitConnected(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitConnected past its deadline: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := c.WaitConnected(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitConnected with a canceled context: %v", err)
	}
}

// TestWaitConnectedClosed: WaitConnected fails with dnp3.ErrClosed on a
// closed client, and when the client is closed while it waits.
func TestWaitConnectedClosed(t *testing.T) {
	c, err := New(deadAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	done := waitConnected(testCtx(t), c)
	notYet(t, done, 50*time.Millisecond, "before Close")
	_ = c.Close()
	if err := delivered(t, done); !errors.Is(err, dnp3.ErrClosed) {
		t.Fatalf("WaitConnected during Close: %v", err)
	}
	if err := c.WaitConnected(testCtx(t)); !errors.Is(err, dnp3.ErrClosed) {
		t.Fatalf("WaitConnected after Close: %v", err)
	}
}

// TestWaitConnectedReconnectStartupFails pins what WaitConnected documents
// for WithReconnect: a reconnect whose startup sequence fails keeps its
// channel, as before v1.29.0, so the client is connected on it and
// WaitConnected returns nil.
func TestWaitConnectedReconnectStartupFails(t *testing.T) {
	_, addr := outstation(t)
	// An outstation that never answers: it takes the connections and
	// reads what the client sends.
	mute := listenTCP(t)
	go func() {
		for {
			conn, err := mute.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn) }()
		}
	}()
	var opened atomic.Int32
	open := func(ctx context.Context) (io.ReadWriteCloser, net.Addr, error) {
		target := addr
		if opened.Add(1) > 1 {
			target = mute.Addr().String()
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, nil, err
		}
		return conn, conn.RemoteAddr(), nil
	}
	c, err := Dial(testCtx(t), "outstation", WithStream(open), WithResponseTimeout(200*time.Millisecond),
		WithReconnect(Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	c.mu.Lock()
	first := c.ch
	c.mu.Unlock()
	first.Close(errors.New("test: connection lost"))
	waitFor(t, "the reconnect to the mute outstation", func() bool { return opened.Load() > 1 })
	if err := c.WaitConnected(testCtx(t)); err != nil {
		t.Fatalf("WaitConnected after a reconnect whose startup failed: %v", err)
	}
	c.mu.Lock()
	ch := c.ch
	c.mu.Unlock()
	if ch == nil || ch == first || c.State() != dnp3.StateConnected {
		t.Fatalf("after the reconnect: channel %p (first %p), state %v", ch, first, c.State())
	}
	if _, err := c.IntegrityPoll(testCtx(t)); !errors.Is(err, dnp3.ErrTimeout) {
		t.Fatalf("a poll on the kept channel of the mute outstation: %v", err)
	}
}
