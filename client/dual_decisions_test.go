// SPDX-License-Identifier: MIT

package client

import (
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

// decisions returns the calls of allow in progress.
func (d *dualEndpoint) decisions() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.deciding
}

// closedByClient reports whether the client closed its end of a pipe.
func closedByClient(conn net.Conn) bool {
	_, err := conn.Read(make([]byte, 1))
	return err == io.EOF
}

// TestDualEndpointAllowOffAcceptLoop: while allow decides about one
// connection, the dual end point accepts the next and asks allow about it:
// the connection allow accepts is queued for the client while the first
// decision is still in progress.
func TestDualEndpointAllowOffAcceptLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, peerA := net.Pipe()
		b, peerB := net.Pipe()
		defer func() { _ = peerA.Close(); _ = peerB.Close() }()
		l := newScriptedListener(a, b)
		release := make(chan struct{})
		var calls atomic.Int32
		allow := func(net.Addr) bool {
			// The first call, of either connection: the decisions run on
			// goroutines of their own, in no set order.
			if calls.Add(1) == 1 {
				<-release
				return false
			}
			return true
		}
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(l, allow))...)
		if err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.dialing = true // a Connect in progress takes the connection itself
		c.mu.Unlock()
		startAccept(c)
		synctest.Wait()
		_, q := c.dual.state()
		refused := peerA
		switch q {
		case a:
			refused = peerB
		case b:
		default:
			t.Fatalf("queued %v, want one connection while the other is decided", q)
		}
		if n := c.dual.decisions(); n != 1 {
			t.Fatalf("%d decisions in progress, want 1", n)
		}
		close(release)
		synctest.Wait()
		if !closedByClient(refused) {
			t.Fatal("the refused connection was not closed")
		}
		if n := c.dual.decisions(); n != 0 {
			t.Fatalf("%d decisions in progress after allow returned", n)
		}
		c.mu.Lock()
		c.dialing = false
		c.mu.Unlock()
		_ = c.Close()
	})
}

// TestDualEndpointDecisionsBounded: at most maxDecisions calls of allow
// are in progress, the last place kept for the outstation's own address;
// a connection that arrives meanwhile is closed without
// asking allow. An allow that ends its goroutine gives its place back, and
// the next connection is decided again.
func TestDualEndpointDecisionsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var conns, peers []net.Conn
		// The connections have no IP address: the last place, kept for
		// the outstation's own address, is not theirs.
		const held = maxDecisions - 1
		for range held + 1 {
			c, p := net.Pipe()
			conns, peers = append(conns, c), append(peers, p)
		}
		last, lastPeer := net.Pipe()
		defer func() { _ = lastPeer.Close() }()
		l := newScriptedListener(conns...)
		release := make(chan struct{})
		var calls atomic.Int32
		var accept atomic.Bool
		allow := func(net.Addr) bool {
			calls.Add(1)
			if accept.Load() {
				return true
			}
			<-release
			runtime.Goexit()
			return true
		}
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(l, allow))...)
		if err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.dialing = true
		c.mu.Unlock()
		startAccept(c)
		synctest.Wait()
		if n := c.dual.decisions(); n != held {
			t.Fatalf("%d decisions in progress, want %d", n, held)
		}
		if n := calls.Load(); n != held {
			t.Fatalf("allow called %d times, want %d", n, held)
		}
		if !closedByClient(peers[held]) {
			t.Fatal("the connection beyond the limit was not closed")
		}
		close(release) // every allow in progress ends its goroutine
		synctest.Wait()
		if n := c.dual.decisions(); n != 0 {
			t.Fatalf("%d decisions in progress after allow ended", n)
		}
		for i := range held {
			if !closedByClient(peers[i]) {
				t.Fatalf("connection %d not closed after allow ended its goroutine", i)
			}
		}
		accept.Store(true)
		l.conns <- last
		synctest.Wait()
		if _, q := c.dual.state(); q != last {
			t.Fatalf("queued %v, want the connection decided after the others ended", q)
		}
		c.mu.Lock()
		c.dialing = false
		c.mu.Unlock()
		_ = c.Close()
	})
}

// TestDualEndpointAllowAfterClose: Close waits for a decision in
// progress, and a connection allow accepts after Close began is closed,
// not queued.
func TestDualEndpointAllowAfterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, peerA := net.Pipe()
		l := newScriptedListener(a)
		deciding, release := make(chan struct{}), make(chan struct{})
		allow := func(net.Addr) bool {
			close(deciding)
			<-release
			return true
		}
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(l, allow))...)
		if err != nil {
			t.Fatal(err)
		}
		startAccept(c)
		<-deciding
		closed := make(chan struct{})
		go func() {
			_ = c.Close()
			close(closed)
		}()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close returned while allow was still deciding")
		default:
		}
		close(release)
		synctest.Wait()
		<-closed
		if !closedByClient(peerA) {
			t.Fatal("the connection allowed after Close was not closed")
		}
		if _, q := c.dual.state(); q != nil {
			t.Fatal("a connection allowed after Close was queued")
		}
	})
}

// TestDualEndpointNoDecisionAfterClose: a connection the accept loop takes
// once the end point is closed is closed without asking allow.
func TestDualEndpointNoDecisionAfterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		allow := func(net.Addr) bool { calls.Add(1); return true }
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(newScriptedListener(), allow))...)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		conn, peer := net.Pipe()
		c.dual.startDecision(conn, conn.RemoteAddr())
		synctest.Wait()
		if !closedByClient(peer) {
			t.Fatal("the connection taken after Close was not closed")
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("allow called %d times after Close", n)
		}
		if n := c.dual.decisions(); n != 0 {
			t.Fatalf("%d decisions in progress after Close", n)
		}
	})
}
