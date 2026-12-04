// SPDX-License-Identifier: MIT

package client

import (
	"net"
	"sync"
	"testing"
	"testing/synctest"
)

// sourcedConn is a pipe end with a chosen remote address.
type sourcedConn struct {
	net.Conn
	remote net.Addr
}

func (c sourcedConn) RemoteAddr() net.Addr { return c.remote }

// sourceRig is a dual end point whose allow stalls for the addresses in
// stall until release is closed, and records the others.
type sourceRig struct {
	c       *Client
	l       *scriptedListener
	release chan struct{}
	mu      sync.Mutex
	decided []string
	peers   []net.Conn
}

func newSourceRig(t *testing.T, outstation string, stall ...string) *sourceRig {
	t.Helper()
	r := &sourceRig{l: newScriptedListener(), release: make(chan struct{})}
	stalls := map[string]bool{}
	for _, s := range stall {
		stalls[s] = true
	}
	allow := func(a net.Addr) bool {
		ip := a.(*net.TCPAddr).IP.String()
		if stalls[ip] {
			<-r.release
			return false
		}
		r.mu.Lock()
		r.decided = append(r.decided, ip)
		r.mu.Unlock()
		return false
	}
	c, err := New(outstation, quiet(WithDualEndpoint(r.l, allow))...)
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	c.mu.Lock()
	c.dialing = true // the connections allow accepted would wait to be taken
	c.mu.Unlock()
	startAccept(c)
	return r
}

// connect hands the end point a connection from ip and waits until it is
// decided, refused or stalled in allow.
func (r *sourceRig) connect(ip string) {
	conn, peer := net.Pipe()
	r.peers = append(r.peers, peer)
	r.l.conns <- sourcedConn{Conn: conn, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}
	synctest.Wait()
}

func (r *sourceRig) wasDecided(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.decided {
		if d == ip {
			return true
		}
	}
	return false
}

func (r *sourceRig) close() {
	close(r.release)
	synctest.Wait()
	r.c.mu.Lock()
	r.c.dialing = false
	r.c.mu.Unlock()
	_ = r.c.Close()
	for _, p := range r.peers {
		_ = p.Close()
	}
}

// TestDualEndpointDecisionsShareBySource: decisions of allow that stall
// for connections from one address hold one place, and do not keep a
// connection from another address from being decided.
func TestDualEndpointDecisionsShareBySource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSourceRig(t, "192.0.2.1:20000", "203.0.113.66")
		for range 8 {
			r.connect("203.0.113.66")
		}
		if n := r.c.dual.decisions(); n != 1 {
			t.Errorf("one address holds %d decisions, want 1", n)
		}
		r.connect("198.51.100.7")
		if !r.wasDecided("198.51.100.7") {
			t.Error("a connection from another address was not decided")
		}
		r.close()
	})
}
