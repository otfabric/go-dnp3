// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
)

// listenedAddr waits up to 5 seconds for addr to report an address.
func listenedAddr(t *testing.T, addr func() net.Addr) net.Addr {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if a := addr(); a != nil {
			return a
		}
		if time.Now().After(deadline) {
			t.Fatal("ListenAddr stayed nil")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// serving waits up to 5 seconds until n listeners serve, as counted by
// count under its owner's mutex.
func serving(t *testing.T, n int, count func() int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for count() != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d listeners serve, want %d", count(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// serverListeners counts the listeners s serves.
func serverListeners(s *Server) func() int {
	return func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.listeners)
	}
}

// returned checks that served delivers want within 5 seconds.
func returned(t *testing.T, served <-chan error, want error) {
	t.Helper()
	select {
	case err := <-served:
		if !errors.Is(err, want) {
			t.Fatalf("ListenAndServe returned %v, want %v", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return")
	}
}

// TestServerListenAddr: ListenAddr is nil before ListenAndServe listens,
// then the bound address of an addr with port 0, which accepts
// connections, and nil again once it returned.
func TestServerListenAddr(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if a := s.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr before ListenAndServe: %v", a)
	}
	served := make(chan error, 1)
	go func() { served <- s.ListenAndServe("127.0.0.1:0") }()
	a := listenedAddr(t, s.ListenAddr)
	ta, ok := a.(*net.TCPAddr)
	if !ok || ta.Port == 0 || !ta.IP.IsLoopback() {
		t.Fatalf("ListenAddr: %#v", a)
	}
	conn, err := net.Dial("tcp", a.String())
	if err != nil {
		t.Fatalf("dial ListenAddr: %v", err)
	}
	_ = conn.Close()
	// A second one: the first one's address is reported.
	served2 := make(chan error, 1)
	go func() { served2 <- s.ListenAndServe("127.0.0.1:0") }()
	serving(t, 2, serverListeners(s))
	s.mu.Lock()
	two := len(s.listenedOn)
	s.mu.Unlock()
	if two != 2 {
		t.Fatalf("%d listeners of ListenAndServe recorded, want 2", two)
	}
	if got := s.ListenAddr(); got.String() != a.String() {
		t.Fatalf("ListenAddr with two: %v, want the first %v", got, a)
	}
	_ = s.Close()
	returned(t, served, nil)
	returned(t, served2, nil)
	if a := s.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr after Close: %v", a)
	}
	// On a closed server ListenAndServe fails and reports nothing.
	if err := s.ListenAndServe("127.0.0.1:0"); !errors.Is(err, dnp3.ErrClosed) {
		t.Fatalf("ListenAndServe after Close: %v", err)
	}
	if a := s.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr after a refused ListenAndServe: %v", a)
	}
}

// TestServerListenAddrListenFails: a ListenAndServe whose listen fails
// reports no address.
func TestServerListenAddrListenFails(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.ListenAndServe(taken.Addr().String()); err == nil {
		t.Fatal("ListenAndServe on a taken address succeeded")
	}
	if a := s.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr after a failed listen: %v", a)
	}
}

// TestServerListenAddrServeAndTLS: the listener given to Serve is left
// out; with WithTLS, ListenAddr is the TCP address under the TLS
// listener.
func TestServerListenAddrServeAndTLS(t *testing.T) {
	cert := selfSignedCert(t)
	s, err := New(WithTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	servedOwn := make(chan error, 1)
	go func() { servedOwn <- s.Serve(l) }()
	serving(t, 1, serverListeners(s))
	if a := s.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr with Serve only: %v", a)
	}
	served := make(chan error, 1)
	go func() { served <- s.ListenAndServe("127.0.0.1:0") }()
	a := listenedAddr(t, s.ListenAddr)
	if _, ok := a.(*net.TCPAddr); !ok || a.String() == l.Addr().String() {
		t.Fatalf("ListenAddr with TLS: %#v", a)
	}
	_ = s.Close()
	returned(t, served, nil)
	returned(t, servedOwn, nil)
}

// TestGroupListenAddr: Group.ListenAddr reports the address of its
// ListenAndServe as the server's does.
func TestGroupListenAddr(t *testing.T) {
	g, _ := groupOf(t, 10, 11)
	if a := g.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr before ListenAndServe: %v", a)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	servedOwn := make(chan error, 1)
	go func() { servedOwn <- g.Serve(l) }()
	serving(t, 1, func() int { return groupListeners(g) })
	served := make(chan error, 1)
	go func() { served <- g.ListenAndServe("127.0.0.1:0") }()
	a := listenedAddr(t, g.ListenAddr)
	if ta, ok := a.(*net.TCPAddr); !ok || ta.Port == 0 || a.String() == l.Addr().String() {
		t.Fatalf("ListenAddr: %#v", a)
	}
	conn, err := net.Dial("tcp", a.String())
	if err != nil {
		t.Fatalf("dial ListenAddr: %v", err)
	}
	_ = conn.Close()
	_ = g.Close()
	returned(t, served, nil)
	returned(t, servedOwn, nil)
	if a := g.ListenAddr(); a != nil {
		t.Fatalf("ListenAddr after Close: %v", a)
	}
}

// TestBoundListeners: the order of the listeners and the removal of one
// in the middle or of one never added.
func TestBoundListeners(t *testing.T) {
	var b boundListeners
	l1, l2, l3 := &net.TCPListener{}, &net.TCPListener{}, &net.TCPListener{}
	a1, a2, a3 := &net.TCPAddr{Port: 1}, &net.TCPAddr{Port: 2}, &net.TCPAddr{Port: 3}
	b.add(l1, a1)
	b.add(l2, a2)
	b.add(l3, a3)
	b.add(&net.TCPListener{}, nil) // a listener of Serve: not recorded
	if len(b) != 3 || b.first() != a1 {
		t.Fatalf("after add: %v", b)
	}
	b.remove(l2)
	b.remove(&net.TCPListener{})
	if len(b) != 2 || b.first() != a1 || b[1].addr != a3 {
		t.Fatalf("after remove: %v", b)
	}
	b.remove(l1)
	if b.first() != a3 {
		t.Fatalf("after removing the first: %v", b.first())
	}
	b.remove(l3)
	if b.first() != nil {
		t.Fatalf("empty: %v", b.first())
	}
}
