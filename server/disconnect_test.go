// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"

	dnp3 "github.com/otfabric/go-dnp3"
)

// dropAllOnDisconnect is a Metrics whose OnDisconnect drops every
// connection of its server, as an application's does that resets its
// connections when a master hangs up.
type dropAllOnDisconnect struct {
	dnp3.NopMetrics
	srv         atomic.Pointer[Server]
	disconnects atomic.Int32
}

func (m *dropAllOnDisconnect) OnDisconnect(net.Addr, error) {
	m.disconnects.Add(1)
	m.srv.Load().CloseConnections()
}

// TestCloseConnectionsFromOnDisconnect (C4, policy 1.8 DNP-3): when a
// master hangs up, Metrics.OnDisconnect runs on the connection's reader and
// calls Server.CloseConnections, which closes that connection again: it
// returns, ServeConn ends, the connection's place is given back so the
// next connection is served, and Server.Close returns with no goroutine
// left (synctest fails a bubble whose goroutines stay blocked).
func TestCloseConnectionsFromOnDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &dropAllOnDisconnect{}
		srv, err := New(WithMetrics(m), WithMaxConnections(1))
		if err != nil {
			t.Fatal(err)
		}
		m.srv.Store(srv)
		near, far := net.Pipe()
		served := make(chan error, 1)
		go func() { served <- srv.ServeConn(near, nil) }()
		synctest.Wait()
		_ = far.Close()
		synctest.Wait()
		select {
		case err := <-served:
			if !errors.Is(err, dnp3.ErrConnectionLost) {
				t.Errorf("ServeConn: %v, want the master's hang-up", err)
			}
		default:
			t.Fatal("ServeConn did not end after OnDisconnect called CloseConnections")
		}
		if n := m.disconnects.Load(); n != 1 {
			t.Errorf("OnDisconnect reported %d times, want 1", n)
		}
		srv.mu.Lock()
		left := len(srv.channels)
		srv.mu.Unlock()
		if left != 0 {
			t.Fatalf("%d connections still counted", left)
		}

		// The next connection is served, and Close ends it.
		near2, far2 := net.Pipe()
		defer func() { _ = far2.Close() }()
		go func() { served <- srv.ServeConn(near2, nil) }()
		synctest.Wait()
		srv.mu.Lock()
		left = len(srv.channels)
		srv.mu.Unlock()
		if left != 1 {
			t.Fatalf("%d connections served, want the second one", left)
		}
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-served; err != nil {
			t.Fatalf("ServeConn after Close: %v", err)
		}
		if n := m.disconnects.Load(); n != 2 {
			t.Errorf("OnDisconnect reported %d times, want 2", n)
		}
	})
}
