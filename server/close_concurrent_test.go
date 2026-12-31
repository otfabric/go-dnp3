// SPDX-License-Identifier: MIT

package server

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// trackedStream's Close blocks on the gate, then closes the pipe and
// records that it did.
type trackedStream struct {
	net.Conn
	g      *closeGate
	closed *atomic.Bool
}

func (s trackedStream) Close() error {
	s.g.wait()
	err := s.Conn.Close()
	s.closed.Store(true)
	return err
}

// TestCloseDuringCloseWaitsForTheFirst (lifecycle L2, otfabric
// standards/lifecycle.md: Close concurrent with Close): on a server and
// on a group, a second Close, called while the first one is still closing
// the application's stream, returns only once the first has returned, so
// that its caller does not go on with the connection still open. Until
// v1.27.0 the second Close saw the server closed and returned at once. In
// a synctest bubble: the second Close not returning is seen once every
// goroutine is blocked, the first one in the stream's Close.
func TestCloseDuringCloseWaitsForTheFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		// start returns ServeConn and Close.
		start func(t *testing.T) (serveConn func(io.ReadWriteCloser, net.Addr) error, closeFn func() error)
	}{
		{"server", func(t *testing.T) (func(io.ReadWriteCloser, net.Addr) error, func() error) {
			srv, err := New(WithMasters(1), WithCloseTimeout(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			return srv.ServeConn, srv.Close
		}},
		{"group", func(t *testing.T) (func(io.ReadWriteCloser, net.Addr) error, func() error) {
			a, err := New(WithAddress(10), WithMasters(1), WithCloseTimeout(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			b, err := New(WithAddress(11), WithMasters(1), WithCloseTimeout(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			g, err := NewGroup(a, b)
			if err != nil {
				t.Fatal(err)
			}
			return g.ServeConn, g.Close
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				serveConn, closeFn := tc.start(t)
				g := newCloseGate()
				var streamClosed atomic.Bool
				near, far := net.Pipe()
				defer func() { _ = far.Close() }()
				served := make(chan error, 1)
				go func() { served <- serveConn(trackedStream{Conn: near, g: g, closed: &streamClosed}, nil) }()
				synctest.Wait()
				first, second := make(chan struct{}), make(chan struct{})
				go func() { defer close(first); _ = closeFn() }()
				<-g.entered
				synctest.Wait()
				go func() { defer close(second); _ = closeFn() }()
				synctest.Wait()
				select {
				case <-second:
					t.Errorf("the second Close returned while the first was still closing the stream (closed %v)", streamClosed.Load())
				default:
				}
				g.open()
				<-second
				if !streamClosed.Load() {
					t.Error("the second Close returned before the stream was closed")
				}
				<-first
				if err := <-served; err != nil {
					t.Errorf("ServeConn after Close: %v", err)
				}
			})
		})
	}
}
