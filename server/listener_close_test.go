// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/leaktest"
)

// appListener is a listener of the application: Accept waits until Close,
// and Close calls close, when set, after it has stopped Accept.
type appListener struct {
	accepting chan struct{}
	done      chan struct{}
	once      sync.Once
	close     func()
}

func newAppListener(close func()) *appListener {
	return &appListener{accepting: make(chan struct{}, 1), done: make(chan struct{}), close: close}
}

func (l *appListener) Accept() (net.Conn, error) {
	select {
	case l.accepting <- struct{}{}:
	default:
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *appListener) Close() error {
	l.once.Do(func() { close(l.done) })
	if l.close != nil {
		l.close()
	}
	return nil
}

func (l *appListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000} }

// listenerTargets are the two types whose Close closes the application's
// listeners: Serve is served on a listener, ServeConn is an unrelated
// method that takes the lock Close takes, Close closes.
func listenerTargets(t *testing.T, opts ...Option) map[string]struct {
	serve     func(net.Listener) error
	serveConn func(net.Conn) error
	close     func() error
} {
	t.Helper()
	srv, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	member, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGroup(member)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]struct {
		serve     func(net.Listener) error
		serveConn func(net.Conn) error
		close     func() error
	}{
		"Server": {srv.Serve, func(c net.Conn) error { return srv.ServeConn(c, nil) }, srv.Close},
		"Group":  {g.Serve, func(c net.Conn) error { return g.ServeConn(c, nil) }, g.Close},
	}
}

// TestListenerCloseHoldsNoLock (C1): a Close of the application's
// listener that does not return yet holds no lock of the server or the
// group: ServeConn, which takes it, returns dnp3.ErrClosed meanwhile, and
// Close returns once the listener's Close does. Before the change: the
// listener was closed under the lock, and ServeConn waited for it.
func TestListenerCloseHoldsNoLock(t *testing.T) {
	for name, target := range listenerTargets(t) {
		t.Run(name, func(t *testing.T) {
			leaktest.Check(t)
			entered, release := make(chan struct{}), make(chan struct{})
			l := newAppListener(func() { close(entered); <-release })
			served := make(chan error, 1)
			go func() { served <- target.serve(l) }()
			<-l.accepting
			closed := make(chan error, 1)
			go func() { closed <- target.close() }()
			<-entered
			near, far := net.Pipe()
			defer func() { _ = far.Close() }()
			conn := make(chan error, 1)
			go func() { conn <- target.serveConn(near) }()
			select {
			case err := <-conn:
				if !errors.Is(err, dnp3.ErrClosed) {
					t.Errorf("ServeConn while a listener closes: %v, want dnp3.ErrClosed", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("ServeConn did not return while the listener's Close had not returned")
				defer func() {
					if err := <-conn; err != nil && !errors.Is(err, dnp3.ErrClosed) {
						t.Errorf("ServeConn: %v", err)
					}
				}()
			}
			close(release)
			if err := <-closed; err != nil {
				t.Errorf("Close: %v", err)
			}
			if err := <-served; err != nil {
				t.Errorf("Serve after Close: %v", err)
			}
		})
	}
}

// TestListenerCloseGoexit (C10): a Close of the application's listener
// that ends its goroutine (runtime.Goexit) leaves no lock held: the other
// listener is closed, its Serve returns, a connection being served ends,
// the exit is logged, and a later Close returns. Before v1.21.1: the lock
// stayed held, and the next method that takes it waited for ever. Since
// v1.24.0 the listeners are closed on a goroutine of their own, which the
// Goexit ends: Close returns.
func TestListenerCloseGoexit(t *testing.T) {
	logs := newCallbackLog()
	for name, target := range listenerTargets(t, WithLogger(logs.logger())) {
		t.Run(name, func(t *testing.T) {
			leaktest.Check(t)
			exiting := newAppListener(runtime.Goexit)
			other := newAppListener(nil)
			served := make(chan error, 2)
			for _, l := range []*appListener{exiting, other} {
				go func() { served <- target.serve(l) }()
				<-l.accepting
			}
			near, far := net.Pipe()
			defer func() { _ = far.Close() }()
			conn := make(chan error, 1)
			go func() { conn <- target.serveConn(near) }()
			// The connection is served once a frame of it is read.
			if _, err := far.Write(rlsBytes(t)); err != nil {
				t.Fatal(err)
			}
			ended := make(chan error, 1)
			go func() { ended <- target.close() }()
			select {
			case err := <-ended:
				if err != nil {
					t.Errorf("Close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Close did not return")
			}
			for range 2 {
				select {
				case err := <-served:
					if err != nil {
						t.Errorf("Serve after Close: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("a Serve did not return")
				}
			}
			select {
			case err := <-conn:
				if err != nil {
					t.Errorf("ServeConn after Close: %v, want nil", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the connection was not closed")
			}
			done := make(chan error, 1)
			go func() { done <- target.close() }()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("a later Close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a later Close did not return: a lock is held")
			}
			logs.wait(t, "net.Listener.Close", "")
		})
	}
}

func rlsBytes(t *testing.T) []byte {
	t.Helper()
	f := rls(10)
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
