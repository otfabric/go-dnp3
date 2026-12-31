// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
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
// standards/lifecycle.md: Close concurrent with Close): a second Close,
// called while the first one is still closing the application's stream,
// returns only once the first has returned, so that its caller does not
// go on with a connection still open. Until v1.27.0 the second Close saw
// the client closed and returned at once. In a synctest bubble: the
// second Close not returning is seen once every goroutine is blocked, the
// first one in the stream's Close.
func TestCloseDuringCloseWaitsForTheFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newCloseGate()
		var streamClosed atomic.Bool
		near, far := net.Pipe()
		o := newPipeOutstation(far, noAnswer)
		defer o.close()
		var once sync.Once
		open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
			var s io.ReadWriteCloser
			once.Do(func() { s = trackedStream{Conn: near, g: g, closed: &streamClosed} })
			if s == nil {
				return nil, nil, errors.New("one stream only")
			}
			return s, near.RemoteAddr(), nil
		}
		c, err := New("outstation", WithStream(open), WithStartup(Startup{}), WithAutoIntegrity(false),
			WithAutoEventPoll(false), WithCloseTimeout(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		first, second := make(chan struct{}), make(chan struct{})
		go func() { defer close(first); _ = c.Close() }()
		<-g.entered
		synctest.Wait()
		go func() { defer close(second); _ = c.Close() }()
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
		if n := c.Abandoned(); n != 0 {
			t.Errorf("Abandoned %d, want 0", n)
		}
	})
}
