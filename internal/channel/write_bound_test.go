// SPDX-License-Identifier: MIT

package channel

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
)

// stuckStream is a stream without write deadlines whose first Write
// blocks until the stream is closed.
type stuckStream struct {
	once    sync.Once
	entered chan struct{}
	closed  chan struct{}
	close   sync.Once
}

func newStuckStream() *stuckStream {
	return &stuckStream{entered: make(chan struct{}), closed: make(chan struct{})}
}

func (s *stuckStream) Read([]byte) (int, error) { <-s.closed; return 0, net.ErrClosed }
func (s *stuckStream) Write(b []byte) (int, error) {
	first := false
	s.once.Do(func() { first = true; close(s.entered) })
	if first {
		<-s.closed
		return 0, net.ErrClosed
	}
	return len(b), nil
}
func (s *stuckStream) Close() error { s.close.Do(func() { close(s.closed) }); return nil }

// TestWriteWithoutDeadlineBounded (C1): a Write of a stream without
// write deadlines that does not return holds the other writers of the
// channel for WriteTimeout at most: the channel is then closed, which
// closes the stream, and their writes fail. Close waits for no write.
func TestWriteWithoutDeadlineBounded(t *testing.T) {
	s := newStuckStream()
	ch := New(s, Config{WriteTimeout: 100 * time.Millisecond})
	a := ch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
	b := ch.AddSession(SessionConfig{Local: masterAddr + 1, Remote: outstationAddr, Master: true})
	ch.Start()
	defer ch.Close(nil)
	go func() { _ = a.SendUnconfirmed(context.Background(), payload(5)) }()
	<-s.entered
	done := make(chan error, 1)
	go func() { done <- b.SendUnconfirmed(context.Background(), payload(5)) }()
	select {
	case err := <-done:
		if !errors.Is(err, dnp3.ErrConnectionLost) && !errors.Is(err, dnp3.ErrClosed) {
			t.Fatalf("the other writer: %v, want the channel's failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the other writer waits for a Write that does not return")
	}
	if err := ch.Err(); !errors.Is(err, dnp3.ErrTimeout) {
		t.Fatalf("channel error %v, want dnp3.ErrTimeout", err)
	}
	select {
	case <-ch.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the channel did not stop")
	}
}

// deafStream is a stuckStream that takes write deadlines and ignores them.
type deafStream struct{ *stuckStream }

func (deafStream) SetWriteDeadline(time.Time) error { return nil }

// TestWriteIgnoringDeadlineBounded (C1): a stream that takes write
// deadlines but ignores them, and whose Write does not return, holds the
// channel's other writers for twice WriteTimeout at most: the channel is
// then closed with ErrTimeout. Before v1.26.0 only a stream without write
// deadlines had this bound.
func TestWriteIgnoringDeadlineBounded(t *testing.T) {
	s := deafStream{newStuckStream()}
	ch := New(s, Config{WriteTimeout: 50 * time.Millisecond})
	a := ch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
	b := ch.AddSession(SessionConfig{Local: masterAddr + 1, Remote: outstationAddr, Master: true})
	ch.Start()
	defer ch.Close(nil)
	go func() { _ = a.SendUnconfirmed(context.Background(), payload(5)) }()
	<-s.entered
	done := make(chan error, 1)
	go func() { done <- b.SendUnconfirmed(context.Background(), payload(5)) }()
	select {
	case err := <-done:
		if !errors.Is(err, dnp3.ErrConnectionLost) && !errors.Is(err, dnp3.ErrClosed) {
			t.Fatalf("the other writer: %v, want the channel's failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the other writer waits for a Write that ignores its deadline")
	}
	if err := ch.Err(); !errors.Is(err, dnp3.ErrTimeout) {
		t.Fatalf("channel error %v, want dnp3.ErrTimeout", err)
	}
}

// TestCloseWaitsForNoWrite (C11): Close of a channel whose write blocks
// returns at once, and the writers waiting for that write fail.
func TestCloseWaitsForNoWrite(t *testing.T) {
	s := newStuckStream()
	ch := New(s, Config{WriteTimeout: time.Hour})
	a := ch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
	b := ch.AddSession(SessionConfig{Local: masterAddr + 1, Remote: outstationAddr, Master: true})
	ch.Start()
	go func() { _ = a.SendUnconfirmed(context.Background(), payload(5)) }()
	<-s.entered
	done := make(chan error, 1)
	go func() { done <- b.SendUnconfirmed(context.Background(), payload(5)) }()
	time.Sleep(10 * time.Millisecond) // b waits for the write (ordering only)
	closed := make(chan struct{})
	go func() { ch.Close(nil); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waits for a write")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the waiting writer succeeded on a closed channel")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting writer did not return after Close")
	}
}

// TestNoWriteAfterClose: a closed channel takes no write, also when its
// write lock is free.
func TestNoWriteAfterClose(t *testing.T) {
	ch := New(newStuckStream(), Config{})
	ch.Start()
	ch.Close(nil)
	for range 128 {
		if ch.acquireWrite() {
			t.Fatal("a closed channel took a write")
		}
	}
	select {
	case ch.wmu <- struct{}{}:
	default:
		t.Fatal("the write lock is held after a refused write")
	}
}
