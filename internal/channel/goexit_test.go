// SPDX-License-Identifier: MIT

package channel

import (
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/link"
)

// exitingStream is a stream whose Read ends the goroutine.
type exitingStream struct{ net.Conn }

func (s exitingStream) Read([]byte) (int, error) {
	runtime.Goexit()
	return 0, nil
}

// TestReaderGoexitClosesChannel: a stream whose Read ends the reader's
// goroutine closes the channel, with dnp3.ErrCallbackExited.
func TestReaderGoexitClosesChannel(t *testing.T) {
	a, _ := tcpPair(t)
	ch := New(exitingStream{a}, Config{ID: 7})
	ch.Start()
	select {
	case <-ch.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("channel not closed after its reader ended")
	}
	if !errors.Is(ch.Err(), dnp3.ErrCallbackExited) || !errors.Is(ch.Err(), dnp3.ErrConnectionLost) {
		t.Fatalf("Err %v", ch.Err())
	}
	if ch.ID() != 7 || ch.Stream() == nil {
		t.Fatal("ID or Stream")
	}
}

// TestSessionGoexitClosesChannel: a fragment handler that ends the
// session's goroutine closes the channel.
func TestSessionGoexitClosesChannel(t *testing.T) {
	a, b := tcpPair(t)
	out := New(a, Config{})
	out.AddSession(SessionConfig{Local: 10, Remote: 1, OnFragment: func([]byte, link.Address) { runtime.Goexit() }})
	out.Start()
	m := New(b, Config{})
	s := m.AddSession(SessionConfig{Local: 1, Remote: 10, Master: true})
	m.Start()
	defer m.Close(nil)
	_ = s.Send(context.Background(), []byte{0xC0, 0x01})
	select {
	case <-out.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("channel not closed after its session ended")
	}
	if !errors.Is(out.Err(), dnp3.ErrCallbackExited) {
		t.Fatalf("Err %v", out.Err())
	}
}
