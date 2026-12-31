// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
)

// hardeningPipeClient connects a client over net.Pipe to a scripted
// outstation, so that it runs in a synctest bubble: answer is called with
// each request the client sends, confirmations left out.
func hardeningPipeClient(t *testing.T, answer func(req *app.Fragment, s *channel.Session), opts ...Option) *Client {
	t.Helper()
	near, far := net.Pipe()
	ch := channel.New(far, channel.Config{})
	reqs := make(chan *app.Fragment, 64)
	var sess *channel.Session
	sess = ch.AddSession(channel.SessionConfig{Local: 10, Remote: 1, OnFragment: func(raw []byte, _ link.Address) {
		f, err := app.Decode(raw)
		if err != nil || f.Function == app.FuncConfirm {
			return
		}
		reqs <- f
	}})
	ch.Start()
	go func() {
		for {
			select {
			case r := <-reqs:
				answer(r, sess)
			case <-ch.Done():
				return
			}
		}
	}()
	var once sync.Once
	open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
		var s io.ReadWriteCloser
		once.Do(func() { s = near })
		if s == nil {
			return nil, nil, errors.New("one stream only")
		}
		return s, near.RemoteAddr(), nil
	}
	c, err := New("outstation", append([]Option{WithStream(open)}, append(specQuiet, opts...)...)...)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Close()
		ch.Close(nil)
		<-ch.Done()
	})
	return c
}

// TestHardeningRepeatedFragmentBounded: IEEE 1815-2012 Table 6-2 rows 8
// and 14 restart the fragment timer on a repeat of the last fragment
// accepted, and clause 4.3 Rule 17 forbids an outstation to retry a
// solicited response. A fragment repeated every 4 seconds restarts the 5
// second response timeout at most maxRestarts times: the request fails
// with dnp3.ErrTimeout instead of staying pending as long as the repeats
// go on.
func TestHardeningRepeatedFragmentBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop := make(chan struct{})
		c := hardeningPipeClient(t, func(req *app.Fragment, s *channel.Session) {
			first := []byte{0x80 | req.Control.Seq&0x0F, byte(app.FuncResponse), 0, 0} // FIR, no FIN
			for {
				_ = s.Send(context.Background(), first)
				select {
				case <-time.After(4 * time.Second):
				case <-stop:
					return
				}
			}
		}, WithResponseTimeout(5*time.Second))
		defer close(stop)
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			_, err := c.Read(context.Background(), app.ClassHeaders(0)...)
			done <- err
		}()
		select {
		case err := <-done:
			// The first fragment at 0 s, restarts by the repeats at 4, 8
			// and 12 s, none at 16 s: the timeout passes at 17 s.
			if !errors.Is(err, dnp3.ErrTimeout) {
				t.Fatalf("Read: %v, want dnp3.ErrTimeout", err)
			}
			if d := time.Since(start); d > 5*time.Second+maxRestarts*4*time.Second {
				t.Fatalf("Read failed after %v", d)
			}
		case <-time.After(60 * time.Second):
			t.Fatal("request still pending after 60 s with a 5 s response timeout")
		}
	})
}
