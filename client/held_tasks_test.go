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

	"github.com/otfabric/go-dnp3/app"
)

// fillHandlerQueue sends unsolicited responses numbered from first until
// the handler's queue is full, waiting after each until nothing moves.
func fillHandlerQueue(t *testing.T, c *Client, o *pipeOutstation, first int) {
	t.Helper()
	for i := first; i < first+maxNotices; i++ {
		o.send(unsolicitedNo(i, 0))
		synctest.Wait()
	}
	if !c.events.full() {
		t.Fatal("handler queue not full")
	}
}

// isQueued reports whether a task of name is queued.
func isQueued(c *Client, name string) bool {
	c.taskMu.Lock()
	defer c.taskMu.Unlock()
	return c.queued[name]
}

// recordingTask returns a task of name that counts its runs in ran.
func recordingTask(name string, ran *atomic.Int64) task {
	return task{name: name, run: func(context.Context) error {
		ran.Add(1)
		return nil
	}}
}

// TestHeldTaskForgottenAtClose: an automatic task held while the
// handler's queue is full is forgotten at Close: it does not run, and its
// name is no longer queued.
func TestHeldTaskForgottenAtClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		c, o := pipeClient(t, nil, WithHandler(HandlerFunc(func(ResponseInfo, []Measurement) { <-release })))
		fillHandlerQueue(t, c, o, 0)
		var ran atomic.Int64
		c.enqueue(context.Background(), recordingTask("held", &ran))
		synctest.Wait()
		if !isQueued(c, "held") || ran.Load() != 0 {
			t.Fatalf("task while the handler's queue is full: queued %v, %d runs; want held", isQueued(c, "held"), ran.Load())
		}
		_ = c.Close()
		close(release)
		synctest.Wait()
		if isQueued(c, "held") || ran.Load() != 0 {
			t.Fatalf("held task after Close: queued %v, %d runs; want forgotten", isQueued(c, "held"), ran.Load())
		}
	})
}

// TestHeldTaskWaitsOutAnEarlierRoom: the signal that the handler took a
// notice, given while no task was held, does not run a task held later
// while the queue is still full: the task runs once the handler takes
// the next notice.
func TestHeldTaskWaitsOutAnEarlierRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int64
		c, o := pipeClient(t, nil, WithHandler(HandlerFunc(func(ResponseInfo, []Measurement) {
			if calls.Add(1) > 1 {
				<-release
			}
		})))
		// The first notice is taken at once: its signal waits, as no task
		// is held.
		o.send(unsolicitedNo(0, 0))
		synctest.Wait()
		if len(c.events.room) != 1 {
			t.Fatal("no signal of the notice taken")
		}
		fillHandlerQueue(t, c, o, 1)
		var ran atomic.Int64
		c.enqueue(context.Background(), recordingTask("held", &ran))
		synctest.Wait()
		if ran.Load() != 0 {
			t.Fatal("held task ran on an earlier signal while the handler's queue was full")
		}
		if len(c.events.room) != 0 {
			t.Fatal("the earlier signal was not taken")
		}
		close(release)
		synctest.Wait()
		if ran.Load() != 1 || isQueued(c, "held") {
			t.Fatalf("held task once the handler caught up: %d runs, queued %v; want 1 run", ran.Load(), isQueued(c, "held"))
		}
	})
}

// TestHeldTaskEndsWithCloseDuringStartup: a held task that the handler's
// room releases while the startup sequence is still running waits for it,
// and Close ends that wait: the task does not run.
func TestHeldTaskEndsWithCloseDuringStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := net.Pipe()
		// The startup's integrity poll is not answered until the end.
		answer := make(chan struct{})
		o := newPipeOutstation(far, func(r *app.Fragment) []app.Header {
			if r.Function == app.FuncRead {
				<-answer
			}
			return nil
		})
		var once sync.Once
		open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
			var s io.ReadWriteCloser
			once.Do(func() { s = near })
			if s == nil {
				return nil, nil, errors.New("one stream only")
			}
			return s, near.RemoteAddr(), nil
		}
		step, quit := make(chan struct{}), make(chan struct{})
		c, err := New("outstation", WithStream(open), WithStartup(Startup{Integrity: true}),
			WithAutoIntegrity(false), WithAutoEventPoll(false), WithResponseTimeout(time.Hour),
			WithHandler(HandlerFunc(func(ResponseInfo, []Measurement) {
				select {
				case <-step:
				case <-quit:
				}
			})))
		if err != nil {
			t.Fatal(err)
		}
		connected := make(chan error, 1)
		go func() { connected <- c.Connect(context.Background()) }()
		synctest.Wait()
		if o.requests.Load() != 1 {
			t.Fatalf("%d requests, want the startup's integrity poll", o.requests.Load())
		}
		fillHandlerQueue(t, c, o, 0)
		var ran atomic.Int64
		c.enqueue(context.Background(), recordingTask("held", &ran))
		synctest.Wait()
		// The handler takes one notice: there is room, and the held task
		// waits for the startup sequence.
		step <- struct{}{}
		synctest.Wait()
		if isQueued(c, "held") || ran.Load() != 0 {
			t.Fatalf("held task given room during the startup sequence: queued %v, %d runs; want waiting", isQueued(c, "held"), ran.Load())
		}
		_ = c.Close()
		close(quit)
		close(answer)
		if err := <-connected; err == nil {
			t.Fatal("Connect succeeded after Close during the startup sequence")
		}
		o.close()
		synctest.Wait()
		if ran.Load() != 0 {
			t.Fatalf("held task ran %d times after Close", ran.Load())
		}
	})
}
