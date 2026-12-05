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

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

func binaryInput0(*app.Fragment) []app.Header {
	return []app.Header{app.Indexed(app.G1V2, app.Object{Index: 0, Value: app.Binary{Value: true, Flags: app.FlagOnline}})}
}

// TestApplicationResponsesBoundedWithGap (C6): while the Handler blocks,
// the responses to the application's own requests that it holds are
// bounded; those not handed to it are counted in ResponseInfo.Missed of
// the next, and each request's Result has its response.
func TestApplicationResponsesBoundedWithGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		var mu sync.Mutex
		var infos []ResponseInfo
		c, _ := pipeClient(t, binaryInput0, WithHandler(HandlerFunc(func(info ResponseInfo, _ []Measurement) {
			once.Do(func() { <-release })
			mu.Lock()
			infos = append(infos, info)
			mu.Unlock()
		})))
		const reads = 500
		for range reads {
			res, err := c.Read(context.Background(), app.AllObjects(app.G1V0))
			if err != nil || len(res.Fragments) != 1 {
				t.Fatalf("READ: %v", err)
			}
		}
		c.events.mu.Lock()
		held := c.events.held
		c.events.mu.Unlock()
		if held > maxNotices {
			t.Fatalf("%d notices held for a blocked Handler, want at most %d", held, maxNotices)
		}
		close(release)
		synctest.Wait()
		// One more, delivered after the gap: it carries the count.
		if _, err := c.Read(context.Background(), app.AllObjects(app.G1V0)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		missed := 0
		for _, in := range infos {
			missed += in.Missed
		}
		if len(infos)+missed != reads+1 {
			t.Fatalf("%d fragments handed to the Handler and %d counted missed, want %d in all", len(infos), missed, reads+1)
		}
		if missed == 0 {
			t.Fatal("no fragment counted as missed")
		}
	})
}

// TestStateChangesCoalesced (C6, C8): while the state handler blocks, a
// reconnect loop that keeps failing leaves one state change waiting, the
// latest, not one per attempt.
func TestStateChangesCoalesced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		var last atomic.Value
		c, o := pipeClient(t, binaryInput0,
			WithReconnect(Reconnect{MinDelay: time.Second, MaxDelay: time.Second}),
			WithStateHandler(func(s dnp3.State, err error) {
				once.Do(func() { <-release })
				last.Store(s)
			}))
		o.close() // the outstation hangs up; the opener refuses further streams
		time.Sleep(2000 * time.Second)
		synctest.Wait()
		c.events.mu.Lock()
		held := c.events.held
		c.events.mu.Unlock()
		close(release)
		synctest.Wait()
		if held > 2 {
			t.Fatalf("2000 s of failing reconnects with the state handler blocked: %d notices held, want at most 2", held)
		}
		if s, _ := last.Load().(dnp3.State); s != dnp3.StateConnecting {
			t.Fatalf("last state delivered %v, want the latest, connecting", s)
		}
	})
}

type frameGate struct {
	dnp3.NopMetrics
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (m *frameGate) OnFrameReceived(net.Addr, *link.Frame, int) {
	if m.armed.CompareAndSwap(true, false) {
		close(m.entered)
		<-m.release
	}
}

// TestReceiveMetricsHoldNoRequest (C1): a Metrics.OnFrameReceived
// that blocks on a frame of the outstation holds neither the channel's
// reader nor a request: the application's READ is answered meanwhile.
func TestReceiveMetricsHoldNoRequest(t *testing.T) {
	m := &frameGate{entered: make(chan struct{}), release: make(chan struct{})}
	c, o := pipeClient(t, binaryInput0, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	var relOnce sync.Once
	release := func() { relOnce.Do(func() { close(m.release) }) }
	defer release()
	m.armed.Store(true)
	go o.send(unsolicitedNo(0, 0))
	<-m.entered
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.Read(ctx, app.AllObjects(app.G1V0)); err != nil {
		t.Fatalf("READ while a receive metric blocks: %v", err)
	}
}

// TestCloseBoundedWhileOpenerBlocks (C11): Close returns within
// WithCloseTimeout while a StreamOpener of a reconnection blocks, and
// counts its goroutine as abandoned.
func TestCloseBoundedWhileOpenerBlocks(t *testing.T) {
	near, far := net.Pipe()
	o := newPipeOutstation(far, binaryInput0)
	var calls atomic.Int64
	entered, release := make(chan struct{}), make(chan struct{})
	open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
		if calls.Add(1) == 1 {
			return near, near.RemoteAddr(), nil
		}
		close(entered)
		<-release // ignores ctx
		return nil, nil, errors.New("late")
	}
	c, err := New("outstation", WithStream(open), WithStartup(Startup{}), WithAutoIntegrity(false), WithAutoEventPoll(false),
		WithReconnect(Reconnect{MinDelay: time.Millisecond}), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer close(release)
	o.close()
	<-entered
	done := make(chan struct{})
	go func() { _ = c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while a stream opener blocks")
	}
	if c.Abandoned() != 1 {
		t.Fatalf("Abandoned %d, want 1", c.Abandoned())
	}
}

// TestCloseAbandonsBlockedMetrics (C11): Close returns within
// WithCloseTimeout while a metric blocks, counts the goroutine that
// delivers the observations as abandoned, and discards and counts those
// that wait.
func TestCloseAbandonsBlockedMetrics(t *testing.T) {
	m := &frameGate{entered: make(chan struct{}), release: make(chan struct{})}
	c, o := pipeClient(t, binaryInput0, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	var relOnce sync.Once
	release := func() { relOnce.Do(func() { close(m.release) }) }
	defer release()
	m.armed.Store(true)
	go o.send(unsolicitedNo(0, 0))
	<-m.entered
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.Read(ctx, app.AllObjects(app.G1V0)); err != nil { // its metrics wait
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while a metric blocks")
	}
	if c.Abandoned() != 1 || c.AbandonedRunning() != 1 {
		t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1, 1", c.Abandoned(), c.AbandonedRunning())
	}
	if obs := c.Observations(); obs.Discarded == 0 || obs.Dropped != 0 {
		t.Fatalf("observations %+v, want the waiting ones discarded", obs)
	}
	release()
	c.lane.Settle()
	if c.AbandonedRunning() != 0 {
		t.Fatalf("AbandonedRunning %d after the metric returned", c.AbandonedRunning())
	}
}

// TestCloseFromHandler (C4): Close called from the Handler returns
// without waiting for the goroutine it is called on, which it counts as
// abandoned (since v1.24.0), and that goroutine delivers the last state
// change once the Handler returns.
func TestCloseFromHandler(t *testing.T) {
	var c *Client
	closed := make(chan struct{})
	var states []dnp3.State
	var mu sync.Mutex
	c, _ = pipeClient(t, binaryInput0, WithCloseTimeout(MaxCloseTimeout),
		WithHandler(HandlerFunc(func(ResponseInfo, []Measurement) {
			_ = c.Close()
			close(closed)
		})),
		WithStateHandler(func(s dnp3.State, _ error) { mu.Lock(); states = append(states, s); mu.Unlock() }))
	if _, err := c.Read(context.Background(), app.AllObjects(app.G1V0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close from the Handler waited for its own goroutine")
	}
	if c.Abandoned() != 1 {
		t.Fatalf("Abandoned %d, want 1", c.Abandoned())
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.AbandonedRunning() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := c.AbandonedRunning(); n != 0 {
		t.Fatalf("AbandonedRunning %d after the Handler returned", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) == 0 || states[len(states)-1] != dnp3.StateDisconnected {
		t.Fatalf("states %v, want the last disconnected", states)
	}
}

// TestCloseTimeoutOption: WithCloseTimeout takes positive durations only.
func TestCloseTimeoutOption(t *testing.T) {
	if _, err := New("127.0.0.1", WithCloseTimeout(-time.Second)); !errors.Is(err, dnp3.ErrInvalidOption) {
		t.Fatalf("WithCloseTimeout(-1s): %v", err)
	}
}

// TestOperateWithoutResponseOutcomeUnknown (C7): a control that was sent and
// got no response fails with dnp3.ErrOutcomeUnknown as well as
// dnp3.ErrTimeout; a SELECT without response, and a control that was not
// sent, do not.
func TestOperateWithoutResponseOutcomeUnknown(t *testing.T) {
	addr := silent(t)
	c, err := Dial(testCtx(t), addr, WithResponseTimeout(50*time.Millisecond), WithStartup(Startup{}),
		WithAutoIntegrity(false), WithAutoEventPoll(false))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []CommandMode{DirectOperate, DirectOperateNoAck} {
		_, err = c.Operate(testCtx(t), mode, CROB(0, app.OpLatchOn, 0, 0))
		if mode == DirectOperateNoAck {
			if err != nil {
				t.Fatalf("DIRECT_OPERATE_NO_ACK: %v", err)
			}
			continue
		}
		if !errors.Is(err, dnp3.ErrOutcomeUnknown) || !errors.Is(err, dnp3.ErrTimeout) {
			t.Fatalf("%v unanswered: %v, want dnp3.ErrOutcomeUnknown and dnp3.ErrTimeout", mode, err)
		}
	}
	_, err = c.Operate(testCtx(t), SelectBeforeOperate, CROB(0, app.OpLatchOn, 0, 0))
	if !errors.Is(err, dnp3.ErrTimeout) || errors.Is(err, dnp3.ErrOutcomeUnknown) {
		t.Fatalf("SELECT unanswered: %v, want dnp3.ErrTimeout only", err)
	}
	_ = c.Close()
	_, err = c.Operate(testCtx(t), DirectOperate, CROB(0, app.OpLatchOn, 0, 0))
	if err == nil || errors.Is(err, dnp3.ErrOutcomeUnknown) {
		t.Fatalf("control on a closed client: %v, want an error without dnp3.ErrOutcomeUnknown", err)
	}
}
