// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/link"
)

// laneMetrics blocks in OnFrameReceived or OnFramingError while the
// matching gate is shut, and counts the security-relevant calls made.
type laneMetrics struct {
	dnp3.NopMetrics
	frames, framing         chan struct{} // closed to let the calls return
	frameIn, framingIn      chan struct{}
	framingN, decodeN, late atomic.Int64
}

func newLaneMetrics() *laneMetrics {
	return &laneMetrics{frames: make(chan struct{}), framing: make(chan struct{}),
		frameIn: make(chan struct{}, 1), framingIn: make(chan struct{}, 1)}
}

func (m *laneMetrics) OnFrameReceived(net.Addr, *link.Frame, int) {
	select {
	case m.frameIn <- struct{}{}:
	default:
	}
	<-m.frames
}

func (m *laneMetrics) OnFramingError(net.Addr, error) {
	select {
	case m.framingIn <- struct{}{}:
	default:
	}
	<-m.framing
	m.framingN.Add(1)
}

func (m *laneMetrics) OnDecodeError(net.Addr, error)             { m.decodeN.Add(1) }
func (m *laneMetrics) OnTaskDropped(string)                      {}
func (m *laneMetrics) OnLateResponse(net.Addr, app.FunctionCode) { m.late.Add(1) }

func laneClient(t *testing.T, m *laneMetrics) *Client {
	t.Helper()
	c, err := New("127.0.0.1:1", WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// within fails the test unless cond holds within 3 seconds.
func within(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 3 seconds", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestSecurityMetricsAdmittedPastOrdinaryObservations (OBS-R03): with
// OnFrameReceived blocked and the ordinary lane full until it drops, the
// framing error, decode error and late response that follow are delivered,
// and only the ordinary count of drops moves.
func TestSecurityMetricsAdmittedPastOrdinaryObservations(t *testing.T) {
	m := newLaneMetrics()
	close(m.framing)
	c := laneClient(t, m)
	defer func() { close(m.frames); _ = c.Close() }()
	c.opts.metrics.OnFrameReceived(nil, &link.Frame{}, 10)
	<-m.frameIn
	for range logx.LaneDepth + 1 {
		c.opts.metrics.OnFrameReceived(nil, &link.Frame{}, 10)
	}
	if o := c.Observations(); o.Dropped != 1 || o.SecurityDropped != 0 {
		t.Fatalf("Observations %+v: want one ordinary drop", o)
	}
	c.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	c.opts.metrics.OnDecodeError(nil, errors.New("bad header"))
	c.cm.OnLateResponse(nil, app.FuncResponse)
	within(t, "the security-relevant calls", func() bool {
		return m.framingN.Load() == 1 && m.decodeN.Load() == 1 && m.late.Load() == 1
	})
	o := c.Observations()
	if o.Dropped != 1 || o.SecurityDropped != 0 || o.SecurityDelivered != 3 || o.Delivered < o.SecurityDelivered {
		t.Fatalf("Observations %+v: want 3 security calls delivered, the ordinary drop alone", o)
	}
}

// TestSecurityMetricsFloodBounded (OBS-R03): a consumer of the
// security-relevant calls that blocks under a flood of them holds at most
// SharedDepth, a share of the security lane; the rest are dropped at once and counted as security drops,
// and the ordinary calls are still delivered.
func TestSecurityMetricsFloodBounded(t *testing.T) {
	m := newLaneMetrics()
	close(m.frames)
	c := laneClient(t, m)
	defer func() { close(m.framing); _ = c.Close() }()
	c.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	<-m.framingIn
	const extra = 50
	start := time.Now()
	// The call in OnFramingError holds one place of the share.
	for range logx.SharedDepth - 1 + extra {
		c.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the flood took %v: the protocol path waited", d)
	}
	o := c.Observations()
	if o.SecurityDropped != extra || o.Dropped != extra {
		t.Fatalf("Observations %+v: want %d security drops, counted in the total", o, extra)
	}
	before := o.Delivered
	c.opts.metrics.OnFrameReceived(nil, &link.Frame{}, 10)
	within(t, "the ordinary call", func() bool { return c.Observations().Delivered > before })
}

// TestSecurityMetricsDiscardedAtClose (OBS-R03): a security-relevant call
// that comes after Close is not made and is counted as a security discard.
func TestSecurityMetricsDiscardedAtClose(t *testing.T) {
	m := newLaneMetrics()
	close(m.frames)
	close(m.framing)
	c := laneClient(t, m)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	c.cm.OnLateResponse(nil, app.FuncResponse)
	o := c.Observations()
	if o.SecurityDiscarded != 2 || o.Discarded < 2 || m.framingN.Load() != 0 || m.late.Load() != 0 {
		t.Fatalf("Observations %+v: want 2 security discards, none made", o)
	}
	if c.AbandonedRunning() != 0 {
		t.Fatalf("AbandonedRunning %d", c.AbandonedRunning())
	}
}

// settle waits until both lanes, the ordinary one and the security one,
// have made the calls handed to them so far.
func (c *Client) settle() {
	c.lane.Settle()
	c.sec.Settle()
	c.lane.Settle()
}

// TestCloseAbandonsBlockedSecurityMetric (OBS-R03, C4): Close does not
// wait past its bound for a security-relevant call that blocks; it counts
// the security lane's goroutine as abandoned, and AbandonedRunning reports
// it until the call returns.
func TestCloseAbandonsBlockedSecurityMetric(t *testing.T) {
	m := newLaneMetrics()
	close(m.frames)
	c := laneClient(t, m)
	var once sync.Once
	release := func() { once.Do(func() { close(m.framing) }) }
	defer release()
	c.opts.metrics.OnFramingError(nil, errors.New("bad CRC"))
	<-m.framingIn
	done := make(chan struct{})
	go func() { _ = c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while a security-relevant call blocks")
	}
	if c.Abandoned() != 1 || c.AbandonedRunning() != 1 {
		t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1, 1", c.Abandoned(), c.AbandonedRunning())
	}
	release()
	within(t, "the security lane's goroutine to end", func() bool { return c.AbandonedRunning() == 0 })
	if m.framingN.Load() != 1 {
		t.Fatalf("%d framing errors delivered, want 1", m.framingN.Load())
	}
}
