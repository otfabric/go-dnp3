// SPDX-License-Identifier: MIT

package logx

import (
	"sync/atomic"
	"testing"
)

// TestLaneMemoryBoundedWhileSaturated: a Lane kept saturated, observations
// added as fast as they are delivered and never drained, keeps at most
// LaneDepth places: what waits is bounded, and so is the memory it waits
// in.
func TestLaneMemoryBoundedWhileSaturated(t *testing.T) {
	l := NewLane()
	entered, step := make(chan struct{}), make(chan struct{})
	var free atomic.Bool
	obs := func() {
		if free.Load() {
			return
		}
		entered <- struct{}{}
		<-step
	}
	l.Add(obs)
	<-entered // in hand; LaneDepth more wait
	for range LaneDepth {
		l.Add(obs)
	}
	for range 10 * LaneDepth {
		step <- struct{}{}
		<-entered // the next one is in hand: a place is free
		l.Add(obs)
	}
	l.mu.Lock()
	places := cap(l.queue)
	l.mu.Unlock()
	if places > LaneDepth {
		t.Errorf("a saturated lane keeps %d places, want at most %d", places, LaneDepth)
	}
	if s := l.Stats(); s.Dropped != 0 {
		t.Errorf("%d observations dropped", s.Dropped)
	}
	free.Store(true)
	step <- struct{}{}
	l.Settle()
	if s := l.Stats(); s.Delivered != 11*LaneDepth+1 {
		t.Errorf("%d observations delivered, want %d", s.Delivered, 11*LaneDepth+1)
	}
}
