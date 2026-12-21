// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
)

// TestSyncWaitsForTheHandler: Sync after Connect returns once the Handler
// has returned from the responses of the startup sequence, also when it is
// slow; before that it waits, until its context ends.
func TestSyncWaitsForTheHandler(t *testing.T) {
	_, addr := outstation(t)
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	var mu sync.Mutex
	seen := map[string]bool{}
	c, err := Dial(testCtx(t), addr, WithAddresses(1, 10), WithHandler(HandlerFunc(func(_ ResponseInfo, ms []Measurement) {
		<-release
		mu.Lock()
		defer mu.Unlock()
		for _, m := range ms {
			seen[m.GV.String()] = true
		}
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := c.Sync(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Sync with the Handler held: %v", err)
	}
	once.Do(func() { close(release) })
	if err := c.Sync(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) < 2 {
		t.Fatalf("Sync returned with the Handler given %v of the startup's integrity poll", seen)
	}
}

// TestSyncFromAHandler: from the Handler Sync would wait for itself: it
// fails with ErrBusy at once.
func TestSyncFromAHandler(t *testing.T) {
	_, addr := outstation(t)
	var c *Client
	ready := make(chan struct{})
	got := make(chan error, 8)
	c, err := Dial(testCtx(t), addr, WithAddresses(1, 10), WithHandler(HandlerFunc(func(ResponseInfo, []Measurement) {
		<-ready
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		select {
		case got <- c.Sync(ctx):
		default:
		}
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	close(ready)
	select {
	case err := <-got:
		if !errors.Is(err, dnp3.ErrBusy) {
			t.Fatalf("Sync from the Handler: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the Handler was not called")
	}
}

// TestSyncAfterClose: a closed client delivers nothing more.
func TestSyncAfterClose(t *testing.T) {
	_, addr := outstation(t)
	c, err := Dial(testCtx(t), addr, WithAddresses(1, 10))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Sync(testCtx(t)); !errors.Is(err, dnp3.ErrClosed) {
		t.Fatalf("Sync after Close: %v", err)
	}
}
