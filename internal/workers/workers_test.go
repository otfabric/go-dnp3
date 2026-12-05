// SPDX-License-Identifier: MIT

package workers

import (
	"testing"
	"time"
)

// TestGroup: Wait returns once every goroutine ended; WaitUntil returns
// at its deadline with the number beyond keep, and at once when at most
// keep count.
func TestGroup(t *testing.T) {
	var g Group
	release := make(chan struct{})
	for range 3 {
		g.Go(func() { <-release })
	}
	if n := g.WaitUntil(3, nil); n != 0 {
		t.Fatalf("WaitUntil(3): %d", n)
	}
	expired := make(chan time.Time)
	close(expired)
	if n := g.WaitUntil(1, expired); n != 2 {
		t.Fatalf("WaitUntil(1) at its deadline: %d, want 2", n)
	}
	close(release)
	g.Wait()
	g.Add(1)
	done := make(chan struct{})
	go func() { g.Wait(); close(done) }()
	time.Sleep(10 * time.Millisecond)
	g.Done()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after Done")
	}
}
