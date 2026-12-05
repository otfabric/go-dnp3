// SPDX-License-Identifier: MIT

package workers

import (
	"testing"
	"time"
)

// TestGroup: Wait returns once every goroutine ended; WaitUntil returns
// at its deadline, or at once when at most keep count, with the number
// that count then, which Left goes on counting until they end.
func TestGroup(t *testing.T) {
	var g Group
	release := make(chan struct{})
	for range 3 {
		g.Go(func() { <-release })
	}
	if n := g.Left(); n != 0 {
		t.Fatalf("Left before WaitUntil: %d", n)
	}
	expired := make(chan time.Time)
	close(expired)
	if n := g.WaitUntil(1, expired); n != 3 {
		t.Fatalf("WaitUntil(1) at its deadline: %d, want 3", n)
	}
	if n := g.Left(); n != 3 {
		t.Fatalf("Left after WaitUntil: %d, want 3", n)
	}
	close(release)
	g.Wait()
	if n := g.Left(); n != 0 {
		t.Fatalf("Left after they ended: %d", n)
	}
	// keep stops the wait at a goroutine inside the application's code
	// only.
	inApp, leave := make(chan struct{}), make(chan struct{})
	g.Add(1)
	waited := make(chan int, 1)
	go func() { waited <- g.WaitUntil(1, nil) }()
	select {
	case n := <-waited:
		t.Fatalf("WaitUntil(1) returned %d for a goroutine outside the application's code", n)
	case <-time.After(20 * time.Millisecond):
	}
	go g.App(func() { close(inApp); <-leave })
	<-inApp
	if n := <-waited; n != 1 {
		t.Fatalf("WaitUntil(1) with one inside the application's code: %d, want 1", n)
	}
	close(leave)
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

// TestDetached: Close reports those running as abandoned at once, and a
// goroutine that starts after Close as it starts; Left counts them until
// they end.
func TestDetached(t *testing.T) {
	var abandoned int
	d := NewDetached(func(n int) { abandoned += n })
	d.Start()
	d.Start()
	d.Done()
	if d.Left() != 0 || abandoned != 0 {
		t.Fatalf("before Close: Left %d, abandoned %d", d.Left(), abandoned)
	}
	d.Close()
	if d.Left() != 1 || abandoned != 1 {
		t.Fatalf("after Close: Left %d, abandoned %d, want 1, 1", d.Left(), abandoned)
	}
	d.Start()
	if d.Left() != 2 || abandoned != 2 {
		t.Fatalf("started after Close: Left %d, abandoned %d, want 2, 2", d.Left(), abandoned)
	}
	d.Done()
	d.Done()
	if d.Left() != 0 {
		t.Fatalf("Left %d after they ended", d.Left())
	}
	var nilD *Detached
	nilD.Start()
	nilD.Done()
}
