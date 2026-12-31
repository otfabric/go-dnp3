// SPDX-License-Identifier: MIT

package leaktest

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// recorder is a testing.TB that keeps its cleanups and errors.
type recorder struct {
	testing.TB
	cleanups []func()
	errors   []string
}

func (r *recorder) Helper()          {}
func (r *recorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *recorder) Errorf(format string, a ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, a...))
}

func (r *recorder) finish() {
	for _, v := range slices.Backward(r.cleanups) {
		v()
	}
}

func shortWait(t *testing.T) {
	old := Wait
	Wait = 200 * time.Millisecond
	t.Cleanup(func() { Wait = old })
}

func TestNoLeak(t *testing.T) {
	shortWait(t)
	r := &recorder{TB: t}
	Check(r)
	done := make(chan struct{})
	go func() { <-done }()
	close(done) // the goroutine ends within Wait
	r.finish()
	if len(r.errors) != 0 {
		t.Fatalf("errors without a leak: %v", r.errors)
	}
}

func TestGoroutineLeak(t *testing.T) {
	shortWait(t)
	r := &recorder{TB: t}
	Check(r)
	stop := make(chan struct{})
	defer close(stop)
	go func() { <-stop }()
	r.finish()
	if len(r.errors) != 1 || !strings.Contains(r.errors[0], "goroutines after the test that were not running before") {
		t.Fatalf("errors %q, want the leaked goroutine", r.errors)
	}
}

func TestFDLeak(t *testing.T) {
	if _, ok := openFDs(); !ok {
		t.Skipf("no file descriptor count on %s", runtime.GOOS)
	}
	shortWait(t)
	r := &recorder{TB: t}
	Check(r)
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r.finish()
	if len(r.errors) != 1 || !strings.Contains(r.errors[0], "file descriptors after the test") {
		t.Fatalf("errors %q, want the open file", r.errors)
	}
}

// TestGoroutineLeakNotMasked: a goroutine that was running before the test
// and ends during it does not hide one the test leaves behind, as a count
// of goroutines would.
func TestGoroutineLeakNotMasked(t *testing.T) {
	shortWait(t)
	end := make(chan struct{})
	ended := make(chan struct{})
	go func() { <-end; close(ended) }()
	r := &recorder{TB: t}
	Check(r)
	close(end)
	<-ended
	stop := make(chan struct{})
	defer close(stop)
	go func() { <-stop }()
	r.finish()
	if len(r.errors) != 1 || !strings.Contains(r.errors[0], "goroutines after the test that were not running before") {
		t.Fatalf("errors %q, want the leaked goroutine", r.errors)
	}
}

// TestGoroutinesParsesIDs: the IDs are those of runtime.Stack, and a
// goroutine started now is among them.
func TestGoroutinesParsesIDs(t *testing.T) {
	before, _ := goroutines()
	stop := make(chan struct{})
	defer close(stop)
	started := make(chan struct{})
	go func() { close(started); <-stop }()
	<-started
	after, stacks := goroutines()
	if len(before) == 0 {
		t.Fatal("no goroutine found")
	}
	found := false
	for id := range after {
		if !strings.HasPrefix(string(stacks[id]), "goroutine "+strconv.FormatUint(id, 10)+" ") {
			t.Fatalf("stack of goroutine %d: %q", id, stacks[id])
		}
		if !before[id] && strings.Contains(string(stacks[id]), "TestGoroutinesParsesIDs") {
			found = true
		}
	}
	if !found {
		t.Fatal("the goroutine started is not among the IDs")
	}
}

// TestParseStacks: only parts that open as a goroutine's stack count.
func TestParseStacks(t *testing.T) {
	dump := "goroutine 7 [running]:\nmain.f()\n\ngarbage\n\ngoroutine x [select]:\n\ngoroutine 12 [chan receive]:\nmain.g()"
	ids, stacks := parseStacks([]byte(dump))
	if len(ids) != 2 || !ids[7] || !ids[12] {
		t.Fatalf("ids %v", ids)
	}
	if !strings.HasSuffix(string(stacks[12]), "main.g()") {
		t.Fatalf("stack of 12: %q", stacks[12])
	}
}
