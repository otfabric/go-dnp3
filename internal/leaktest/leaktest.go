// SPDX-License-Identifier: MIT

// Package leaktest checks that a test leaves no goroutines and, on Linux
// and macOS, no open file descriptors behind it. It is test
// infrastructure: no package of the library imports it outside its tests.
package leaktest

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

// Wait is how long the check waits for the goroutines and descriptors of
// a test to end after its cleanups have run.
var Wait = 5 * time.Second

// Check records the goroutines and open file descriptors now and
// registers a cleanup that fails t when, within Wait, a goroutine started
// since is still running, or the number of descriptors does not return to
// what it was. Goroutines are told apart by their IDs, not counted: a
// goroutine that was running before and ended during the test does not
// hide one the test left behind. Call it first in the test: cleanups run
// in the reverse order of their registration, so this one runs after the
// test's deferred calls and the cleanups registered after it, Close
// included. It must not be used in a parallel test, whose goroutines are
// counted with the others'.
func Check(t testing.TB) {
	t.Helper()
	warmUp()
	before, _ := goroutines()
	fds, countFDs := openFDs()
	t.Cleanup(func() {
		deadline := time.Now().Add(Wait)
		for {
			after, stacks := goroutines()
			leaked := 0
			for id := range after {
				if !before[id] {
					leaked++
				}
			}
			f, _ := openFDs()
			if leaked == 0 && (!countFDs || f <= fds) {
				return
			}
			if time.Now().After(deadline) {
				if leaked > 0 {
					var b bytes.Buffer
					for id := range after {
						if !before[id] {
							b.Write(stacks[id])
							b.WriteString("\n\n")
						}
					}
					t.Errorf("leaktest: %d goroutines after the test that were not running before:\n%s", leaked, b.Bytes())
				}
				if countFDs && f > fds {
					t.Errorf("leaktest: %d open file descriptors after the test, %d before", f, fds)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// goroutines returns the IDs of the running goroutines, and the stack of
// each, from runtime.Stack.
func goroutines() (map[uint64]bool, map[uint64][]byte) {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	return parseStacks(buf)
}

// parseStacks reads the dump of runtime.Stack(buf, true): stacks apart by
// a blank line, each opening with "goroutine <id> [<status>]:". A part
// that does not open so is skipped.
func parseStacks(buf []byte) (map[uint64]bool, map[uint64][]byte) {
	ids := map[uint64]bool{}
	stacks := map[uint64][]byte{}
	for _, st := range bytes.Split(buf, []byte("\n\n")) {
		var id uint64
		if _, err := fmt.Sscanf(string(st), "goroutine %d [", &id); err != nil {
			continue
		}
		ids[id] = true
		stacks[id] = st
	}
	return ids, stacks
}

// warmUp opens and closes a listener, so that the descriptors the network
// poller keeps once it has started are open before the count.
func warmUp() {
	if l, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		_ = l.Close()
	}
}

// openFDs returns the number of open file descriptors of the process and
// whether it could count them: on Linux and macOS, from /dev/fd. Other
// systems are not checked.
func openFDs() (int, bool) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return 0, false
	}
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return 0, false
	}
	return len(entries), true
}
