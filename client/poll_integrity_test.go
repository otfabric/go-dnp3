// SPDX-License-Identifier: MIT

package client

import (
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
)

// TestAnIntegrityPollOfWithPoll: a WithPoll of classes 1, 2, 3 and 0 is an
// integrity poll, which an integrity poll queued for a restart or an
// overflow need not repeat; an event poll is not.
func TestAnIntegrityPollOfWithPoll(t *testing.T) {
	for _, tc := range []struct {
		classes   []int
		integrity bool
	}{{[]int{1, 2, 3, 0}, true}, {[]int{1, 2, 3}, false}} {
		_, addr := outstation(t)
		c, err := Dial(testCtx(t), addr, WithAddresses(1, 10), WithStartup(Startup{}), WithAutoIntegrity(false),
			WithPoll(Poll{Interval: 20 * time.Millisecond, Headers: app.ClassHeaders(tc.classes...)}))
		if err != nil {
			t.Fatal(err)
		}
		begun := c.rx.Load() + 1 // the next fragment received
		deadline := time.Now().Add(time.Second)
		for !c.integritySince(begun) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := c.integritySince(begun); got != tc.integrity {
			t.Errorf("a poll of classes %v counted as an integrity poll: %t", tc.classes, got)
		}
		_ = c.Close()
	}
}
