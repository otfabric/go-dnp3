// SPDX-License-Identifier: MIT

package client

import (
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
)

// An outstation that goes on reporting class 1 events (IIN1.1) and
// answers every event poll with none, a class bit that stays set: the
// automatic event poll goes on, at most once per response timeout, not
// back to back.
func TestAStuckClassBitPacesTheAutomaticEventPoll(t *testing.T) {
	o := newSpecOutstation(t, func(req specFrag) [][]byte {
		return [][]byte{empty(req, app.IINClass1Events)}
	})
	c := specDial(t, o, WithStartup(Startup{}), WithAutoIntegrity(false), WithAutoClearRestart(false),
		WithTimeSync(TimeSyncNone), WithAutoEventPoll(true)) // a response timeout of 500 ms
	if _, err := c.Read(t.Context(), app.AllObjects(app.G30V0)); err != nil {
		t.Fatal(err)
	}
	reads := func() int {
		n := 0
		for _, fc := range o.requests() {
			if fc == app.FuncRead {
				n++
			}
		}
		return n
	}
	time.Sleep(1600 * time.Millisecond)
	// The READ, the first event poll and the one its own response queued
	// back to back, then one per 500 ms: about 6 in 1.6 s.
	if n := reads(); n < 4 || n > 8 {
		t.Fatalf("%d READs in 1.6 s with a stuck class bit", n)
	}
}

// A response that brings objects the Handler is not given as
// measurements, a file event for one, still brought events: it lifts the
// pacing, as measurements do.
func TestCarriesObjects(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  *Result
		want bool
	}{
		{"no fragment", &Result{}, false},
		{"no header", &Result{Fragments: []*app.Fragment{{}, {}}}, false},
		{"a file event", &Result{Fragments: []*app.Fragment{{}, {Headers: []app.Header{{GV: app.G70V7}}}}}, true},
	} {
		if got := carriesObjects(tc.res); got != tc.want {
			t.Errorf("%s: carriesObjects = %t", tc.name, got)
		}
	}
}

// A class reported while an event poll is put off is polled with it: the
// classes of the polls put off are merged, not dropped.
func TestPutOffEventPollsMergeTheirClasses(t *testing.T) {
	c := &Client{}
	c.eventPollAfter(time.Hour, []int{1})
	c.eventPollAfter(time.Hour, []int{2, 3})
	c.taskMu.Lock()
	defer c.taskMu.Unlock()
	if c.eventPollTimer == nil || !c.eventPollTimer.Stop() {
		t.Fatal("no event poll put off")
	}
	if c.eventPollClasses != 1<<1|1<<2|1<<3 {
		t.Fatalf("classes put off: %08b", c.eventPollClasses)
	}
}
