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
