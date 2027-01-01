// SPDX-License-Identifier: MIT

package client

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/secauth"
)

// TestIINOrderedByReception: what the master records of the internal
// indications is ordered by when the fragments were received, not by when
// their goroutines handled them. An outstation reports a restart (IIN1.7)
// or NEED_TIME (IIN1.4) in an unsolicited response received right after
// its answer to a startup request; the request's goroutine handles that
// answer only after the session's goroutine handled the unsolicited
// response. The older answer does not replace what the unsolicited
// response reported, and the startup step it answers does not count as
// done after it:
//
//   - a restart is answered by the restart procedure of IEEE 1815-2012
//     clause 5.1.1.1.2 Rule 2: IIN1.7 cleared (WRITE), an integrity poll
//     (READ) and, since the restart disabled unsolicited responses (clause
//     5.1.1.1.1 Rule 3), ENABLE_UNSOLICITED again;
//   - NEED_TIME is answered by a time synchronization (clause 4.5.5; LAN
//     procedure: RECORD_CURRENT_TIME).
func TestIINOrderedByReception(t *testing.T) {
	restart := func(c *Client) bool {
		c.proc.mu.Lock()
		defer c.proc.mu.Unlock()
		return c.proc.restartAt != 0
	}
	needTime := func(c *Client) bool { return c.needTime.Load() }
	for _, tc := range []struct {
		name      string
		after     app.FunctionCode // the request whose answer the report follows
		iin       app.IIN
		reported  func(*Client) bool
		integrity bool               // WithAutoIntegrity
		want      []app.FunctionCode // sent after the unsolicited response's CONFIRM
	}{
		{"restart after the ENABLE_UNSOLICITED answer", app.FuncEnableUnsolicited, app.IINDeviceRestart, restart, false,
			[]app.FunctionCode{app.FuncWrite, app.FuncEnableUnsolicited}},
		{"restart after the ENABLE_UNSOLICITED answer, with integrity polls", app.FuncEnableUnsolicited, app.IINDeviceRestart, restart, true,
			[]app.FunctionCode{app.FuncWrite, app.FuncRead, app.FuncEnableUnsolicited}},
		// The integrity poll is the last startup request here (no
		// ENABLE_UNSOLICITED after it), so only the poll's stamp decides
		// whether the restart procedure polls again.
		{"restart after the integrity poll's answer", app.FuncRead, app.IINDeviceRestart, restart, true,
			[]app.FunctionCode{app.FuncWrite, app.FuncRead}},
		{"NEED_TIME after the ENABLE_UNSOLICITED answer", app.FuncEnableUnsolicited, app.IINNeedTime, needTime, true,
			[]app.FunctionCode{app.FuncRecordCurrentTime}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The outstation goes on reporting the indication in every
			// response until a WRITE clears it (IIN1.7 by g80v1, NEED_TIME
			// by the time).
			reported, set := false, app.IIN(0)
			o := newSpecOutstation(t, func(req specFrag) [][]byte {
				if req.f.Function == app.FuncWrite {
					set = 0
				}
				resp := frag(ctl(true, true, false, req.f.Control.Seq), app.FuncResponse, set)
				if req.f.Function != tc.after || reported {
					return [][]byte{resp}
				}
				reported, set = true, tc.iin
				uns := frag(app.Control{FIR: true, FIN: true, CON: true, UNS: true}, app.FuncUnsolicitedResponse, tc.iin)
				return [][]byte{resp, uns}
			})
			startup := Startup{EnableUnsolicited: []int{1, 2, 3}}
			if tc.after == app.FuncRead {
				startup = Startup{DisableUnsolicited: true, Integrity: true}
			}
			c, err := New(o.addr, append([]Option{WithResponseTimeout(500 * time.Millisecond)}, append(specQuiet,
				WithStartup(startup), WithAutoClearRestart(true), WithAutoIntegrity(tc.integrity),
				WithTimeSync(TimeSyncLAN))...)...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			// The answer is reported once the session's goroutine has
			// reported the unsolicited response that arrived after it.
			c.mu.Lock()
			c.beforeIIN = func(fc app.FunctionCode) {
				if fc != tc.after {
					return
				}
				for deadline := time.Now().Add(3 * time.Second); !tc.reported(c) && time.Now().Before(deadline); {
					time.Sleep(time.Millisecond)
				}
			}
			c.mu.Unlock()
			if err := c.Connect(testCtx(t)); err != nil {
				t.Fatal(err)
			}
			o.waitLog(t, "the requests the report calls for", func(sent []specFrag) bool {
				var after []app.FunctionCode
				confirmed := false
				for _, f := range sent {
					switch {
					case f.f.Function == app.FuncConfirm && f.f.Control.UNS:
						confirmed = true
					case confirmed && f.f.Function != app.FuncConfirm:
						after = append(after, f.f.Function)
					}
				}
				for _, fc := range tc.want {
					if !slices.Contains(after, fc) {
						return false
					}
				}
				return true
			})
		})
	}
}

// TestIINReportOlderFragment: the indications of a fragment received
// before the latest one reported do not replace them: neither IIN1.7 nor
// NEED_TIME of the later fragment is undone by the earlier one.
func TestIINReportOlderFragment(t *testing.T) {
	c, err := New("127.0.0.1", WithAutoIntegrity(false), WithTimeSync(TimeSyncNone))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	older, newer := c.rx.Add(1), c.rx.Add(1)
	ctx := t.Context()
	c.onIIN(ctx, app.IINDeviceRestart|app.IINNeedTime, newer)
	c.onIIN(ctx, 0, older)
	if !c.needTime.Load() {
		t.Error("NEED_TIME of the later fragment undone by the earlier one")
	}
	if restart, _, _ := c.proc.restartToClear(); !restart {
		t.Error("IIN1.7 of the later fragment undone by the earlier one")
	}
	c.onIIN(ctx, 0, c.rx.Add(1))
	if c.needTime.Load() {
		t.Error("NEED_TIME kept after a later fragment without it")
	}
	if restart, _, _ := c.proc.restartToClear(); restart {
		t.Error("IIN1.7 kept after a later fragment without it")
	}
}

// TestRestartFirstReportedByStartupAnswer: when the first report of a
// restart (IIN1.7) is the answer to a startup step itself, the outstation
// had restarted before it answered, and the restart
// procedure (IEEE 1815-2012 clause 5.1.1.1.2 Rule 2) does not repeat that
// step: an outstation that has just started is polled once at connect,
// not twice, and unsolicited responses are enabled once.
func TestRestartFirstReportedByStartupAnswer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		startup Startup
		first   app.FunctionCode         // the request whose answer first reports IIN1.7
		want    map[app.FunctionCode]int // the requests counted, and how many of each
	}{
		{"the integrity poll's answer", Startup{Integrity: true}, app.FuncRead,
			map[app.FunctionCode]int{app.FuncRead: 1, app.FuncWrite: 1}},
		{"the ENABLE_UNSOLICITED answer", Startup{Integrity: true, EnableUnsolicited: []int{1, 2, 3}}, app.FuncEnableUnsolicited,
			map[app.FunctionCode]int{app.FuncEnableUnsolicited: 1, app.FuncWrite: 1}},
		// IIN1.7 stays set until the clear: the ENABLE_UNSOLICITED answer
		// reports the restart the integrity poll's answer reported first.
		{"the integrity poll's answer, again in the ENABLE_UNSOLICITED answer", Startup{Integrity: true, EnableUnsolicited: []int{1, 2, 3}}, app.FuncRead,
			map[app.FunctionCode]int{app.FuncRead: 1, app.FuncEnableUnsolicited: 1, app.FuncWrite: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := app.IIN(0)
			o := newSpecOutstation(t, func(req specFrag) [][]byte {
				if req.f.Function == tc.first {
					set = app.IINDeviceRestart
				}
				if req.f.Function == app.FuncWrite {
					set = 0
				}
				return [][]byte{frag(ctl(true, true, false, req.f.Control.Seq), app.FuncResponse, set)}
			})
			c, err := New(o.addr, append([]Option{WithResponseTimeout(500 * time.Millisecond)}, append(specQuiet,
				WithStartup(tc.startup), WithAutoClearRestart(true), WithAutoIntegrity(true))...)...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if err := c.Connect(testCtx(t)); err != nil {
				t.Fatal(err)
			}
			o.waitLog(t, "the clear", func([]specFrag) bool { return slices.Contains(o.requests(), app.FuncWrite) })
			// What the procedure sends after the clear, it sends at once.
			time.Sleep(300 * time.Millisecond)
			got := map[app.FunctionCode]int{}
			for _, fc := range o.requests() {
				if _, counted := tc.want[fc]; counted {
					got[fc]++
				}
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("requests %v, want %v of each", o.requests(), tc.want)
			}
		})
	}
}

// TestIINOfAnEarlierChannel: the internal indications of a fragment
// received before the channel began, and handled after it began (the FIN
// of a response whose request's goroutine ran late), report nothing of
// the new channel: they neither become its latest nor call for a restart
// procedure or a time synchronization on it.
func TestIINOfAnEarlierChannel(t *testing.T) {
	c, err := New("127.0.0.1", WithAutoIntegrity(true), WithAutoClearRestart(true), WithTimeSync(TimeSyncLAN))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	old := c.rx.Add(1)
	c.proc.reset(TimeSyncLAN, false, c.rx.Load()) // the new channel begins
	c.onIIN(t.Context(), app.IINDeviceRestart|app.IINNeedTime, old)
	if c.needTime.Load() {
		t.Error("NEED_TIME of an earlier channel's fragment recorded")
	}
	if restart, _, _ := c.proc.restartToClear(); restart {
		t.Error("IIN1.7 of an earlier channel's fragment recorded as the latest")
	}
	if at, _, _ := c.proc.lastRestart(); at != 0 {
		t.Errorf("restart of an earlier channel's fragment recorded at %d", at)
	}
	if n := len(c.tasks); n != 0 {
		t.Errorf("%d tasks queued for an earlier channel's fragment", n)
	}
	// A fragment of the new channel is reported as before.
	c.onIIN(t.Context(), app.IINDeviceRestart, c.rx.Add(1))
	if restart, _, _ := c.proc.restartToClear(); !restart {
		t.Error("IIN1.7 of the new channel's fragment not recorded")
	}
}

// TestRestartKeptAtItsFirstReport: IIN1.7 reported again while the
// outstation has not answered without it since is the same restart (IEEE
// 1815-2012 clause 5.1.1.1.2 Rule 2: it stays set until the master clears
// it); one reported after a response without it is a new restart, which
// calls for a session key change (clause 7.5.4.2) unless it is the one the
// channel's first responses report. The reports are ordered by when they
// were received, whatever the order they are handled in.
func TestRestartKeptAtItsFirstReport(t *testing.T) {
	type step struct {
		iin app.IIN
		rx  uint64
	}
	restart := app.IINDeviceRestart
	for _, tc := range []struct {
		name  string
		steps []step // in the order they are handled
		at    uint64 // the restart the procedure works from
		rekey bool   // a session key change is due
		last  restartClass
	}{
		{"the channel's first restart", []step{{restart, 1}}, 1, false, restartClass{queue: true}},
		{"reported again", []step{{restart, 1}, {restart, 2}}, 1, false, restartClass{queue: true}},
		{"reported again after a clear", []step{{restart, 1}, {restart, 2}, {0, 3}, {restart, 4}}, 4, true,
			restartClass{queue: true, newRestart: true}},
		{"reported twice after a clear", []step{{0, 1}, {restart, 2}, {restart, 3}}, 2, true, restartClass{queue: true}},
		// An application's response, handled on its request's goroutine
		// after a later unsolicited response.
		{"an older report handled late", []step{{restart, 5}, {restart, 7}, {restart, 9}, {restart, 8}}, 5, false, restartClass{queue: true}},
		{"the first report handled last", []step{{0, 1}, {restart, 6}, {restart, 5}}, 5, true, restartClass{queue: true}},
		{"an older report of an earlier restart handled late", []step{{restart, 1}, {0, 3}, {restart, 4}, {restart, 2}}, 4, true, restartClass{}},
		// The answer to the clear handled after the unsolicited response
		// of a new restart received after it.
		{"a new restart handled before the clear", []step{{restart, 1}, {restart, 9}, {restart, 11}, {0, 10}}, 11, true,
			restartClass{queue: true, requeue: true, newRestart: true}},
		// The response without IIN1.7 handled after the first report of a
		// restart received after it: IIN1.7 was set after it.
		{"a response without IIN1.7 older than the restart", []step{{restart, 5}, {0, 4}}, 5, true,
			restartClass{queue: true, newRestart: true}},
		{"a response without IIN1.7 older than a restart already new", []step{{0, 1}, {restart, 5}, {0, 4}}, 5, true, restartClass{}},
		// r1 c2 r3 c4 r5 handled as r5 r3 r1 c4 c2: the latest restart,
		// with a session key change.
		{"several late responses without IIN1.7", []step{{restart, 5}, {restart, 3}, {restart, 1}, {0, 4}, {0, 2}}, 5, true, restartClass{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p procState
			p.reset(TimeSyncNone, false, 0)
			var cl restartClass
			for _, s := range tc.steps {
				cl = p.classify(s.iin, s.rx, s.iin.Has(restart))
				p.report(s.iin, s.rx, s.iin.Has(restart), cl.newRestart, nil)
			}
			at, rekey, _ := p.lastRestart()
			if at != tc.at || cl != tc.last {
				t.Errorf("restart at %d, last report %+v; want %d, %+v", at, cl, tc.at, tc.last)
			}
			if rekey != tc.rekey {
				t.Errorf("session key change due %t, want %t", rekey, tc.rekey)
			}
		})
	}
}

// TestRestartRequeuedChangesTheKeys: a restart that a late response
// without IIN1.7 shows to be new queues the restart procedure again with
// the session key change it calls for (IEEE 1815-2012 clause 7.5.4.2).
func TestRestartRequeuedChangesTheKeys(t *testing.T) {
	c := authClient(t, secauth.User{Number: 1, UpdateKey: testUpdateKey})
	_ = c.Close() // the queued tasks stay for the test to see
	c.proc.reset(TimeSyncNone, false, 0)
	ctx := t.Context()
	c.onIIN(ctx, app.IINDeviceRestart, 1)
	c.onIIN(ctx, app.IINDeviceRestart, 3) // a new restart, handled before the clear's answer
	if _, rekey, _ := c.proc.lastRestart(); rekey {
		t.Fatal("session key change for the channel's first restart")
	}
	// The restart procedure queued so far runs (it is taken off the queue).
	c.taskMu.Lock()
	for len(c.tasks) > 0 {
		<-c.tasks
	}
	clear(c.queued)
	c.taskMu.Unlock()
	c.onIIN(ctx, 0, 2) // the clear's answer
	if at, rekey, _ := c.proc.lastRestart(); at != 3 || !rekey {
		t.Errorf("restart at %d, session key change %t; want 3, true", at, rekey)
	}
	c.taskMu.Lock()
	queued := c.queued["restart"]
	c.taskMu.Unlock()
	if !queued {
		t.Error("restart procedure not queued again by the clear's answer")
	}
	if s := c.SecurityStatistics(); s[secauth.StatRekeysDueToRestarts] != 1 {
		t.Errorf("rekeys due to restarts %d, want 1", s[secauth.StatRekeysDueToRestarts])
	}
}

// TestFragmentOfAnEarlierSession: a fragment that a channel that ended
// hands on after the client's session changed is dropped before it is
// numbered (Client.rx) or handed to a request.
func TestFragmentOfAnEarlierSession(t *testing.T) {
	c, err := New("127.0.0.1", WithAutoIntegrity(false), WithTimeSync(TimeSyncNone))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	c.mu.Lock()
	c.sess = new(channel.Session) // the current one; the fragment comes from none
	c.mu.Unlock()
	c.receive(nil, frag(app.Control{FIR: true, FIN: true, UNS: true}, app.FuncUnsolicitedResponse, app.IINDeviceRestart))
	if n := c.rx.Load(); n != 0 {
		t.Errorf("fragment of an earlier session numbered %d", n)
	}
	if restart, _, _ := c.proc.restartToClear(); restart {
		t.Error("IIN1.7 of an earlier session's fragment recorded")
	}
}

// TestUnsolicitedOfAnEarlierChannel: an unsolicited response numbered
// before the channel began is not remembered for the recognition of
// repeats (IEEE 1815-2012 clause 4.6.6 Rule 7): the new channel's first
// unsolicited response with the same sequence number and objects is
// processed.
func TestUnsolicitedOfAnEarlierChannel(t *testing.T) {
	c, err := New("127.0.0.1", WithAutoIntegrity(false), WithTimeSync(TimeSyncNone))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	data := frag(app.Control{FIR: true, FIN: true, UNS: true, Seq: 3}, app.FuncUnsolicitedResponse, 0)
	f, err := app.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	old := c.rx.Add(1)
	c.proc.reset(TimeSyncNone, false, c.rx.Load())
	c.receiveUnsolicited(t.Context(), nil, f, data, old)
	c.proc.mu.Lock()
	seen := c.proc.unsSeen
	c.proc.mu.Unlock()
	if seen {
		t.Error("unsolicited response of an earlier channel remembered as the last one")
	}
}
