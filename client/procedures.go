// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
)

// procState is the state of the master procedures of IEEE 1815-2012 on
// the current channel.
type procState struct {
	// sendMu is held while a request is handed to the link layer and while
	// a received fragment is handled, so that the confirmation a fragment
	// asks for precedes the next request (clause 4.3 Rule 13). It is a
	// channel semaphore (Client.lockSend), so that a request waits for it
	// only until its context ends or the client closes. The application's
	// metrics are not called while it is held: their calls are handed to
	// the observation goroutine.
	sendMu chan struct{}

	// reportMu is held while the internal indications of a response are
	// reported (Client.onIIN), so that the reports are recorded one at a
	// time, each with the session key change it calls for.
	reportMu sync.Mutex

	mu sync.Mutex
	// iin are the internal indications of the outstation's latest response,
	// the one received last: iinRx is its receive number (Client.rx).
	iin   app.IIN
	iinRx uint64
	// begun is the receive number (Client.rx) of the last fragment
	// received before the channel began: a fragment of an earlier channel
	// that is handled after this one began reports nothing of it.
	begun uint64
	// unsSeen, unsSeq and unsObjects describe the last accepted unsolicited
	// response: its sequence number and the octets after its IIN, to
	// recognise a repeat (clause 4.6.6 Rule 7).
	unsSeen    bool
	unsSeq     uint8
	unsObjects []byte
	// sync is the procedure of automatic time synchronization on this
	// channel; auto is set when it is the client's own choice, which falls
	// back to the non-LAN procedure.
	sync TimeSync
	auto bool
	// enabled is the receive number (Client.rx) of the first fragment of
	// the response to the latest ENABLE_UNSOLICITED of the startup or
	// restart procedure.
	enabled uint64
	// restartAt is the receive number of the first report of the latest
	// restart (IIN1.7): IIN1.7 stays set until the master clears it, and
	// the reports of one restart are those after the latest response
	// without it, clearAt, in the order the fragments were received.
	// restartLast is the receive number of the latest report of IIN1.7.
	// rekey is set while a restart that calls for a session key change
	// waits for the restart procedure, and rekeyKey is the session key in
	// use when it was reported.
	restartAt   uint64
	restartLast uint64
	clearAt     uint64
	// runNew is set when the restart of restartAt was taken as one that
	// calls for a session key change (restartClass.newRestart).
	runNew   bool
	rekey    bool
	rekeyKey []byte

	// beforeClear, when set, is called by the restart procedure after its
	// session key change and before its clear step: a test seam, set
	// before the client connects and kept across channels. Nil outside
	// tests.
	beforeClear func()
}

// reset starts the state of a new channel; begun is the receive number
// (Client.rx) of the last fragment received before it.
func (p *procState) reset(sync TimeSync, auto bool, begun uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.iin, p.iinRx, p.begun = 0, begun, begun
	p.unsSeen, p.unsSeq, p.unsObjects = false, 0, nil
	p.sync, p.auto = sync, auto
	p.enabled = 0
	p.restartAt, p.restartLast, p.clearAt, p.runNew = 0, 0, begun, false
	p.rekey, p.rekeyKey = false, nil
}

func (p *procState) timeSync() (TimeSync, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sync, p.auto
}

func (p *procState) setTimeSync(s TimeSync) {
	p.mu.Lock()
	p.sync = s
	p.mu.Unlock()
}

// enabledSince reports whether the response to an ENABLE_UNSOLICITED of
// the startup or restart procedure was the fragment of receive number rx
// (Client.rx) or was received after it (integritySince says why the
// fragment itself counts).
func (p *procState) enabledSince(rx uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enabled >= rx
}

// setEnabled records that the response to an ENABLE_UNSOLICITED was
// received as fragment rx, its first: when it was received, not when its request
// returned, so that a restart reported in between is not taken as
// answered by it.
func (p *procState) setEnabled(rx uint64) {
	p.mu.Lock()
	p.enabled = max(p.enabled, rx)
	p.mu.Unlock()
}

// current reports whether the fragment of receive number rx (Client.rx)
// was received on the current channel. Under reportMu, as reset is, so
// that no channel begins before the fragment's report.
func (p *procState) current(rx uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return rx > p.begun
}

// restartClass is what a response's report means for the restart
// procedure (procState.classify).
type restartClass struct {
	// queue: the restart procedure runs for the report.
	queue bool
	// requeue: a response without IIN1.7 handled after a later report of
	// it shows that report to be a new restart.
	requeue bool
	// newRestart: the report shows a restart that calls for a session key
	// change (IEEE 1815-2012 clause 7.5.4.2): IIN1.7 set after a response
	// of the channel without it. The restart that a channel's first
	// responses report is the one the keys were changed for at connect.
	newRestart bool
}

// classify returns what the report of the indications iin of fragment rx
// would mean, with restart when they report a restart the restart
// procedure answers; report records it. Under reportMu, which orders the
// reports, so that report finds the state classify read.
//
// IIN1.7 stays set until the master clears it (clause 5.1.1.1.2 Rule 2
// step 2): the reports of IIN1.7 received after the latest response
// without it are one restart, kept at the first of them, so that the
// steps done since, such as an integrity poll of the startup sequence,
// are not repeated for it. Fragments are handled out of the order they
// were received in (a solicited response on its request's goroutine, an
// unsolicited one on the session's), so a response without IIN1.7 can be
// handled after a later report of it: that report is then a new restart,
// whose first report is not known; the latest is taken, which may repeat
// a step but misses none. One handled after the first report of a
// restart received after it makes that restart one that calls for a
// session key change. A report older than the latest response without
// IIN1.7 is of a restart already answered.
func (p *procState) classify(iin app.IIN, rx uint64, restart bool) restartClass {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.classifyLocked(iin, rx, restart)
}

func (p *procState) classifyLocked(iin app.IIN, rx uint64, restart bool) restartClass {
	switch {
	case restart && rx > p.clearAt:
		opens := p.restartAt <= p.clearAt
		return restartClass{queue: true, newRestart: opens && p.clearAt > p.begun}
	case restart || iin.Has(app.IINDeviceRestart) || rx <= p.clearAt:
		return restartClass{}
	case p.restartAt <= rx && p.restartLast > rx:
		return restartClass{queue: true, requeue: true, newRestart: true}
	case p.restartAt > rx && p.restartAt > p.clearAt && !p.runNew:
		// Every report of the open restart was received after this
		// response: IIN1.7 was set after it, a restart that calls for a
		// session key change, which its first report handled did not see.
		return restartClass{queue: true, newRestart: true}
	}
	return restartClass{}
}

// report records the internal indications of a response received as
// fragment rx (Client.rx) and what they mean for the restart procedure
// (classify): with rekey, the session key change a new restart calls for,
// and key, the session key in use. Both under one lock, so that a reader
// that sees IIN1.7 of a report also sees the session key change it calls
// for (IEEE 1815-2012 clause 5.1.1.1.2 Rule 2 step 1). The indications
// become the outstation's latest only when no fragment received after rx
// was reported before: latest says so. The caller checks first that the
// fragment was received on the current channel (current), under
// reportMu, which a new channel's reset takes as well.
func (p *procState) report(iin app.IIN, rx uint64, restart, rekey bool, key []byte) (latest bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cl := p.classifyLocked(iin, rx, restart)
	if latest = rx > p.iinRx; latest {
		p.iin, p.iinRx = iin, rx
	}
	switch {
	case restart:
		p.restartLast = max(p.restartLast, rx)
		if cl.queue {
			if p.restartAt > p.clearAt {
				p.restartAt = min(p.restartAt, rx)
			} else {
				p.restartAt, p.runNew = rx, cl.newRestart
			}
		}
	case !iin.Has(app.IINDeviceRestart) && rx > p.clearAt:
		p.clearAt = rx
		if cl.requeue {
			p.restartAt = p.restartLast
		}
		p.runNew = p.runNew || cl.newRestart
	}
	if rekey {
		p.rekey, p.rekeyKey = true, key
	}
	return latest
}

// lastRestart returns the receive number of the first report of the
// latest restart, and takes the session key change it calls for: whether one is
// due, and the session key in use when it was reported.
func (p *procState) lastRestart() (at uint64, rekey bool, key []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	at, rekey, key = p.restartAt, p.rekey, p.rekeyKey
	p.rekey, p.rekeyKey = false, nil
	return at, rekey, key
}

// restartToClear reports whether the outstation's latest response
// reports a restart (IIN1.7) and, when it does, takes the session key
// change waiting for the restart procedure, as lastRestart does: whether
// one is due, and the session key in use when it was reported.
func (p *procState) restartToClear() (restart, rekey bool, key []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.iin.Has(app.IINDeviceRestart) {
		return false, false, nil
	}
	rekey, key = p.rekey, p.rekeyKey
	p.rekey, p.rekeyKey = false, nil
	return true, rekey, key
}

// autoTimeSync returns the automatic time synchronization procedure of a
// channel over stream, and whether it is the client's own choice: that of
// WithTimeSync when set, otherwise the LAN procedure over a network
// connection and the non-LAN procedure over other streams (IEEE 1815-2012
// clauses 10.3.3.1 and 10.3.3.2).
func (c *Client) autoTimeSync(stream channel.Stream) (TimeSync, bool) {
	if c.opts.timeSyncSet {
		return c.opts.timeSync, false
	}
	if _, ok := stream.(net.Conn); ok {
		return TimeSyncLAN, true
	}
	return TimeSyncNonLAN, true
}

// unsContradicts reports whether the UNS bit of a response fragment
// contradicts its function code (IEEE 1815-2012 clause 4.2.2.4.4):
// outstations set it in unsolicited responses only.
func unsContradicts(f *app.Fragment) bool {
	switch f.Function {
	case app.FuncResponse:
		return f.Control.UNS
	case app.FuncUnsolicitedResponse:
		return !f.Control.UNS
	default:
		return false
	}
}

// receiveUnsolicited handles an unsolicited response (IEEE 1815-2012
// clause 4.6.6 and Table 6-3): it is confirmed at once when it asks for
// it, whatever the master is doing (Rule 6), and the state of its FIR and
// FIN bits is ignored (Rule 4). One with the sequence number of the
// previous one and the same octets after the IIN is a repeat (Rule 7) and
// is not processed again, unless it reports a restart (Table 6-3 row 8);
// one with the same sequence number and other octets is processed and,
// with WithAutoIntegrity, followed by an integrity poll (Table 6-3 row 5).
//
// While the handler's queue is full (maxNotices), an unsolicited response
// is neither processed nor confirmed, as one lost on the line: the
// outstation keeps its events and repeats it.
func (c *Client) receiveUnsolicited(ctx context.Context, sess *channel.Session, f *app.Fragment, data []byte, rx uint64) {
	if c.opts.handler != nil && c.events.full() {
		err := fmt.Errorf("%w: handler queue full (%d fragments), unsolicited response seq %d not taken", dnp3.ErrProtocol, maxNotices, f.Control.Seq)
		c.log.Warn("unsolicited response dropped", "error", err)
		if m := c.opts.metrics; m != nil {
			m.OnDecodeError(c.remoteAddr(), err)
		}
		return
	}
	if f.Control.CON {
		if c.opts.noUnsConfirm {
			c.log.Debug("unsolicited response not confirmed (WithUnsolicitedConfirm)", "seq", f.Control.Seq)
		} else {
			c.confirmResponse(ctx, sess, f, data, true)
		}
	}
	objects := data[4:] // app.Decode accepted it: the header and the IIN are there
	p := &c.proc
	p.mu.Lock()
	if rx <= p.begun {
		// Numbered before the channel began: what the new channel's
		// unsolicited responses repeat is theirs alone.
		p.mu.Unlock()
		return
	}
	sameSeq := p.unsSeen && p.unsSeq == f.Control.Seq
	repeat := sameSeq && bytes.Equal(p.unsObjects, objects)
	p.unsSeen, p.unsSeq, p.unsObjects = true, f.Control.Seq, objects
	p.mu.Unlock()
	if repeat && !f.IIN.Has(app.IINDeviceRestart) {
		c.log.Debug("repeated unsolicited response ignored", "seq", f.Control.Seq)
		return
	}
	c.events.response(f, fragmentCost(f, data), true, false)
	c.onIIN(ctx, f.IIN, rx)
	if sameSeq && !repeat && c.opts.autoIntegrity {
		c.log.Debug("new unsolicited response with the previous sequence number: integrity poll", "seq", f.Control.Seq)
		c.enqueueIntegrity(ctx, rx)
	}
}

// enqueueIntegrity queues the integrity poll that the fragment of receive
// number rx (Client.rx) calls for, skipped when one completed since with
// a response that began at that fragment or after it (integritySince).
func (c *Client) enqueueIntegrity(ctx context.Context, rx uint64) {
	queued := rx
	c.enqueue(ctx, task{name: "integrity", run: func(ctx context.Context) error {
		// An integrity poll that completed since, by the startup sequence,
		// the restart procedure or the application, already did what this
		// one would.
		if c.integritySince(queued) {
			return nil
		}
		_, err := c.IntegrityPoll(ctx)
		return err
	}})
}

// currentKey returns the control direction session key of the channel,
// nil without one.
func (c *Client) currentKey() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.auth.sessionKey
}

// sameKey reports whether a and b are the same session key, not merely
// equal: a session key change allocates a new one.
func sameKey(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// hasRestartSteps reports whether the restart procedure has a step to run
// with the client's options.
func (c *Client) hasRestartSteps() bool {
	o := c.opts
	return o.autoClearRestart || o.autoIntegrity || len(o.startup.EnableUnsolicited) > 0 ||
		(o.auth != nil && len(o.auth.UpdateKey) > 0)
}

// restartProcedure answers a restart of the outstation (IIN1.7) with the
// steps of IEEE 1815-2012 clause 5.1.1.1.2 Rule 2, in their order. It
// works from the first report of the latest restart, so that the
// procedure a report finds queued answers it: a step done since that report, by the
// startup sequence or an earlier run of the procedure, is not repeated.
//
//  1. with secure authentication and an update key, the session keys are
//     changed when the restart calls for it (restartRekey: IIN1.7 newly
//     set, within Max Rekeys Due to Restarts, clause 7.5.4.2), since the
//     restart lost them, unless they were changed since it was reported;
//  2. IIN1.7 is cleared (WithAutoClearRestart), while the outstation still
//     reports it;
//  3. the time is synchronized while the outstation reports NEED_TIME and
//     automatic time synchronization is on;
//  4. an integrity poll runs (WithAutoIntegrity);
//  5. unsolicited reporting is enabled again for the classes of
//     Startup.EnableUnsolicited, since the restart disabled it (clause
//     5.1.1.1.1 Rule 3).
//
// A step the outstation rejects (an IINError) is logged and the procedure
// goes on; a step without a valid response ends it. A restart reported
// during the procedure queues it again.
func (c *Client) restartProcedure(ctx context.Context) error {
	detected, rekey, key := c.proc.lastRestart()
	o := c.opts
	if rekey {
		if err := c.restartKeyChange(ctx, key); err != nil {
			return err
		}
	}
	if h := c.proc.beforeClear; h != nil {
		h()
	}
	if o.autoClearRestart {
		if err := c.clearRestartStep(ctx, "restart"); err != nil {
			return err
		}
	}
	if c.needTime.Load() {
		if err := c.procedureStep("restart", "time sync", c.autoSyncTime(ctx)); err != nil {
			return err
		}
	}
	if o.autoIntegrity && !c.integritySince(detected) {
		_, err := c.IntegrityPoll(ctx)
		if err := c.procedureStep("restart", "integrity poll", err); err != nil {
			return err
		}
	}
	if cl := o.startup.EnableUnsolicited; len(cl) > 0 && !c.proc.enabledSince(detected) {
		if err := c.procedureStep("restart", "enable unsolicited", c.enableUnsolicited(ctx, cl)); err != nil {
			return err
		}
	}
	return nil
}

// restartKeyChange changes the session keys a restart calls for, unless
// they were changed since it was reported: key is the session key in use
// then. When the change fails, it is asked for again (rekeySoon).
func (c *Client) restartKeyChange(ctx context.Context, key []byte) error {
	if !sameKey(c.currentKey(), key) {
		return nil
	}
	if err := c.changeSessionKeys(ctx); err != nil {
		c.rekeySoon()
		return err
	}
	return nil
}

// clearRestartStep clears IIN1.7 while the outstation's latest response
// reports it. A restart reported since the procedure began that calls for
// a session key change has it first: the WRITE that clears IIN1.7 never
// precedes a session key change that is due (IEEE 1815-2012 clause
// 5.1.1.1.2 Rule 2 step 1).
func (c *Client) clearRestartStep(ctx context.Context, procedure string) error {
	restart, rekey, key := c.proc.restartToClear()
	if !restart {
		return nil
	}
	if rekey {
		if err := c.restartKeyChange(ctx, key); err != nil {
			return err
		}
	}
	return c.procedureStep(procedure, "clear restart", c.ClearRestart(ctx))
}

// procedureStep returns the error of a step that ends a procedure: an
// IINError, a step the outstation rejected, is logged instead.
func (c *Client) procedureStep(procedure, step string, err error) error {
	if _, ok := errors.AsType[*dnp3.IINError](err); ok {
		c.log.Warn("procedure step rejected", "procedure", procedure, "step", step, "error", err)
		return nil
	}
	return err
}

// notSupported reports whether err is the rejection of a request the
// outstation does not support: IIN2.0 (function code) or IIN2.1 (object).
func notSupported(err error) bool {
	ie, ok := errors.AsType[*dnp3.IINError](err)
	return ok && ie.IIN&(app.IINNoFuncCodeSupport|app.IINObjectUnknown) != 0
}

// autoSyncTime answers NEED_TIME with the automatic time synchronization
// procedure of the channel (IEEE 1815-2012 clauses 4.5.5 and 10.3.3).
// When the procedure is the client's own choice and the outstation
// refuses the LAN procedure as not supported, the non-LAN procedure is
// used from then on; when it refuses that too, automatic time
// synchronization stops for the channel.
func (c *Client) autoSyncTime(ctx context.Context) error {
	p, auto := c.proc.timeSync()
	if p == TimeSyncNone {
		return nil
	}
	err := c.SyncTime(ctx, p)
	if err == nil {
		c.lastSync.Store(time.Now().UnixNano())
	}
	if !auto || !notSupported(err) {
		return err
	}
	if p == TimeSyncLAN {
		c.log.Info("the outstation does not support the LAN time synchronization: using the non-LAN procedure", "error", err)
		c.proc.setTimeSync(TimeSyncNonLAN)
		if err = c.SyncTime(ctx, TimeSyncNonLAN); !notSupported(err) {
			return err
		}
	}
	c.log.Warn("the outstation does not support time synchronization: automatic time synchronization off for this connection", "error", err)
	c.proc.setTimeSync(TimeSyncNone)
	return err
}
