// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// task is work the client does on its own: answering internal indications,
// periodic polls and session key changes. Tasks run one at a time on the
// task goroutine; a task already queued is not queued twice. Every task
// waits while the handler's queue is full, and so does each request it
// makes (Client.attempt): the outstation's responses to them are queued
// for the Handler too.
type task struct {
	name string
	run  func(ctx context.Context) error
}

// enqueue queues t unless a task of its name is queued already, or drops it
// when the task queue is full.
//
// A drop is reported to ClientMetrics.OnTaskDropped after taskMu (handed
// to the observation goroutine).
func (c *Client) enqueue(_ context.Context, t task) {
	c.taskMu.Lock()
	dropped := false
	if !c.queued[t.name] {
		select {
		case c.tasks <- t:
			c.queued[t.name] = true
		default:
			dropped = true
		}
	}
	c.taskMu.Unlock()
	if !dropped {
		return
	}
	// After taskMu: the logger and the metrics are the application's, and
	// may call into the client.
	c.log.Debug("automatic task dropped: queue full", "task", t.name)
	if c.cm != nil {
		name := t.name
		c.cm.OnTaskDropped(name)
	}
}

func (c *Client) dequeued(name string) {
	c.taskMu.Lock()
	delete(c.queued, name)
	c.taskMu.Unlock()
}

func (c *Client) taskLoop() {
	defer c.wg.Done()
	var polls sync.WaitGroup
	stop := make(chan struct{})
	for i, p := range c.opts.polls {
		polls.Go(func() {
			c.pollLoop(i, p, stop)
		})
	}
	if u := c.opts.auth; u != nil && len(u.UpdateKey) > 0 {
		polls.Go(func() {
			c.keyChangeLoop(stop)
		})
	}
	// held are the tasks set aside while the handler's queue is full
	// (maxNotices): they stay queued under their names, so that each is
	// held once, and run once there is room again.
	var held []task
	defer func() {
		close(stop)
		polls.Wait()
		c.taskMu.Lock()
		if c.syncTimer != nil {
			c.syncTimer.Stop()
		}
		if c.eventPollTimer != nil {
			c.eventPollTimer.Stop()
		}
		c.taskMu.Unlock()
		for _, t := range held {
			c.dequeued(t.name)
		}
		// Forget what is still queued.
		for {
			select {
			case t := <-c.tasks:
				c.dequeued(t.name)
			default:
				return
			}
		}
	}()
	for {
		var room <-chan struct{}
		if len(held) > 0 {
			room = c.events.room
		}
		select {
		case <-c.closeCh:
			return
		case t := <-c.tasks:
			if c.handlerFull() {
				held = append(held, t)
				continue
			}
			c.dequeued(t.name)
			if !c.runTask(t) {
				return
			}
		case <-room:
			if c.events.full() {
				continue
			}
			ready := held
			held = nil
			for _, t := range ready {
				c.dequeued(t.name)
				if !c.runTask(t) {
					return
				}
			}
		}
	}
}

// runTask runs an automatic task on the task goroutine once the startup
// sequence has ended, and reports false when the client was closed while
// it waited for that.
func (c *Client) runTask(t task) bool {
	// Wait for the startup sequence: it may already do what the task
	// would, and the two must not compete for the turn.
	if done := c.startupDone(); done != nil {
		select {
		case <-done:
		case <-c.closeCh:
			return false
		}
	}
	if c.State() != dnp3.StateConnected {
		return true
	}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), automaticKey{}, true))
	go func() {
		select {
		case <-c.closeCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	if err := t.run(ctx); err != nil {
		c.log.Warn("automatic task failed", "task", t.name, "error", err)
	}
	cancel()
	return true
}

func (c *Client) pollLoop(i int, p Poll, stop <-chan struct{}) {
	timer := time.NewTimer(p.Interval)
	defer timer.Stop()
	name := "poll-" + strconv.Itoa(i)
	// A poll of classes 1, 2, 3 and 0, in that order, is an integrity poll
	// (IEEE 1815-2012 clause 5.1.5.2):
	// one queued for a restart or an overflow is skipped once it completed.
	integrity := slices.EqualFunc(p.Headers, app.ClassHeaders(1, 2, 3, 0), func(a, b app.Header) bool {
		return a.GV == b.GV && a.Qualifier == b.Qualifier && len(a.Objects) == 0
	})
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
			c.enqueue(context.Background(), task{name: name, run: func(ctx context.Context) error {
				if integrity {
					_, err := c.IntegrityPoll(ctx)
					return err
				}
				_, err := c.Read(ctx, p.Headers...)
				return err
			}})
			timer.Reset(p.Interval)
		}
	}
}

// onIIN queues the tasks the internal indications of a response call
// for. rx is the fragment's receive number (Client.rx): the indications
// recorded as the outstation's latest are those of the fragment received
// last, so that a response handled on its request's goroutine after an
// unsolicited response that arrived later does not replace what that one
// reported.
func (c *Client) onIIN(ctx context.Context, iin app.IIN, rx uint64) {
	o := c.opts
	restart := iin.Has(app.IINDeviceRestart) && c.hasRestartSteps()
	// With secure authentication, IIN1.7 newly set calls for a session key
	// change (IEEE 1815-2012 clause 7.5.4.2): the first step of the
	// restart procedure, not a task of its own, so that the keys are set
	// before IIN1.7 is cleared (clause 5.1.1.1.2 Rule 2). The report is
	// recorded with the key change it calls for, one report at a time: a
	// procedure that sees IIN1.7 also sees the key change that is due.
	c.proc.reportMu.Lock()
	if !c.proc.current(rx) {
		c.proc.reportMu.Unlock()
		// Received on an earlier channel: the new one's startup sequence
		// learns the outstation's state afresh.
		c.log.Debug("internal indications of an earlier connection ignored", "iin", iin.String())
		return
	}
	cl := c.proc.classify(iin, rx, restart)
	rekey, limited := c.restartRekey(cl.newRestart)
	var key []byte
	if rekey {
		key = c.currentKey()
	}
	if c.proc.report(iin, rx, restart, rekey, key) {
		c.needTime.Store(iin.Has(app.IINNeedTime))
	}
	c.proc.reportMu.Unlock()
	c.logRestartRekey(rekey, limited)
	if cl.queue {
		// IEEE 1815-2012 clause 5.1.1.1.2 Rule 2 and Table 6-3 rows 4 and
		// 8. A detection while the procedure is queued is answered by it:
		// it works from the first report of the latest restart.
		c.enqueue(ctx, task{name: "restart", run: c.restartProcedure})
	}
	if iin.Has(app.IINNeedTime) {
		c.enqueueTimeSync(ctx)
	}
	if o.autoIntegrity && iin.Has(app.IINEventBufferOverflow) {
		c.enqueueIntegrity(ctx, rx)
	}
	if o.autoEventPoll && iin&app.IINClassEvents != 0 {
		var classes []int
		for cl, bit := range map[int]app.IIN{1: app.IINClass1Events, 2: app.IINClass2Events, 3: app.IINClass3Events} {
			if iin.Has(bit) {
				classes = append(classes, cl)
			}
		}
		c.enqueue(ctx, c.eventPollTask(classes))
	}
}

// eventPollTask is the automatic event poll of the classes the
// outstation reports events for. An outstation can go on reporting
// events (IIN1.1..1.3) that an event poll does not bring, a class bit
// that stays set: each response would queue the next poll, back to back.
// After a poll that brought no events while the outstation still
// reported some, the next automatic event poll waits until the response
// timeout has passed since, the pace of the automatic time
// synchronization (enqueueTimeSync).
func (c *Client) eventPollTask(classes []int) task {
	return task{name: "event-poll", run: func(ctx context.Context) error {
		if last := c.emptyEventPoll.Load(); last != 0 {
			if wait := c.opts.responseTimeout - time.Since(time.Unix(0, last)); wait > 0 {
				c.eventPollAfter(wait, classes)
				return nil
			}
		}
		res, err := c.EventPoll(ctx, classes...)
		if err == nil && res != nil && !carriesObjects(res) && res.IIN&app.IINClassEvents != 0 {
			c.emptyEventPoll.Store(time.Now().UnixNano())
		} else if err == nil {
			c.emptyEventPoll.Store(0)
		}
		return err
	}}
}

// carriesObjects reports whether a response brought any object: an
// event of any kind (measurements, file events, virtual terminal events,
// security statistics, ...), not only those Measurements decodes.
func carriesObjects(res *Result) bool {
	for _, f := range res.Fragments {
		if len(f.Headers) > 0 {
			return true
		}
	}
	return false
}

// eventPollAfter queues the automatic event poll again after d. When one
// is already put off, the classes are added to it, so a class reported
// meanwhile is polled with it, not dropped.
func (c *Client) eventPollAfter(d time.Duration, classes []int) {
	c.taskMu.Lock()
	defer c.taskMu.Unlock()
	for _, cl := range classes {
		c.eventPollClasses |= 1 << cl
	}
	if c.eventPollTimer != nil {
		return
	}
	c.eventPollTimer = time.AfterFunc(d, func() {
		c.taskMu.Lock()
		c.eventPollTimer = nil
		mask := c.eventPollClasses
		c.eventPollClasses = 0
		c.taskMu.Unlock()
		var put []int
		for cl := 1; cl <= 3; cl++ {
			if mask&(1<<cl) != 0 {
				put = append(put, cl)
			}
		}
		if !c.isClosed() {
			c.enqueue(context.Background(), c.eventPollTask(put))
		}
	})
}

// enqueueTimeSync queues the automatic time synchronization NEED_TIME
// calls for: promptly (IEEE 1815-2012 clauses 4.5.5 and 10.3.3), but at
// most once per response timeout. An outstation that still reports
// NEED_TIME right after a successful synchronization is synchronized
// again once the response timeout has passed since, not back to back.
func (c *Client) enqueueTimeSync(ctx context.Context) {
	c.enqueue(ctx, task{name: "time-sync", run: func(ctx context.Context) error {
		// The startup sequence or the restart procedure may have
		// synchronized it since.
		if !c.needTime.Load() {
			return nil
		}
		if last := c.lastSync.Load(); last != 0 {
			if wait := c.opts.responseTimeout - time.Since(time.Unix(0, last)); wait > 0 {
				c.timeSyncAfter(wait)
				return nil
			}
		}
		return c.autoSyncTime(ctx)
	}})
}

// timeSyncAfter queues the automatic time synchronization again after d,
// unless it is already due then.
func (c *Client) timeSyncAfter(d time.Duration) {
	c.taskMu.Lock()
	defer c.taskMu.Unlock()
	if c.syncTimer != nil {
		return
	}
	c.syncTimer = time.AfterFunc(d, func() {
		c.taskMu.Lock()
		c.syncTimer = nil
		c.taskMu.Unlock()
		if !c.isClosed() && c.needTime.Load() {
			c.enqueueTimeSync(context.Background())
		}
	})
}

// runStartup runs the startup sequence of WithStartup, the master startup
// of IEEE 1815-2012 clause 5.1.1.2 Rule 1 after the session key change of
// connect: DISABLE_UNSOLICITED, the optional steps, the integrity poll and
// ENABLE_UNSOLICITED, in that order. An outstation that rejects a step (an
// IINError: one without unsolicited responses answers DISABLE_UNSOLICITED
// with IIN2.0, for one) is logged and the sequence goes on; only a step
// that gets no valid response fails it.
//
// When a response so far reported a restart (IIN1.7), the indication is
// cleared before the other steps (clause 5.1.1.1.2 Rule 2 and the NOTE of
// clause 4.5.8). When the outstation needs the time and automatic time
// sync is on, the time is synchronized before the integrity poll, so that
// its events carry synchronized time.
func (c *Client) runStartup(ctx context.Context) error {
	s := c.opts.startup
	if s.DisableUnsolicited {
		if err := c.startupStep("disable unsolicited", c.DisableUnsolicited(ctx)); err != nil {
			return err
		}
	}
	if c.opts.autoClearRestart {
		if err := c.clearRestartStep(ctx, "startup"); err != nil {
			return err
		}
	}
	if s.Integrity {
		if c.needTime.Load() {
			if err := c.startupStep("time sync", c.autoSyncTime(ctx)); err != nil {
				return err
			}
		}
		_, err := c.IntegrityPoll(ctx)
		if err := c.startupStep("integrity poll", err); err != nil {
			return err
		}
	}
	if len(s.EnableUnsolicited) > 0 {
		if err := c.startupStep("enable unsolicited", c.enableUnsolicited(ctx, s.EnableUnsolicited)); err != nil {
			return err
		}
	}
	return nil
}

// startupStep returns the error of a startup step that ends the sequence:
// an IINError is logged instead.
func (c *Client) startupStep(step string, err error) error {
	return c.procedureStep("startup", step, err)
}

// keyRetryDelay is how soon the session keys are changed again while a
// connected client has none, the first time; it doubles up to the key
// change interval.
const keyRetryDelay = time.Second

// keyRetries is how many times the session keys are changed again with
// the backoff while a connected client has none: the default threshold of
// Reply Timeouts (IEEE 1815-2012 Table 7-6 #3). After that the client
// waits the key change interval (Table 7-13, Max Reply Timeouts
// Exceeded).
const keyRetries = 3

// keyRetryIdle is the wait between key change attempts without session
// keys once the retries are spent, when the key change interval is
// disabled (WithKeyChangeInterval(0)).
const keyRetryIdle = 15 * time.Minute

// keyChangeLoop changes the session keys at the key change interval
// (IEEE 1815-2012 clause 7.6.1.4.3), when rekeySoon asks (the key change
// count, an outstation restart, an authentication failure), and sooner
// while connected without session keys or with the key change count
// reached (keyChangeDue): after a key change that failed, keyRetries
// times with a backoff, then at the interval.
func (c *Client) keyChangeLoop(stop <-chan struct{}) {
	interval := c.opts.keyChange
	period := interval
	if period == 0 {
		period = keyRetryIdle
	}
	retry, retries := keyRetryDelay, 0
	t := time.NewTimer(period)
	defer t.Stop()
	for {
		timeout := false
		select {
		case <-stop:
			return
		case <-c.rekey:
		case <-t.C:
			timeout = true
		}
		keys := c.hasControlKey()
		due := c.keyChangeDue()
		switch {
		case timeout && interval == 0 && keys && !due:
			// No key change interval: only the count changes the keys.
		case timeout && interval == 0 && keys:
			// The key change the count asked for failed: again.
			c.enqueue(context.Background(), task{name: "key-change", run: c.changeSessionKeys})
		case timeout:
			c.keyChangeTimeout()
			fallthrough
		default:
			c.enqueue(context.Background(), task{name: "key-change", run: c.changeSessionKeys})
		}
		wait := period
		switch {
		case keys && !due:
			retry, retries = keyRetryDelay, 0
		case c.State() == dnp3.StateConnected && retries < keyRetries:
			wait = min(retry, period)
			retry = min(2*retry, period)
			retries++
		default:
		}
		// Since Go 1.23 Reset discards a value the timer may have sent.
		t.Reset(wait)
	}
}

// rekeySoon asks the key change loop for a session key change now.
func (c *Client) rekeySoon() {
	select {
	case c.rekey <- struct{}{}:
	default:
	}
}
