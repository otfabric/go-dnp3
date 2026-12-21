// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/appframe"
	"github.com/otfabric/go-dnp3/internal/logx"
)

// Measurement is one point value or event of a response: indexed data of
// a point, sent with its index. Objects without an index that describe the
// device or a procedure, such as the time and date of time synchronization
// (g50v1..g50v3), are not measurements; OBJECTS.md marks the objects that
// are.
type Measurement struct {
	// GV is the object the value was sent as, for example app.G30V5.
	GV app.GroupVariation
	// Index is the point index.
	Index uint32
	// Value is one of the point value types of package app: app.Binary,
	// app.DoubleBitBinary, app.BinaryCommandEvent, app.Counter,
	// app.Analog, app.AnalogDeadband, app.AnalogCommandEvent,
	// app.AbsoluteTime (g50v4, a time and interval), app.BCD,
	// app.UnsignedInteger, app.OctetString or app.SecurityStatistic. A
	// value of a variation without flags reads as ONLINE; see
	// Measurements.
	Value app.Value
	// Event is set for objects of an event group.
	Event bool
}

// ResponseInfo describes the fragment measurements came in.
type ResponseInfo struct {
	// Unsolicited is set for unsolicited responses.
	Unsolicited bool
	// IIN are the internal indications of the fragment.
	IIN app.IIN
	// Seq is the application sequence number.
	Seq uint8
	// FIR and FIN mark the first and the final fragment of a response.
	FIR, FIN bool
	// Missed counts the fragments of responses to the application's own
	// requests that were not handed to the Handler before this one,
	// because it had fallen behind by 64 fragments: the Results of those
	// requests have them.
	Missed int
}

// Handler receives measurements. It is called for every fragment of every
// response and unsolicited response, in the order they arrived, on a
// goroutine of the client's own: a slow handler does not delay the
// protocol, and a handler may issue requests. A handler that falls far
// behind (64 fragments) holds back what the outstation can push: while
// it does, unsolicited responses are neither processed nor confirmed, so
// that the outstation repeats them, and the client's automatic polls wait.
// A panic in the handler is recovered and logged; the client goes on.
//
// A handler may call [Client.Close]: Close does not wait for the
// goroutine it is called on, and counts it as abandoned until the handler
// returns (Client.Abandoned, Client.AbandonedRunning). A handler that does
// not return within WithCloseTimeout of Close is abandoned and counted
// alike, and is handed nothing more.
// While it has fallen 64 fragments behind, the responses to the
// application's own requests are not handed to it (their Results have
// them): the next fragment counts them in ResponseInfo.Missed.
type Handler interface {
	HandleMeasurements(info ResponseInfo, ms []Measurement)
}

// FragmentHandler is an optional interface of a [Handler]. HandleFragment
// receives every fragment of every response and unsolicited response whole,
// on the Handler's goroutine and in the same order, before
// HandleMeasurements gets its measurements: also the fragments without
// any, such as a null response (its internal indications) or one with only
// objects that are not point data, the virtual terminal's event data (g113)
// and data set events (g88), which the application exchanges by itself
// (LIMITATIONS.md, Objects without procedures). The fragment is shared:
// HandleFragment must not modify it, nor keep it after it returns.
type FragmentHandler interface {
	HandleFragment(info ResponseInfo, f *app.Fragment)
}

// HandlerFunc adapts a function to a [Handler].
type HandlerFunc func(info ResponseInfo, ms []Measurement)

// HandleMeasurements calls f.
func (f HandlerFunc) HandleMeasurements(info ResponseInfo, ms []Measurement) { f(info, ms) }

// Measurements returns the measurements of a fragment, in the order of
// its headers.
//
// A value sent in a variation without flags (g1v1, g3v1, g10v1, g20v5 to
// v8, g21v9 to v12, g30v3, g30v4, g31v5 and g31v6) has the flags ONLINE
// and nothing else: IEEE 1815-2012 clause 11.6.5 and NOTE 2 of Table 11-5
// require the master to read such a value as online with no exception
// condition.
func Measurements(f *app.Fragment) []Measurement {
	var out []Measurement
	for _, h := range f.Headers {
		if !isMeasurement(h.GV) {
			continue
		}
		ev := h.GV.IsEvent()
		online := withoutFlags(h.GV)
		for _, o := range h.Objects {
			if o.Value == nil {
				continue
			}
			v := o.Value
			if online {
				v = withOnline(v)
			}
			out = append(out, Measurement{GV: h.GV, Index: o.Index, Value: v, Event: ev})
		}
	}
	return out
}

// withoutFlags reports whether gv is a variation without flags of a group
// that also has variations with flags (IEEE 1815-2012 clause 11.6.5):
// app/catalog.json marks these point variations as without flags.
func withoutFlags(gv app.GroupVariation) bool {
	switch gv {
	case app.G1V1, app.G3V1, app.G10V1,
		app.G20V5, app.G20V6, app.G20V7, app.G20V8,
		app.G21V9, app.G21V10, app.G21V11, app.G21V12,
		app.G30V3, app.G30V4, app.G31V5, app.G31V6:
		return true
	default:
		return false
	}
}

// withOnline returns v with the flags ONLINE (IEEE 1815-2012 Table 11-5
// NOTE 2).
func withOnline(v app.Value) app.Value {
	switch t := v.(type) {
	case app.Binary:
		t.Flags = app.FlagOnline
		return t
	case app.DoubleBitBinary:
		t.Flags = app.FlagOnline
		return t
	case app.Counter:
		t.Flags = app.FlagOnline
		return t
	case app.Analog:
		t.Flags = app.FlagOnline
		return t
	}
	return v
}

// maxNotices is how many notices the dispatcher holds before it is full:
// as many fragments as a session's receive queue holds (internal/channel,
// 64). It is full as well once the fragments it holds cost maxNoticeCost
// (fragmentCost). While it is full, unsolicited responses are not taken
// (the outstation repeats them) and the automatic tasks wait: each
// automatic request starts only while it is not full (Client.attempt). So
// what a peer can make the client hold for a slow handler is bounded: the
// bound, plus the fragments of one automatic response, at most
// WithMaxResponse, that began below it. The responses to the application's
// own requests are always queued; their Result holds them too.
const maxNotices = 64

// maxNoticeCost is the cost (fragmentCost) of the fragments the
// dispatcher holds at which it is full: some 64 fragments of 2048 octets
// with 40 objects each, a few of packed binary inputs.
const maxNoticeCost = 4 << 20

// dispatcher delivers responses to the Handler and state changes to the
// state handler, one at a time and in order, on its own goroutine.
type dispatcher struct {
	c      *Client
	mu     sync.Mutex
	queue  []notice
	signal chan struct{}
	// held counts the notices pushed and not delivered yet: those queued
	// and those of the batch being delivered; cost is the sum of their
	// costs.
	held, cost int
	// room is signalled when a notice has been delivered.
	room chan struct{}
	// missed counts the responses to the application's requests not
	// queued since the last notice queued for the Handler, because the
	// dispatcher was full: the next one carries the count
	// (ResponseInfo.Missed).
	missed int
	// stopped is set by a Close whose deadline passed: nothing more is
	// delivered.
	stopped atomic.Bool
}

type notice struct {
	frag        *app.Fragment
	cost        int
	missed      int
	unsolicited bool
	state       dnp3.State
	err         error
	isState     bool
	// synced, when set, is a mark of Client.Sync: delivering it closes
	// the channel, and nothing else.
	synced chan struct{}
}

func newDispatcher(c *Client) *dispatcher {
	return &dispatcher{c: c, signal: make(chan struct{}, 1), room: make(chan struct{}, 1)}
}

// full reports whether the dispatcher holds maxNotices notices or more, or
// notices that cost maxNoticeCost or more.
func (d *dispatcher) full() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held >= maxNotices || d.cost >= maxNoticeCost
}

func (d *dispatcher) push(n notice) {
	d.mu.Lock()
	if n.isState && len(d.queue) > 0 && d.queue[len(d.queue)-1].isState {
		// Coalesced with the state change before it, not delivered yet:
		// the state handler learns the latest state and its reason, and
		// a reconnect loop that fails while the handler is slow holds
		// one notice, not one per attempt.
		d.queue[len(d.queue)-1] = n
		d.mu.Unlock()
		return
	}
	if !n.isState && n.synced == nil {
		n.missed, d.missed = d.missed, 0
	}
	d.queue = append(d.queue, n)
	d.held++
	d.cost += n.cost
	d.mu.Unlock()
	select {
	case d.signal <- struct{}{}:
	default:
	}
}

// response queues a response fragment of the given cost (fragmentCost)
// for the Handler. A response to the application's own request (not
// automatic, not unsolicited) is not queued while the dispatcher is full:
// the request's Result has it, and the next fragment queued counts it in
// ResponseInfo.Missed. Unsolicited and automatic responses are bounded
// before they are received (Client.attempt, receiveUnsolicited).
func (d *dispatcher) response(f *app.Fragment, cost int, unsolicited, automatic bool) {
	if d.c.opts.handler == nil {
		return
	}
	if !unsolicited && !automatic {
		d.mu.Lock()
		full := d.held >= maxNotices || d.cost >= maxNoticeCost
		if full {
			d.missed++
		}
		d.mu.Unlock()
		if full {
			return
		}
	}
	d.push(notice{frag: f, cost: cost, unsolicited: unsolicited})
}

func (d *dispatcher) state(s dnp3.State, err error) {
	d.push(notice{isState: true, state: s, err: err})
}

// run delivers the notices until the client closes. When the application's
// handler ends the goroutine (runtime.Goexit) instead of returning, the
// notice in hand is lost, as after a panic, and the others are delivered
// by a new goroutine, which the client's WaitGroup counts before this one
// ends.
func (d *dispatcher) run() { appframe.Serve(d.serve) }

// stop makes the dispatcher deliver nothing more.
func (d *dispatcher) stop() { d.stopped.Store(true) }

// serve is run, under the frame that tells a Close from the Handler or the
// state handler (appframe.InServe).
func (d *dispatcher) serve() {
	defer d.c.wg.Done()
	var rest []notice
	returned := false
	defer func() {
		if returned {
			return
		}
		d.c.log.Error("callback ended its goroutine: the notice in hand is lost, delivery goes on", "error", dnp3.ErrCallbackExited)
		d.mu.Lock()
		d.queue = append(rest, d.queue...)
		d.mu.Unlock()
		d.c.wg.Add(1)
		go d.run()
	}()
	d.loop(&rest)
	returned = true
}

// loop is run's loop; *rest holds the notices taken from the queue and not
// yet handed over.
func (d *dispatcher) loop(rest *[]notice) {
	drain := func() int {
		d.mu.Lock()
		q := d.queue
		d.queue = nil
		d.mu.Unlock()
		n := len(q)
		for len(q) > 0 && !d.stopped.Load() {
			next := q[0]
			q = q[1:]
			*rest = q
			// Inside the application's code: Close called from the
			// Handler or the state handler does not wait for it.
			d.c.wg.App(func() { d.deliver(next) })
		}
		*rest = nil
		return n
	}
	for {
		if drain() > 0 {
			continue
		}
		select {
		case <-d.signal:
		case <-d.c.closeCh:
			drain()
			return
		}
	}
}

// deliver hands one notice to the application, recovering from a panic in
// its handler: the notice is lost, the dispatcher goes on.
func (d *dispatcher) deliver(n notice) {
	defer func() {
		if r := recover(); r != nil {
			d.c.log.Error("panic while delivering", "panic", r, "stack", string(debug.Stack()))
		}
		d.mu.Lock()
		d.held--
		d.cost -= n.cost
		d.mu.Unlock()
		select {
		case d.room <- struct{}{}:
		default:
		}
	}()
	if n.synced != nil {
		close(n.synced)
		return
	}
	o := d.c.opts
	if n.isState {
		if o.stateHandler != nil {
			// One that does not return normally is logged as the state
			// handler's.
			_ = logx.Run(d.c.log, "state handler", func() { o.stateHandler(n.state, n.err) })
		}
		return
	}
	info := ResponseInfo{
		Unsolicited: n.unsolicited, IIN: n.frag.IIN, Seq: n.frag.Control.Seq,
		FIR: n.frag.Control.FIR, FIN: n.frag.Control.FIN, Missed: n.missed,
	}
	if fh, ok := o.handler.(FragmentHandler); ok {
		fh.HandleFragment(info, n.frag)
	}
	ms := Measurements(n.frag)
	if len(ms) == 0 {
		return
	}
	o.handler.HandleMeasurements(info, ms)
}

// Sync waits until the Handler and the state handler have returned from
// every response fragment and state change the client queued for them
// before Sync was called. Once Connect has returned, that includes the
// responses of its startup sequence; once a request has returned, its
// response (one that came while the Handler had fallen behind is in the
// request's Result alone: see Handler). It returns ctx's error when ctx
// ends first, and dnp3.ErrClosed when the client is closed first.
//
// It fails with dnp3.ErrBusy when called from the Handler or the state
// handler, which would wait for themselves, or from another goroutine on
// which the library calls the application's code, a decision hook or
// another client's handlers: the library does not tell those apart
// (internal/appframe).
func (c *Client) Sync(ctx context.Context) error {
	if appframe.InServe() {
		return fmt.Errorf("%w: Sync called from a handler", dnp3.ErrBusy)
	}
	done := make(chan struct{})
	c.events.push(notice{synced: done})
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closeCh:
		select {
		case <-done:
			return nil
		default:
			return dnp3.ErrClosed
		}
	}
}
