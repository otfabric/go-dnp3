// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/appframe"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/internal/decision"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/internal/workers"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
)

// DefaultPort is the registered DNP3 port (IEEE 1815-2012 clause
// 13.2.2.2), the default of an address without a port.
const DefaultPort = 20000

// DefaultTLSPort is the default port of DNP3 over TLS (IEEE 1815-2012
// clauses 7.8.8 and 13.2.2.2): the port of an address without one when
// WithTLS is set.
const DefaultTLSPort = 19999

// Client is a DNP3 master for one outstation. Create it with [New] or
// [Dial]. It is safe for concurrent use; requests are executed one at a
// time, in the order they are made, as DNP3 requires.
type Client struct {
	addr string
	opts options
	log  *logx.Logger
	rm   dnp3.RequestMetrics
	cm   dnp3.ClientMetrics

	mu      sync.Mutex
	ch      *channel.Channel
	sess    *channel.Session
	remote  net.Addr
	state   dnp3.State
	closed  bool
	dialing bool
	// stateChanged is closed, and replaced, on every change of state:
	// WaitConnected waits on it.
	stateChanged chan struct{}
	// held is the channel whose startup sequence a Connect runs: its loss
	// is that Connect's error, not a reason to reconnect. When its watch
	// sees it lost, it sets heldLost and heldErr for the Connect.
	held     *channel.Channel
	heldLost bool
	heldErr  error
	pending  *transaction
	// proc is the state of the master procedures of the current channel.
	proc procState
	// integrity is the receive number (rx) of the first fragment of the
	// latest integrity poll's response, so that an automatic one queued
	// before that response began is not run as well.
	integrity uint64
	// started is closed when the startup sequence of the current channel
	// has ended: automatic tasks wait for it.
	started chan struct{}
	// auth is the secure authentication state of the current channel and
	// counters the security statistics.
	auth     authState
	counters authCounters
	// rekey asks the key change loop for a key change now.
	rekey chan struct{}

	// turn admits one transaction at a time; waiting counts the requests
	// queued for it.
	turn    chan struct{}
	waiting int
	seq     uint8

	events  *dispatcher
	tasks   chan task
	taskMu  sync.Mutex
	queued  map[string]bool
	closeCh chan struct{}
	// closeDone is closed when the first Close returns: a Close called
	// meanwhile waits for it.
	closeDone chan struct{}
	wg        workers.Group
	// lane delivers the calls of the application's logger and metrics,
	// off the client's goroutines; sec those of the metrics that report
	// security-relevant facts (framing and decode errors, late responses),
	// with a bound of their own (OBS-R03).
	lane, sec *logx.Lane
	// abandoned counts the goroutines Close returned without: still in
	// the application's code at its deadline.
	abandoned atomic.Int64
	// detached counts the goroutines of an Accept opener's Accept on the
	// application's listener, which Close counts as abandoned at once.
	detached *workers.Detached

	// afterAccept, when a test sets it (under mu), runs after a response
	// fragment was handed to its request, before receive returns.
	afterAccept func()
	// beforeIIN, when a test sets it (under mu), runs on a request's
	// goroutine before the internal indications of the last fragment of its
	// response are reported (onIIN), with the request's function code.
	beforeIIN func(app.FunctionCode)

	// needTime is the NEED_TIME indication of the outstation's latest
	// response: the one received last (rx), whichever goroutine handles
	// it. Set under proc.reportMu.
	needTime atomic.Bool
	// rx numbers the fragments the client receives, on the session's
	// goroutine in the order they arrive: what a response reports is
	// ordered by when it was received, not by when its request's
	// goroutine handles it.
	rx atomic.Uint64
	// lastSync is when the last successful automatic time synchronization
	// ended (UnixNano), 0 before the first; syncTimer, guarded by taskMu,
	// queues a time synchronization put off until the response timeout
	// has passed since (enqueueTimeSync).
	lastSync  atomic.Int64
	syncTimer *time.Timer
	// emptyEventPoll is when the last automatic event poll that brought
	// no events while the outstation still reported some ended
	// (UnixNano), 0 when the last brought them or none was left;
	// eventPollTimer, guarded by taskMu, queues the event poll put off
	// until the response timeout has passed since (eventPollTask).
	emptyEventPoll atomic.Int64
	eventPollTimer *time.Timer
	// eventPollClasses, guarded by taskMu, are the classes (bit 1 << class)
	// of the event poll put off.
	eventPollClasses uint8

	// dual is the dual end point of WithDualEndpoint, nil without.
	dual *dualEndpoint
}

// New returns a client for the outstation at addr ("host:port"; the port
// defaults to DefaultPort, 20000, and with WithTLS to DefaultTLSPort,
// 19999). The client is not connected until Connect.
func New(addr string, opts ...Option) (*Client, error) {
	o := defaultOptions()
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	if o.aggressive != nil && o.auth == nil {
		return nil, invalidOption("WithAggressiveMode needs WithSecureAuthentication")
	}
	if o.dualListener != nil && o.opener != nil {
		return nil, invalidOption("WithDualEndpoint and WithStream exclude each other")
	}
	if o.opener == nil {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			port := DefaultPort
			if o.tls != nil {
				port = DefaultTLSPort
			}
			addr = net.JoinHostPort(addr, strconv.Itoa(port))
		}
	}
	lane := logx.NewLane()
	c := &Client{
		addr:    addr,
		opts:    o,
		lane:    lane,
		sec:     logx.NewLane(),
		log:     logx.New(o.logger, "client", "remote", addr, "outstation", o.remote).On(lane),
		turn:    make(chan struct{}, 1),
		tasks:   make(chan task, 8),
		queued:  make(map[string]bool),
		closeCh: make(chan struct{}),
		rekey:   make(chan struct{}, 1),

		stateChanged: make(chan struct{}),

		closeDone: make(chan struct{}),
	}
	c.proc.sendMu = make(chan struct{}, 1)
	c.counters = newAuthCounters()
	// The application's metrics are called guarded: a callback that does
	// not return normally is logged, and the client goes on.
	rm, _ := o.metrics.(dnp3.RequestMetrics)
	c.rm = logx.RequestMetrics(rm, c.log, lane)
	cm, _ := o.metrics.(dnp3.ClientMetrics)
	c.cm = logx.ClientMetrics(cm, c.log, lane, c.sec)
	if o.metrics != nil {
		// A wrapper around the application's Metrics that does not forward
		// the optional interfaces hides them: say which were found.
		c.log.Debug("metrics configured", "request_metrics", rm != nil, "client_metrics", cm != nil)
	}
	c.opts.metrics = logx.Metrics(o.metrics, c.log, lane, c.sec)
	if o.dualListener != nil {
		c.dual = &dualEndpoint{c: c, l: o.dualListener, allow: o.dualAllow, wake: make(chan struct{}, 1),
			hook:       decision.New("WithDualEndpoint allow", o.decisionTimeout),
			decidingBy: make(map[netip.Prefix]int), expected: expectedIP(addr)}
		c.dual.reports = newDualReports(c.dual)
	}
	c.detached = workers.NewDetached(func(n int) { c.abandoned.Add(int64(n)) })
	c.events = newDispatcher(c)
	c.wg.Add(2)
	go c.events.run()
	go c.taskLoop()
	return c, nil
}

// Dial creates a client and connects it: [New] followed by
// [Client.Connect].
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	c, err := New(addr, opts...)
	if err != nil {
		return nil, err
	}
	if err := c.Connect(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// Addr returns the address the client connects to.
func (c *Client) Addr() string { return c.addr }

// Outstation returns the link address of the outstation.
func (c *Client) Outstation() link.Address { return c.opts.remote }

// State returns the current channel state.
func (c *Client) State() dnp3.State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Connect establishes the channel and runs the startup sequence of
// WithStartup (with secure authentication and an update key, the session
// key change first), by default an integrity poll. When the sequence
// fails, for example because the outstation does not answer it, the
// channel is closed and the error returned. It fails with dnp3.ErrBusy when the client is
// connected or connecting. With WithReconnect it needs to succeed only
// once: a lost channel is re-established by the client, and kept when
// only the startup sequence of the new one failed.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	switch {
	case c.closed:
		c.mu.Unlock()
		return dnp3.ErrClosed
	case c.ch != nil || c.dialing:
		c.mu.Unlock()
		return fmt.Errorf("%w: already connected", dnp3.ErrBusy)
	}
	c.dialing = true
	c.mu.Unlock()
	return c.establish(ctx)
}

// WaitConnected waits until the client is connected and the startup
// sequence of its channel has ended, as after a Connect that returned nil
// or a reconnect of WithReconnect, and returns nil; at once when it
// already is. It returns ctx's error when ctx is done first, and
// dnp3.ErrClosed when the client is or gets closed. It connects nothing
// itself: it waits for a Connect in progress, the reconnects of
// WithReconnect, or the dual end point (WithDualEndpoint), whose
// connection from the outstation the client takes while it is idle, also
// after a Connect whose own dial failed. A channel of Connect, or of the
// dual end point taken while the client is idle, whose startup sequence
// fails is closed, and WaitConnected goes on waiting. A reconnect of
// WithReconnect whose startup sequence fails keeps its channel, as before
// v1.29.0: the client stays connected on it and WaitConnected returns
// nil; so does a connection of the dual end point that a reconnect takes.
// The dual end point listens from the first Connect: call Connect before.
// Since v1.29.0.
//
//	if err := c.Connect(ctx); errors.Is(err, dnp3.ErrConnectFailed) {
//		err = c.WaitConnected(ctx) // the outstation may connect to the dual end point
//	}
func (c *Client) WaitConnected(ctx context.Context) error {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return dnp3.ErrClosed
		}
		changed, started := c.stateChanged, c.started
		connected := c.state == dnp3.StateConnected && c.ch != nil
		c.mu.Unlock()
		if connected {
			select {
			case <-started:
				return nil
			default:
			}
		} else {
			// No channel, or its startup has not begun: no startup to wait
			// for but a state change.
			started = nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closeCh:
			return dnp3.ErrClosed
		case <-changed:
		case <-started:
		}
	}
}

// establish connects a client that is dialing and not connected, and
// leaves it disconnected when that fails.
//
// The channel is held during its startup sequence: when it is lost then,
// its watch leaves the outcome here instead of reconnecting, so that a
// failed Connect leaves no reconnect behind it, which would dial next to
// the caller's next Connect.
func (c *Client) establish(ctx context.Context) error {
	c.setState(dnp3.StateConnecting, nil)
	ch, err := c.connect(ctx, true)
	c.mu.Lock()
	lost, lostErr := c.heldLost, c.heldErr
	c.held, c.heldLost, c.heldErr = nil, false, nil
	if err != nil {
		// A channel whose startup sequence failed is closed: Connect
		// either connects or leaves the client disconnected.
		c.dialing = false
		if ch != nil && c.ch == ch {
			c.ch, c.sess = nil, nil
		}
		started := c.started
		c.mu.Unlock()
		c.setState(dnp3.StateDisconnected, err)
		if ch != nil {
			ch.Close(nil)
			// connect left the startup sequence open (see there).
			close(started)
		}
		return err
	}
	if !lost {
		c.mu.Unlock()
		return nil
	}
	// The startup sequence succeeded and the channel was lost right
	// after it: what its watch would have done.
	reconnect := !c.closed && c.opts.reconnect != nil && lostErr != nil
	if reconnect {
		c.dialing = true
		c.wg.Add(1) // under c.mu, as in connect
	}
	c.mu.Unlock()
	if !reconnect {
		c.setState(dnp3.StateDisconnected, lostErr)
		return nil
	}
	c.setState(dnp3.StateConnecting, lostErr)
	go func() {
		defer c.wg.Done()
		c.reconnectLoop()
	}()
	return nil
}

// connect opens the stream and starts the channel, held for the startup
// sequence when hold is set (see establish). The caller has set dialing.
// It returns the channel it started, also when its startup sequence
// failed.
func (c *Client) connect(ctx context.Context, hold bool) (*channel.Channel, error) {
	stream, remote, err := c.open(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", dnp3.ErrConnectFailed, err)
	}
	ka := c.opts.link.KeepAlive
	if ka == 0 {
		ka = 60 * time.Second
	}
	ch := channel.New(stream, channel.Config{Remote: remote, Metrics: c.opts.metrics, Log: c.log})
	// No frame is read before Start, so the callback sees sess set.
	var sess *channel.Session
	sess = ch.AddSession(channel.SessionConfig{
		Local:           c.opts.local,
		Remote:          c.opts.remote,
		Master:          true,
		Confirmed:       c.opts.link.Confirmed,
		ResponseTimeout: c.opts.link.Timeout,
		Retries:         c.opts.link.Retries,
		KeepAlive:       max(ka, 0),
		MaxFragment:     c.opts.maxRxFragment,
		OnFragment:      func(frag []byte, _ link.Address) { c.safeReceive(sess, frag) },
	})
	// reportMu before c.mu, as onIIN takes them: no fragment of an
	// earlier channel is reported between its check and its report while
	// this one begins (procState.current).
	c.proc.reportMu.Lock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.proc.reportMu.Unlock()
		ch.Close(nil)
		return nil, dnp3.ErrClosed
	}
	if c.ch != nil {
		// Never two channels: one replaced without being closed would go on
		// answering the outstation's link status requests, and an
		// outstation keeps the connection of a connected master (IEEE
		// 1815-2012 clause 13.2.3.3).
		c.mu.Unlock()
		c.proc.reportMu.Unlock()
		ch.Close(nil)
		return nil, fmt.Errorf("%w: already connected", dnp3.ErrBusy)
	}
	c.ch, c.sess, c.remote, c.dialing = ch, sess, remote, false
	if hold {
		c.held = ch
	}
	c.auth.reset()
	started := make(chan struct{})
	c.started = started
	sync, auto := c.autoTimeSync(stream)
	c.proc.reset(sync, auto, c.rx.Load())
	// The Add under c.mu, where closed was checked, comes before a Close's
	// Wait: an Add from zero after it is not allowed (sync.WaitGroup),
	// and watch would run after Close returned.
	c.wg.Add(1)
	c.mu.Unlock()
	c.proc.reportMu.Unlock()
	ch.Start()
	go c.watch(ch)
	c.log.Info("connected", "remote_addr", addrString(remote))
	c.setState(dnp3.StateConnected, nil)

	err = c.changeSessionKeys(ctx)
	if err == nil {
		err = c.runStartup(ctx)
	} else if c.opts.auth != nil {
		c.rekeySoon()
	}
	if err != nil {
		c.log.Warn("startup sequence failed", "error", err)
		if hold {
			// establish closes the channel, and ends the startup sequence
			// only once the client is disconnected: a task queued during
			// it (taskLoop) must not run on that channel meanwhile.
			return ch, err
		}
	}
	close(started)
	return ch, err
}

// handshakeTimeout bounds the TLS handshake of a connection, so that an
// outstation that stalls it fails the attempt instead of holding it.
var handshakeTimeout = 10 * time.Second

// dialTimeout is the TCP connect timeout of the default dialer.
const dialTimeout = 10 * time.Second

func (c *Client) open(ctx context.Context) (s channel.Stream, remote net.Addr, err error) {
	if c.opts.opener != nil {
		// An opener that does not return normally fails the attempt. Accept
		// logs through the client's logger, and counts its goroutine in
		// the client's, which ctx carries.
		ctx = workers.NewContext(logx.NewContext(ctx, c.log), c.detached)
		var rwc io.ReadWriteCloser
		err = logx.Do(c.log, "StreamOpener", func() (err error) {
			rwc, remote, err = c.opts.opener(ctx)
			return err
		})
		return rwc, remote, err
	}
	if c.dual != nil {
		return c.dual.open(ctx)
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	return conn, conn.RemoteAddr(), nil
}

// dial opens a TCP connection to the outstation, with TLS when configured.
// The reconnects and the dual end point dial here as well.
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	// A dialer that does not return normally fails the dial.
	conn, err := logx.Call(c.log, "Dialer.DialContext", func() (net.Conn, error) {
		return dialConn(ctx, c.opts.dialer, "tcp", c.addr)
	})
	if err != nil {
		return nil, err
	}
	if c.opts.tls != nil {
		cfg := c.opts.tls.Clone()
		if cfg.ServerName == "" {
			host, _, _ := net.SplitHostPort(c.addr)
			cfg.ServerName = host
		}
		tc := tls.Client(conn, cfg)
		hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		// The handshake runs the callbacks of the application's tls.Config.
		err := logx.Do(c.log, "TLS handshake", func() error { return tc.HandshakeContext(hctx) })
		cancel()
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake: %w", err)
		}
		conn = tc
	}
	return conn, nil
}

// watch waits for a channel to end and reconnects when configured.
func (c *Client) watch(ch *channel.Channel) {
	defer c.wg.Done()
	<-ch.Done()
	err := ch.Err()
	c.mu.Lock()
	if c.ch == ch {
		c.ch, c.sess = nil, nil
	}
	p := c.pending
	closed := c.closed
	held := c.held == ch
	if held {
		c.held, c.heldLost, c.heldErr = nil, true, err
	}
	reconnect := !closed && !held && c.opts.reconnect != nil && err != nil
	if reconnect {
		c.dialing = true
	}
	c.mu.Unlock()
	if p != nil {
		p.fail(err)
	}
	if closed {
		return
	}
	c.log.Warn("connection lost", "error", err)
	if held {
		return // the Connect running its startup sequence decides
	}
	if !reconnect {
		c.setState(dnp3.StateDisconnected, err)
		return
	}
	c.setState(dnp3.StateConnecting, err)
	c.reconnectLoop()
}

// A dialer or stream opener that ends the goroutine (runtime.Goexit)
// instead of returning ends the reconnection: the client is disconnected
// with dnp3.ErrCallbackExited, and a Connect may start again.
func (c *Client) reconnectLoop() {
	returned := false
	defer func() {
		if returned {
			return
		}
		c.log.Error("callback ended its goroutine: reconnection ended", "error", dnp3.ErrCallbackExited)
		c.mu.Lock()
		c.dialing = false
		c.mu.Unlock()
		c.setState(dnp3.StateDisconnected, dnp3.ErrCallbackExited)
	}()
	c.reconnectAttempts()
	returned = true
}

func (c *Client) reconnectAttempts() {
	delay := c.opts.reconnect.MinDelay
	timer := time.NewTimer(jittered(delay, c.opts.reconnect.Jitter))
	defer timer.Stop()
	for {
		select {
		case <-c.closeCh:
			c.mu.Lock()
			c.dialing = false
			c.mu.Unlock()
			return
		case <-timer.C:
		case <-c.dual.woken():
			// The outstation connected to the dual end point: the attempt
			// takes its connection now.
		}
		// Close ends an attempt in progress, not only the wait between
		// attempts, with dnp3.ErrClosed as the cause: an opener can tell
		// that no attempt follows.
		closed, cancelClosed := context.WithCancelCause(context.Background())
		ctx, cancel := context.WithTimeout(closed, max(delay, 10*time.Second))
		go func() {
			select {
			case <-c.closeCh:
				cancelClosed(dnp3.ErrClosed)
			case <-ctx.Done():
			}
		}()
		_, err := c.connect(ctx, false)
		cancel()
		cancelClosed(nil)
		if err == nil {
			return
		}
		if c.isClosed() {
			return
		}
		if !errors.Is(err, dnp3.ErrConnectFailed) {
			return // the dial succeeded, only the startup sequence failed: that channel's watch reconnects
		}
		c.mu.Lock()
		c.dialing = true
		c.mu.Unlock()
		c.setState(dnp3.StateConnecting, err)
		delay = min(delay*2, c.opts.reconnect.MaxDelay)
		wait := jittered(delay, c.opts.reconnect.Jitter)
		c.log.Warn("reconnect failed", "retry_in", wait.String(), "error", err)
		timer.Reset(wait)
	}
}

// startupDone returns the channel closed when the current startup
// sequence has ended, or nil without a channel.
func (c *Client) startupDone() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.started
}

func (c *Client) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// Close closes the channel, stops reconnecting and the automatic tasks,
// and fails pending requests with dnp3.ErrClosed. It waits for the
// client's goroutines, and for the notices and the calls of the logger
// and metrics that wait to be delivered, for at most the time of
// WithCloseTimeout. The application's code that Close calls, the Close of
// the stream (StreamOpener) and of the dual end point's listener, runs on
// goroutines of their own, which Close waits for within the same bound. A
// goroutine still in the application's code then (the Handler, the state
// handler, a Dialer or StreamOpener, a stream's or listener's Close, the
// dual end point's allow, the logger or metrics) is abandoned: Close
// returns without it, it ends when that code returns, and it delivers
// nothing more. The Accept of an opener of [Accept] still waiting on the
// application's listener is abandoned at once, whatever ended the last
// attempt: it ends when the application closes the listener, and a
// connection it returns is closed. Abandoned counts them, and
// AbandonedRunning those that have not ended yet.
//
// The last state change, to dnp3.StateDisconnected, is delivered by the
// goroutine that delivers every notice, after the earlier ones and within
// the same bound; no state change follows it.
//
// Called from the Handler or the state handler, Close does not wait for
// the goroutine it is called on: it waits until at most one goroutine of
// the client is left, and counts that one as abandoned (it is its
// caller's, or one it left because the caller is a Handler of another
// client); that goroutine delivers the notices still waiting, the last
// state change included, once the caller returns. Called from the logger
// or metrics, it does not wait for the goroutine that calls them while
// one is in progress, and counts it as abandoned likewise.
//
// A Close called while another one is in progress returns once that one
// has returned, so that the channel is closed by then (since v1.28.0);
// called from the Handler, the state handler, the logger or metrics, it
// returns at once.
//
// The library knows its own goroutines only: a goroutine the application
// starts from the Handler or the state handler, and that code then waits
// for, is not one of them. A Close called there, the first or one while
// another is in progress, waits for the Handler, which waits for it,
// until WithCloseTimeout: the Handler's goroutine is then abandoned and
// both return. Call Close from the Handler itself, or do not wait for
// the goroutine that calls it.
func (c *Client) Close() error {
	serving, observing := appframe.InServe(), appframe.InObserve()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		// Another Close is in progress or done: wait until it has
		// returned, so that the channel is closed when this one returns,
		// except on a goroutine that the first one may be waiting for.
		if !serving && !observing {
			<-c.closeDone
		}
		return nil
	}
	defer close(c.closeDone)
	deadline := time.Now().Add(c.opts.closeTimeout)
	c.closed = true
	ch := c.ch
	// Under c.mu, which setState holds as it queues a state change: no
	// change is queued after this one.
	if c.state != dnp3.StateDisconnected {
		c.state = dnp3.StateDisconnected
		if c.opts.stateHandler != nil {
			c.events.state(dnp3.StateDisconnected, nil)
		}
	}
	c.mu.Unlock()
	close(c.closeCh)
	// The stream and the dual end point's listener may be the
	// application's: they are closed on goroutines Close waits for within
	// its bound.
	if ch != nil {
		c.wg.Go(func() { ch.Close(nil) })
	}
	if c.dual != nil {
		c.wg.Go(c.dual.close)
	}
	c.detached.Close()
	keep := 0
	if serving {
		keep = 1
	}
	expired := time.NewTimer(time.Until(deadline))
	n := c.wg.WaitUntil(keep, expired.C)
	expired.Stop()
	if n > 0 && !time.Now().Before(deadline) {
		// The deadline passed: the dispatcher, if it is among those left,
		// delivers nothing more.
		c.events.stop()
	}
	if n > 0 {
		c.abandoned.Add(int64(n))
		c.log.Warn("close: goroutines abandoned in the application's code", "count", n, "timeout", c.opts.closeTimeout)
	}
	if c.lane.Close(max(time.Until(deadline), 0), observing) {
		c.abandoned.Add(1)
	}
	if c.sec.Close(max(time.Until(deadline), 0), observing) {
		c.abandoned.Add(1)
	}
	return nil
}

// Abandoned returns the number of goroutines Close returned without:
// they were still in the application's code at its deadline
// (WithCloseTimeout), or Close was called on one of them, or they wait in
// the Accept of an opener of [Accept]. Each ends when that code returns.
// The count never decreases; AbandonedRunning counts those that have not
// ended.
func (c *Client) Abandoned() int { return int(c.abandoned.Load()) }

// DecisionStats returns the counts of the calls of the client's decision
// hook, the allow of WithDualEndpoint, since New (see WithDecisionTimeout);
// zero without a dual end point. Since v1.24.0.
func (c *Client) DecisionStats() dnp3.DecisionStats {
	if c.dual == nil {
		return dnp3.DecisionStats{}
	}
	return c.dual.hook.Stats()
}

// AbandonedRunning returns the number of goroutines that Close returned
// without (Abandoned) that have not ended yet: they are still in the
// application's code. Since v1.24.0.
func (c *Client) AbandonedRunning() int {
	n := c.wg.Left() + c.detached.Left()
	if c.lane.Left() {
		n++
	}
	if c.sec.Left() {
		n++
	}
	return n
}

// Observations returns what became of the calls of the logger and
// metrics: they are made on goroutines of their own, never on one of the
// client's. Since v1.26.0 the security-relevant calls (Metrics'
// OnFramingError and OnDecodeError, ClientMetrics' OnLateResponse) have a
// goroutine, a bound and counts of their own (the Security fields), which
// the totals include.
func (c *Client) Observations() dnp3.Observations {
	st, ss := c.lane.Stats(), c.sec.Stats()
	return dnp3.Observations{
		Delivered: st.Delivered + ss.Delivered, Dropped: st.Dropped + ss.Dropped, Discarded: st.Discarded + ss.Discarded,
		SecurityDelivered: ss.Delivered, SecurityDropped: ss.Dropped, SecurityDiscarded: ss.Discarded,
	}
}

// lateResponse reports a response fragment no request takes
// (dnp3.ClientMetrics). Like every call of the application's metrics, it
// is handed to the observation goroutine at once, in the order the
// protocol makes it, and made there.
func (c *Client) lateResponse(_ context.Context, f *app.Fragment) {
	if c.cm != nil {
		c.cm.OnLateResponse(c.remoteAddr(), f.Function)
	}
}

// lockSend takes sendMu. A request waits for it until ctx ends or the
// client closes, and then fails with the context's error or
// dnp3.ErrClosed.
func (c *Client) lockSend(ctx context.Context) error {
	select {
	case c.proc.sendMu <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closeCh:
		return dnp3.ErrClosed
	}
}

func (c *Client) unlockSend() { <-c.proc.sendMu }

// setState records s and queues the change for the state handler, under
// c.mu: after Close, which queues the last change, it does nothing.
func (c *Client) setState(s dnp3.State, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	changed := c.state != s
	c.state = s
	if changed {
		close(c.stateChanged)
		c.stateChanged = make(chan struct{})
	}
	if (changed || err != nil) && c.opts.stateHandler != nil {
		c.events.state(s, err)
	}
}

func (c *Client) remoteAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.remote
}

// receive handles a fragment from the outstation on the session's
// safeReceive is receive, recovering from a panic in it (a bug reached by a
// response, or in the application's handler): the fragment is lost, as one
// lost on the line would be, instead of the panic stopping the process.
func (c *Client) safeReceive(sess *channel.Session, frag []byte) {
	defer func() {
		if r := recover(); r != nil {
			c.log.Error("panic while receiving a fragment", "panic", r, "stack", string(debug.Stack()))
		}
	}()
	c.receive(sess, frag)
}

// goroutine. The application's metrics it calls for are handed to the
// observation goroutine, which calls them: never on this goroutine.
func (c *Client) receive(sess *channel.Session, data []byte) {
	c.receiveLocked(context.Background(), sess, data)
}

// receiveLocked is receive with sendMu held.
func (c *Client) receiveLocked(ctx context.Context, sess *channel.Session, data []byte) {
	at := time.Now()
	// No request goes out while a fragment is handled: the confirmation
	// it may ask for comes first (IEEE 1815-2012 clause 4.3 Rule 13).
	c.proc.sendMu <- struct{}{}
	defer c.unlockSend()
	f, err := app.Decode(data)
	if err != nil {
		c.log.Debug("undecodable fragment dropped", "error", err)
		if m := c.opts.metrics; m != nil {
			m.OnDecodeError(c.remoteAddr(), err)
		}
		return
	}
	// A channel that ended hands on what it had queued (channel.Session):
	// a fragment of a session that is no longer the client's is neither
	// numbered nor handed to the current channel's request. Numbered under
	// the c.mu of the check, so that no channel begins in between (its
	// begun is read under c.mu).
	c.mu.Lock()
	stale := sess != c.sess
	var rx uint64
	if !stale {
		rx = c.rx.Add(1)
	}
	c.mu.Unlock()
	if stale {
		c.log.Debug("fragment of an earlier connection dropped")
		return
	}
	c.count(secauth.StatTotalMessagesReceived)
	// Reported before the fragment is handed to its request: the response
	// of a request is reported after the request's OnFragmentSent (made
	// while sendMu was held) and before its OnRequestDone.
	if m := c.opts.metrics; m != nil {
		m.OnFragmentReceived(c.remoteAddr(), f, len(data))
	}
	if c.log.DebugEnabled() {
		c.log.Debug("fragment received", "fragment", logx.Fragment(f))
	}
	if unsContradicts(f) {
		// The UNS bit selects the solicited or the unsolicited reception
		// state machine (IEEE 1815-2012 clauses 6.3 and 6.5), and a
		// confirmation carries the fragment's UNS bit (clause 4.3 Rule
		// 18): a fragment whose UNS bit contradicts its function code
		// (clause 4.2.2.4.4) is neither processed nor confirmed.
		c.log.Debug("fragment with a UNS bit contradicting its function discarded", "function", f.Function.String(), "uns", f.Control.UNS)
		return
	}
	switch f.Function {
	case app.FuncResponse, app.FuncAuthResponse:
		// Under c.mu, so that a request that ends finds every fragment
		// it was given (discardUnread).
		c.mu.Lock()
		p := c.pending
		taken := p != nil && p.accept(f, data, at, rx)
		hook := c.afterAccept
		c.mu.Unlock()
		if hook != nil {
			hook() // a test's
		}
		if !taken {
			// IEEE 1815-2012 Table 6-2 row 1: a response nobody waits for
			// is discarded, not confirmed. onStrayAuth logs it, or answers
			// a challenge of a confirmation sent before (clause 7.5.2.3.2
			// j).
			c.onStrayAuth(ctx, sess, f, data)
		}
	case app.FuncUnsolicitedResponse:
		c.receiveUnsolicited(ctx, sess, f, data, rx)
	default:
		c.log.Debug("request function sent to a master ignored", "function", f.Function.String())
	}
}

// sendConfirm sends the application confirmation f (confirmResponse makes
// it), and keeps it: the outstation may challenge it. It is sent within
// the response timeout whatever ctx's deadline.
func (c *Client) sendConfirm(ctx context.Context, sess *channel.Session, f *app.Fragment) {
	data, err := f.Encode()
	if err != nil {
		c.log.Debug("confirmation not sent", "error", err)
		return
	}
	c.mu.Lock()
	c.auth.lastConfirm = data
	c.mu.Unlock()
	ctx, cancel := c.ownTimeout(ctx)
	defer cancel()
	if err := sess.Send(ctx, data); err != nil {
		c.log.Debug("confirmation not sent", "error", err)
		return
	}
	c.sent(ctx, f, len(data))
}

// ownTimeout returns a context that ends after the response timeout,
// whatever ctx's deadline: for a message the client sends of its own
// accord.
func (c *Client) ownTimeout(context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), c.opts.responseTimeout)
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}
