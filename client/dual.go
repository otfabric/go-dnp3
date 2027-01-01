// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/internal/decision"
	"github.com/otfabric/go-dnp3/internal/logx"
)

// WithDualEndpoint makes the client a TCP dual end point (IEEE 1815-2012
// clause 13.2.3.1.3, Figure 13-7): it dials the outstation at the address
// given to New, as without the option, and also takes the connections the
// outstation establishes on l, for example to report unsolicited
// responses. Only one connection is in place at a time:
//
//   - A connection the outstation establishes while the client has none
//     is used: at once when the client is idle or waits to reconnect, and
//     by a Connect in progress when its own dial fails.
//   - One that arrives while the client is connected is closed. So is one
//     that arrives while the client's own dial succeeds: the master has
//     priority on the creation of TCP connections.
//
// A Connect whose own dial fails while no connection of the outstation
// waits returns dnp3.ErrConnectFailed: it does not wait for the
// outstation. The client takes a connection that arrives later by itself;
// [Client.WaitConnected] waits for it.
//
// allow, when not nil, validates the outstation's address (clause
// 13.2.3.1.4 b): a connection from an address it refuses is closed. It is
// called on a goroutine of its own for each connection, not on the end
// point's accept loop, so calls may overlap and allow must be safe for
// concurrent use. At most 8 decisions are in progress at once, and each
// source has a share of them: one at a time for connections from one IPv4
// address, or from one IPv6 /64 prefix (the addresses of one /64 share
// one budget). The last of the 8 places is kept for the outstation's own
// address: the IP address given to New, or else that of the last
// connection the client dialled. A connection from exactly that address
// may take any free place, beyond its source's share. Until the client has
// dialled once (New given a host name), or when the outstation connects
// from another address, its connection competes for the other 7 places,
// which 7 sources with stalled decisions can fill. A connection that
// arrives while its source holds its share, or while no place is free for
// it, is closed at once, without asking allow;
// connections from other sources are still decided. Each call of allow is
// bounded by WithDecisionTimeout: one that has not returned by then
// refuses the connection, and keeps its place until it returns. A
// connection whose
// remote address is not an IP address has no source and counts against
// the 8 only. The end point's accept loop calls no logger: its entries
// (connections refused there, Accept errors) are written by a goroutine of
// their own, so that a logger that stalls delays them but not the
// connections. While the logger is busy, the entries of one kind are
// combined: the next carries the details of the latest and count, the
// number since the last entry of its kind. Close waits for the decisions
// in progress and for these entries within WithCloseTimeout, and a
// connection allow accepts after Close is closed. The end point listens
// from the first Connect; Close closes l, on a goroutine of its own that
// it waits for within the same bound. With WithTLS,
// give a listener of tls.NewListener: the client is the TLS server of the
// connections it takes. The TLS handshake of a connection completes, on
// the goroutine of its decision and within 10 seconds, before the
// connection is offered: until then it holds a place among the 8 (with
// allow nil as well), but neither the end point nor the client's own
// dial, and one whose handshake fails is closed. WithStream excludes the
// option.
//
//	l, _ := net.Listen("tcp", ":20000")
//	c, err := client.New("192.0.2.10:20000", client.WithDualEndpoint(l, nil))
func WithDualEndpoint(l net.Listener, allow func(net.Addr) bool) Option {
	return func(o *options) error {
		if l == nil {
			return invalidOption("WithDualEndpoint: nil listener")
		}
		o.dualListener, o.dualAllow = l, allow
		return nil
	}
}

// maxDecisions bounds the calls of WithDualEndpoint's allow in progress at
// once; maxDecisionsPerSource those for connections of one source
// (sourceOf), except the outstation's own address, for which the last
// place is kept.
const (
	maxDecisions          = 8
	maxDecisionsPerSource = 1
)

// dualEndpoint holds the listening side of WithDualEndpoint.
type dualEndpoint struct {
	c     *Client
	l     net.Listener
	allow func(net.Addr) bool
	// hook bounds the calls of allow (WithDecisionTimeout).
	hook *decision.Hook
	once sync.Once
	// wake ends a reconnect wait when the outstation connects.
	wake chan struct{}

	mu sync.Mutex
	// inUse is set while a connection of the end point, dialed or taken,
	// is open.
	inUse bool
	// queued is a connection the outstation established while none was
	// in use, waiting to be taken.
	queued net.Conn
	closed bool
	// deciding counts the calls of allow in progress, at most
	// maxDecisions: each holds a place from before it starts until it
	// returns or ends its goroutine. decidingBy counts them by source.
	deciding   int
	decidingBy map[netip.Prefix]int
	// expected is the IP address of the outstation: the one given to New,
	// and then that of the client's last connection it dialled; not valid
	// while New was given a host name and no dial succeeded.
	expected netip.Addr
	// reports carries the entries of the accept loop to the logger, off
	// the accept loop (dual_reports.go).
	reports *logx.Queue
}

// woken returns the channel a reconnect wait selects on: never ready
// without a dual end point.
func (d *dualEndpoint) woken() <-chan struct{} {
	if d == nil {
		return nil
	}
	return d.wake
}

// open returns the connection of the next channel: a waiting connection
// of the outstation, else the client's own, else one the outstation
// established while the dial failed.
func (d *dualEndpoint) open(ctx context.Context) (channel.Stream, net.Addr, error) {
	d.once.Do(func() {
		// Under c.mu, as in connect: no accept after Close.
		d.c.mu.Lock()
		defer d.c.mu.Unlock()
		if d.c.closed {
			return
		}
		d.c.wg.Add(1)
		go d.accept()
	})
	if conn := d.take(); conn != nil {
		s, remote := d.use(conn)
		return s, remote, nil
	}
	conn, err := d.c.dial(ctx)
	if err == nil {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = conn.Close()
			return nil, nil, dnp3.ErrClosed
		}
		d.inUse = true
		if ip, ok := ipOf(conn.RemoteAddr()); ok {
			// The outstation's address as dialled: its place among the
			// decisions follows it (startDecision).
			d.expected = ip
		}
		q := d.queued
		d.queued = nil
		d.mu.Unlock()
		if q != nil {
			d.c.log.Info("outstation connection dropped: the master's connection has priority", "remote_addr", q.RemoteAddr().String())
			_ = q.Close()
		}
		return &dualConn{Conn: conn, d: d}, conn.RemoteAddr(), nil
	}
	if conn := d.take(); conn != nil {
		s, remote := d.use(conn)
		return s, remote, nil
	}
	return nil, nil, err
}

// take returns the waiting connection of the outstation, marking it in
// use, or nil.
func (d *dualEndpoint) take() net.Conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	conn := d.queued
	d.queued = nil
	if conn != nil {
		d.inUse = true
	}
	return conn
}

// use returns a connection the outstation established as the channel's
// stream. Its TLS handshake, when it has one, completed before it was
// offered (handshake).
func (d *dualEndpoint) use(conn net.Conn) (channel.Stream, net.Addr) {
	d.c.log.Info("outstation connected to the dual end point", "remote_addr", conn.RemoteAddr().String())
	return &dualConn{Conn: conn, d: d}, conn.RemoteAddr()
}

// handshaker returns conn's TLS handshake, or nil when conn has none.
func handshaker(conn net.Conn) interface {
	HandshakeContext(context.Context) error
} {
	hs, _ := conn.(interface {
		HandshakeContext(context.Context) error
	})
	return hs
}

// handshake completes the TLS handshake of conn, when it has one, within
// handshakeTimeout and until the client is closed, and reports whether
// conn may be offered. A connection whose handshake fails is closed: it
// never held the end point or delayed the client's own dial.
func (d *dualEndpoint) handshake(conn net.Conn, remote net.Addr) bool {
	hs := handshaker(conn)
	if hs == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	// Close ends the handshake. The watcher counts among the client's
	// goroutines, as its caller does (decide), and ends with the
	// handshake at the latest.
	d.c.wg.Go(func() {
		select {
		case <-d.c.closeCh:
			cancel()
		case <-ctx.Done():
		}
	})
	// The handshake runs the callbacks of the application's tls.Config:
	// meanwhile this goroutine counts as inside the application's code,
	// as during allow.
	d.c.wg.Enter()
	err := logx.Do(d.c.log, "TLS handshake", func() error { return hs.HandshakeContext(ctx) })
	d.c.wg.Leave()
	if err != nil {
		_ = conn.Close()
		d.c.log.Warn("outstation connection refused: TLS handshake failed", "remote_addr", remote.String(), "error", err)
		return false
	}
	return true
}

// release marks the end point free: its connection has closed.
func (d *dualEndpoint) release() {
	d.mu.Lock()
	d.inUse = false
	d.mu.Unlock()
}

// accept takes the connections the outstation establishes, until l is
// closed. It calls the application's listener, and nothing else of the
// application's: allow runs on goroutines of its own (decide), and what the
// loop logs is written by another (d.report).
//
// When the listener ends the goroutine (runtime.Goexit) instead of
// returning, the connection in hand is closed and the loop goes on in a
// new goroutine after a pause, which the client's WaitGroup counts before
// this one ends.
func (d *dualEndpoint) accept() {
	defer d.c.wg.Done()
	returned := false
	var inHand net.Conn
	defer func() {
		if returned {
			return
		}
		if inHand != nil {
			_ = inHand.Close()
		}
		d.report(reportAcceptExited, logx.Entry{})
		d.c.wg.Add(1)
		go func() {
			// A pause, so that a listener that always ends the goroutine
			// does not spin. Once the client is closed, Accept fails and
			// the loop ends.
			time.Sleep(5 * time.Millisecond)
			d.accept()
		}()
	}()
	d.acceptLoop(&inHand)
	returned = true
}

func (d *dualEndpoint) acceptLoop(inHand *net.Conn) {
	var delay time.Duration
	for {
		*inHand = nil
		// The listener is the application's: an Accept that does not return
		// normally is an Accept error. Nothing on this loop calls the
		// application's logger: what it reports goes through d.report.
		var conn net.Conn
		fail, err := logx.Try("net.Listener.Accept", func() (err error) {
			conn, err = d.l.Accept()
			return err
		})
		if fail != nil {
			d.report(reportAcceptFailure, logx.Entry{Fail: fail})
		}
		if err != nil {
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			d.report(reportAcceptFailed, logx.Entry{Err: err})
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			select {
			case <-d.c.closeCh:
				return
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		*inHand = conn
		remote := conn.RemoteAddr()
		if d.allow != nil || handshaker(conn) != nil {
			// allow is the application's and may take its time, and a TLS
			// handshake waits for the peer: both run on a goroutine of
			// their own, so that the next connection is accepted
			// meanwhile.
			*inHand = nil
			d.startDecision(conn, remote)
			continue
		}
		d.offer(conn, remote, inHand)
	}
}

// startDecision asks allow about conn on a goroutine of its own, which the
// client's WaitGroup counts, or closes conn when the end point is closed,
// when no place among maxDecisions is free for it (the last is kept for
// the outstation's own address), or when its source holds
// maxDecisionsPerSource places. A refusal is reported off the accept loop
// (d.report).
func (d *dualEndpoint) startDecision(conn net.Conn, remote net.Addr) {
	src, hasSource := sourceOf(remote)
	ip, _ := ipOf(remote)
	d.mu.Lock()
	outstation := d.expected.IsValid() && ip == d.expected
	places := maxDecisions
	if !outstation {
		places--
	}
	switch {
	case d.closed:
		d.mu.Unlock()
		_ = conn.Close()
		return
	case d.deciding >= places:
		d.mu.Unlock()
		_ = conn.Close()
		d.report(reportPlacesFull, logx.Entry{Remote: remote.String(), Limit: places})
		return
	case !outstation && hasSource && d.decidingBy[src] >= maxDecisionsPerSource:
		d.mu.Unlock()
		_ = conn.Close()
		d.report(reportShareUsed, logx.Entry{Remote: remote.String(), Limit: maxDecisionsPerSource})
		return
	}
	d.deciding++
	if hasSource {
		d.decidingBy[src]++
	}
	// The accept loop is counted in the WaitGroup while it runs: this Add
	// is not one from zero, and Close's Wait sees it.
	d.c.wg.Add(1)
	d.mu.Unlock()
	go d.decide(conn, remote, src)
}

// decide asks allow about conn, when allow is set, then completes its TLS
// handshake, when it has one (handshake), on a goroutine of its own, and
// offers the connection that passes both. An allow that does not return
// normally refuses it; one that ends its goroutine (runtime.Goexit)
// refuses it too, and is logged; one that does not return within the
// hook's bound refuses it, and decide waits for it to return. Either way
// the place among maxDecisions, and that of its source src (when valid),
// is given back once allow and the handshake have returned.
func (d *dualEndpoint) decide(conn net.Conn, remote net.Addr, src netip.Prefix) {
	defer d.c.wg.Done()
	defer func() {
		d.mu.Lock()
		d.deciding--
		if src.IsValid() {
			if d.decidingBy[src]--; d.decidingBy[src] == 0 {
				delete(d.decidingBy, src)
			}
		}
		d.mu.Unlock()
	}()
	if d.allow != nil && !d.decideAllow(conn, remote) {
		return
	}
	if !d.handshake(conn, remote) {
		return
	}
	d.offer(conn, remote, nil)
}

// decideAllow asks allow about conn within the hook's bound and reports
// whether it accepts it; a connection it refuses is closed.
func (d *dualEndpoint) decideAllow(conn net.Conn, remote net.Addr) bool {
	var ok bool
	// While allow runs, this goroutine counts as inside the application's
	// code: Close called from allow does not wait for it.
	d.c.wg.Enter()
	call, err := d.hook.Decide(func(f func()) bool { go f(); return true }, nil, func() {
		v := d.allowed(remote)
		ok = v
	})
	if err != nil {
		_ = conn.Close()
		d.c.log.Warn("outstation connection refused: allow did not return within its bound",
			"remote_addr", remote.String(), "timeout", d.hook.Bound())
		// The place stays held until the call returns.
		<-call.Done()
	}
	d.c.wg.Leave()
	switch {
	case err != nil:
		return false
	case call.Exited():
		_ = conn.Close()
		d.c.log.Error("callback ended its goroutine: outstation connection refused",
			"remote_addr", remote.String(), "error", dnp3.ErrCallbackExited)
		return false
	}
	if !ok {
		d.c.log.Warn("outstation connection refused: address not allowed", "remote_addr", remote.String())
		_ = conn.Close()
		return false
	}
	return true
}

// offer queues a connection of the outstation for the client to take,
// unless the end point is closed or a connection is in use, and closes it
// then. *inHand, when inHand is not nil, is set to nil once the
// connection is queued.
func (d *dualEndpoint) offer(conn net.Conn, remote net.Addr, inHand *net.Conn) {
	d.mu.Lock()
	switch {
	case d.closed:
		d.mu.Unlock()
		_ = conn.Close()
		return
	case d.inUse:
		// Only one connection to the same device at a time (clause
		// 13.2.3.1.3; Figure 13-7, "reject S'IN").
		d.mu.Unlock()
		_ = conn.Close()
		d.report(reportInUse, logx.Entry{Remote: remote.String()})
		return
	}
	old := d.queued
	d.queued = conn
	if inHand != nil {
		*inHand = nil
	}
	d.mu.Unlock()
	if old != nil {
		_ = old.Close() // the newer connection replaces one not yet taken
	}
	d.c.takeIncoming()
}

// allowed is allow, false when allow does not return normally.
func (d *dualEndpoint) allowed(remote net.Addr) bool {
	ok, _ := logx.Call(d.c.log, "WithDualEndpoint allow", func() (bool, error) { return d.allow(remote), nil })
	return ok
}

// close stops the end point: it closes l and a connection not yet taken.
func (d *dualEndpoint) close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.closed = true
	q := d.queued
	d.queued = nil
	d.mu.Unlock()
	_ = logx.Do(d.c.log, "net.Listener.Close", d.l.Close)
	if q != nil {
		_ = q.Close()
	}
}

// dualConn is a connection of the dual end point; closing it frees the
// end point for the next one.
type dualConn struct {
	net.Conn
	d    *dualEndpoint
	once sync.Once
}

func (c *dualConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.d.release)
	return err
}

// takeIncoming connects the client over a connection the outstation
// established on the dual end point: at once when the client is idle,
// else by waking a reconnect wait. A Connect in progress takes it itself
// when its dial fails.
func (c *Client) takeIncoming() {
	c.mu.Lock()
	switch {
	case c.closed || c.ch != nil:
		c.mu.Unlock()
		return
	case c.dialing:
		c.mu.Unlock()
		select {
		case c.dual.wake <- struct{}{}:
		default:
		}
		return
	}
	c.dialing = true
	c.mu.Unlock()
	c.wg.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		defer cancel()
		// Close ends the dial; the watcher counts among the client's
		// goroutines and ends with the dial at the latest.
		c.wg.Go(func() {
			select {
			case <-c.closeCh:
				cancel()
			case <-ctx.Done():
			}
		})
		if err := c.establish(ctx); err != nil {
			c.log.Warn("connection of the outstation failed", "error", err)
		}
	})
}
