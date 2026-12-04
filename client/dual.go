// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/channel"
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
// allow, when not nil, validates the outstation's address (clause
// 13.2.3.1.4 b): a connection from an address it refuses is closed. It is
// called on a goroutine of its own for each connection, not on the end
// point's accept loop, so calls may overlap and allow must be safe for
// concurrent use. At most 8 decisions are in progress at once: a
// connection that arrives while 8 are is closed at once, without asking
// allow. Close waits for the decisions in progress, and a connection allow
// accepts after Close is closed. The end point listens from the first
// Connect; Close closes l. With WithTLS,
// give a listener of tls.NewListener: the client is the TLS server of the
// connections it takes. WithStream excludes the option.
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
// once.
const maxDecisions = 8

// dualEndpoint holds the listening side of WithDualEndpoint.
type dualEndpoint struct {
	c     *Client
	l     net.Listener
	allow func(net.Addr) bool
	once  sync.Once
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
	// returns or ends its goroutine.
	deciding int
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
		return d.use(ctx, conn)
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
		return d.use(ctx, conn)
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

// use completes the TLS handshake of a connection the outstation
// established, when it has one, and returns it as the channel's stream.
func (d *dualEndpoint) use(ctx context.Context, conn net.Conn) (channel.Stream, net.Addr, error) {
	if hs, ok := conn.(interface {
		HandshakeContext(context.Context) error
	}); ok {
		hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		// The handshake runs the callbacks of the application's tls.Config.
		err := logx.Do(d.c.log, "TLS handshake", func() error { return hs.HandshakeContext(hctx) })
		cancel()
		if err != nil {
			_ = conn.Close()
			d.release()
			return nil, nil, fmt.Errorf("TLS handshake: %w", err)
		}
	}
	d.c.log.Info("outstation connected to the dual end point", "remote_addr", conn.RemoteAddr().String())
	return &dualConn{Conn: conn, d: d}, conn.RemoteAddr(), nil
}

// release marks the end point free: its connection has closed.
func (d *dualEndpoint) release() {
	d.mu.Lock()
	d.inUse = false
	d.mu.Unlock()
}

// accept takes the connections the outstation establishes, until l is
// closed. It calls the application's listener; allow runs on goroutines of
// its own (decide).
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
		d.c.log.Error("callback ended its goroutine: the dual end point goes on accepting", "error", dnp3.ErrCallbackExited)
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
		// normally is an Accept error.
		conn, err := logx.Call(d.c.log, "net.Listener.Accept", d.l.Accept)
		if err != nil {
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			d.c.log.Warn("dual end point accept failed", "error", err)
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
		if d.allow != nil {
			// allow is the application's and may take its time: it is
			// asked on a goroutine of its own, so that the next connection
			// is accepted meanwhile.
			*inHand = nil
			d.startDecision(conn, remote)
			continue
		}
		d.offer(conn, remote, inHand)
	}
}

// startDecision asks allow about conn on a goroutine of its own, which the
// client's WaitGroup counts, or closes conn when the end point is closed
// or maxDecisions calls of allow are in progress.
func (d *dualEndpoint) startDecision(conn net.Conn, remote net.Addr) {
	d.mu.Lock()
	switch {
	case d.closed:
		d.mu.Unlock()
		_ = conn.Close()
		return
	case d.deciding >= maxDecisions:
		d.mu.Unlock()
		d.c.log.Warn("outstation connection refused: too many decisions of allow in progress",
			"remote_addr", remote.String(), "limit", maxDecisions)
		_ = conn.Close()
		return
	}
	d.deciding++
	// The accept loop is counted in the WaitGroup while it runs: this Add
	// is not one from zero, and Close's Wait sees it.
	d.c.wg.Add(1)
	d.mu.Unlock()
	go d.decide(conn, remote)
}

// decide asks allow about conn and offers the connection it accepts. An
// allow that does not return normally refuses it; one that ends the
// goroutine (runtime.Goexit) refuses it too, and is logged. Either way the
// place among maxDecisions is given back.
func (d *dualEndpoint) decide(conn net.Conn, remote net.Addr) {
	defer d.c.wg.Done()
	returned := false
	defer func() {
		d.mu.Lock()
		d.deciding--
		d.mu.Unlock()
		if !returned {
			_ = conn.Close()
			d.c.log.Error("callback ended its goroutine: outstation connection refused",
				"remote_addr", remote.String(), "error", dnp3.ErrCallbackExited)
		}
	}()
	ok := d.allowed(remote)
	returned = true
	if !ok {
		d.c.log.Warn("outstation connection refused: address not allowed", "remote_addr", remote.String())
		_ = conn.Close()
		return
	}
	d.offer(conn, remote, nil)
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
		d.c.log.Warn("outstation connection refused: already connected", "remote_addr", remote.String())
		_ = conn.Close()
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
		go func() {
			select {
			case <-c.closeCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		if err := c.establish(ctx); err != nil {
			c.log.Warn("connection of the outstation failed", "error", err)
		}
	})
}
