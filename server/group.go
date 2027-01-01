// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/appframe"
	"github.com/otfabric/go-dnp3/internal/workers"
	"github.com/otfabric/go-dnp3/link"
)

// Group serves several outstations on the same connections: a multi-drop
// channel (IEEE 1815-2012 clause 9), where every station takes the frames
// to its own link address and all of them the broadcasts. Each outstation
// is a [Server] with its own address, database, handler and options; the
// group only shares the listeners and connections, so that a master
// reaches each by its address over one port or one serial line.
type Group struct {
	servers []*Server

	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	// listenedOn are the listeners of ListenAndServe that serve, in the order
	// they began (ListenAddr).
	listenedOn boundListeners
	conns      int
	// sources counts the connections by source
	// (WithMaxConnectionsPerSource).
	sources sourceCounts
	closed  bool
	// closeDone is closed when the first Close returns: a Close called
	// meanwhile waits for it.
	closeDone chan struct{}
	// limits counts the connections the group refused (LimitStats).
	limits limitCounts
	// wg counts the goroutines of the accepted connections: their TLS
	// handshakes, then serving them.
	wg workers.Group
	// abandoned counts the goroutines Close returned without.
	abandoned atomic.Int64
	// accepts carries what the accept loops of Serve and ServeByMasterIP
	// report to the first server's logger and WithSecurityEvents, off
	// those loops.
	accepts *acceptReports
}

// NewGroup returns a group of servers, which must have distinct
// addresses. The servers are served through the group: do not serve them
// on their own as well.
func NewGroup(servers ...*Server) (*Group, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("%w: a group without servers", dnp3.ErrInvalidOption)
	}
	seen := map[link.Address]bool{}
	for _, s := range servers {
		if s == nil {
			return nil, fmt.Errorf("%w: a nil server in a group", dnp3.ErrInvalidOption)
		}
		if seen[s.opts.address] {
			return nil, fmt.Errorf("%w: two servers with the address %d", dnp3.ErrInvalidOption, s.opts.address)
		}
		seen[s.opts.address] = true
	}
	g := &Group{servers: append([]*Server(nil), servers...), listeners: map[net.Listener]struct{}{}, sources: sourceCounts{},
		closeDone: make(chan struct{})}
	first := g.servers[0]
	var observe func(SecurityEvent)
	if first.opts.securityEvents != nil {
		observe = first.observe
	}
	g.accepts = newAcceptReports(first.log, observe, g.spawn)
	return g, nil
}

// Servers returns the servers of the group, in the order given.
func (g *Group) Servers() []*Server { return append([]*Server(nil), g.servers...) }

// ListenAndServe listens on the TCP address addr, with the TLS
// configuration of the first server's WithTLS when it has one, and serves
// until Close. An empty addr is ":20000", or ":19999" ([DefaultTLSPort])
// with TLS. ListenAddr reports the address it listens on.
func (g *Group) ListenAndServe(addr string) error {
	l, err := net.Listen("tcp", listenAddr(addr, g.servers[0].opts.tls != nil))
	if err != nil {
		return err
	}
	bound := l.Addr()
	if cfg := g.servers[0].opts.tls; cfg != nil {
		l = tls.NewListener(l, cfg)
	}
	return g.serveListener(l, bound)
}

// ListenAddr returns the address a ListenAndServe of the group listens
// on, as Server.ListenAddr does: from when it listens until it returns,
// that of the one that began first when several are in progress, nil
// when none is; the listeners given to Serve are left out. Since v1.29.0.
func (g *Group) ListenAddr() net.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.listenedOn.first()
}

// Serve accepts connections on l and serves each until Close. A
// connection is refused while the group holds as many as the smallest
// WithMaxConnections of its servers, or, since v1.25.0, while its source
// holds as many as the smallest WithMaxConnectionsPerSource of its
// servers (Group.LimitStats). It returns nil after Close, otherwise the
// error that stopped the listener.
func (g *Group) Serve(l net.Listener) error { return g.serveListener(l, nil) }

// serveListener is Serve; addr, when not nil, is the address of the
// listener of ListenAndServe, which ListenAddr reports while
// serveListener runs.
func (g *Group) serveListener(l net.Listener, addr net.Addr) error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		_ = l.Close()
		return dnp3.ErrClosed
	}
	g.listeners[l] = struct{}{}
	g.listenedOn.add(l, addr)
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.listeners, l)
		g.listenedOn.remove(l)
		g.mu.Unlock()
	}()
	var delay time.Duration
	// As Server.Serve's, the loop calls no code of the application but
	// the listener and its connections (g.accepts).
	for {
		c, remote, err := acceptConn(g.accepts, l)
		if err != nil {
			if g.isClosed() {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			g.accepts.acceptFailed(err)
			delay = acceptDelay(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if !g.masterIPAllowed(remote) {
			_ = c.Close()
			g.accepts.refused(refusedNotMasterIP, remote, 0, errNotMasterIP)
			continue
		}
		src := sourceOf(remote)
		if err := g.admit(src, func() { g.serveAccepted(c, remote, src, g.handshake) }); err != nil {
			_ = c.Close()
			if errors.Is(err, dnp3.ErrClosed) {
				return nil // accepted as Close closed the listener
			}
			g.refused(remote, err)
			continue
		}
	}
}

// serveAccepted runs in the goroutine of one accepted connection of src:
// the handshake, then the connection is served; it releases the
// connection's place (acquire) when the connection ends.
func (g *Group) serveAccepted(c net.Conn, remote net.Addr, src source, handshake func(net.Conn) error) {
	defer g.release(src)
	handshaken := false
	defer func() {
		if !handshaken {
			// A tls.Config callback ended the goroutine (runtime.Goexit).
			_ = c.Close()
			g.servers[0].log.Error("callback ended its goroutine during the TLS handshake: connection closed", "remote", addrString(remote))
			g.servers[0].observe(SecurityEvent{Kind: EventHandshakeFailed, Remote: remote, Err: dnp3.ErrCallbackExited})
		}
	}()
	err := handshake(c)
	handshaken = true
	if err != nil {
		g.servers[0].log.Warn("TLS handshake failed", "remote", addrString(remote), "error", err)
		g.servers[0].observe(SecurityEvent{Kind: EventHandshakeFailed, Remote: remote, Err: err})
		return
	}
	_ = g.serve(c, remote)
}

// handshake is the TLS handshake of a connection the group accepted: it
// ends when the group is closed, which closes its first server.
func (g *Group) handshake(c net.Conn) error {
	return handshake(g.servers[0].closeCtx, g.servers[0].log, c)
}

// spawn is Server.spawn for the group: f runs in a goroutine that Close
// waits for, unless the group is closed.
func (g *Group) spawn(f func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Go(f)
	return true
}

// ServeConn serves one stream, for example a serial port, for every
// outstation of the group until it ends or the group is closed. Since
// v1.25.0 the stream counts against the group's connections and the share
// of its source, in the group and in each of its servers, as an accepted
// connection does (see Server.ServeConn): a
// stream beyond either is closed at once, and ServeConn returns an error
// that matches dnp3.ErrRefused.
func (g *Group) ServeConn(rw io.ReadWriteCloser, remote net.Addr) error {
	src := sourceOf(remote)
	if err := g.acquire(src); err != nil {
		_ = rw.Close()
		g.refused(remote, err)
		return err
	}
	defer g.release(src)
	return g.serve(rw, remote)
}

// serve serves rw for the outstations of the group.
func (g *Group) serve(rw io.ReadWriteCloser, remote net.Addr) error {
	if g.isClosed() {
		_ = rw.Close()
		return dnp3.ErrClosed
	}
	return serveConn(rw, remote, g.servers, nil)
}

// ServeUDP serves the outstations of the group over UDP on pc, as
// [Server.ServeUDP] does for one.
func (g *Group) ServeUDP(pc net.PacketConn) error {
	return g.serve(&udpStream{pc: pc, allow: g.masterIPAllowed}, pc.LocalAddr())
}

// masterIPAllowed reports whether every server of the group takes a master
// at a (WithMasterIPs).
func (g *Group) masterIPAllowed(a net.Addr) bool {
	for _, s := range g.servers {
		if !s.opts.masterIPAllowed(a) {
			return false
		}
	}
	return true
}

// limit is the smallest WithMaxConnections of the group's servers.
func (g *Group) limit() int {
	limit := g.servers[0].opts.maxConns
	for _, s := range g.servers[1:] {
		limit = min(limit, s.opts.maxConns)
	}
	return limit
}

// share is the smallest WithMaxConnectionsPerSource of the group's
// servers.
func (g *Group) share() int {
	share := g.servers[0].connShare
	for _, s := range g.servers[1:] {
		share = min(share, s.connShare)
	}
	return share
}

// acquire counts a connection of src in, unless the group holds its limit
// (errMaxConnections) or src its share (errSourceConnections); a refusal
// is counted.
func (g *Group) acquire(src source) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.acquireLocked(src)
}

// admit is acquire for an accepted connection, and starts f, its
// goroutine, under the same lock as spawn does: it returns dnp3.ErrClosed,
// with nothing counted or started, once the group is closed.
func (g *Group) admit(src source, f func()) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return dnp3.ErrClosed
	}
	if err := g.acquireLocked(src); err != nil {
		return err
	}
	g.wg.Go(f)
	return nil
}

// acquireLocked is acquire for a caller that holds g.mu.
func (g *Group) acquireLocked(src source) error {
	limit, share := g.limit(), g.share()
	if g.conns >= limit {
		g.limits.connections.Add(1)
		return errMaxConnections
	}
	if !g.sources.take(src, share) {
		g.limits.connectionsPerSource.Add(1)
		return errSourceConnections
	}
	// The connection is one of each server's too: its source's share of a
	// server counts the connections of the server's own accept paths and
	// of every group it is in.
	for i, s := range g.servers {
		s.mu.Lock()
		ok := s.connSources.take(src, s.connShare)
		s.mu.Unlock()
		if !ok {
			for _, o := range g.servers[:i] {
				o.mu.Lock()
				o.connSources.give(src)
				o.mu.Unlock()
			}
			g.sources.give(src)
			g.limits.connectionsPerSource.Add(1)
			return &limitError{err: errSourceConnections, limit: s.connShare}
		}
	}
	g.conns++
	return nil
}

// release counts a connection of src out.
func (g *Group) release(src source) {
	g.mu.Lock()
	g.conns--
	g.sources.give(src)
	for _, s := range g.servers {
		s.mu.Lock()
		s.connSources.give(src)
		s.mu.Unlock()
	}
	g.mu.Unlock()
}

// limitError is a refusal by a limit other than the group's own: limit
// is the one reached.
type limitError struct {
	err   error
	limit int
}

func (e *limitError) Error() string { return e.err.Error() }
func (e *limitError) Unwrap() error { return e.err }

// refused reports a connection from remote that acquire refused with err,
// which is closed.
func (g *Group) refused(remote net.Addr, err error) {
	kind, limit := refusedLimit, g.limit()
	if errors.Is(err, errSourceConnections) {
		kind, limit = refusedSourceLimit, g.share()
	}
	if le, ok := errors.AsType[*limitError](err); ok {
		limit = le.limit // a member server's own share
	}
	g.accepts.refused(kind, remote, limit, err)
}

// LimitStats returns the connections the group refused since NewGroup;
// the associations are its servers' (Server.LimitStats). Since v1.25.0.
func (g *Group) LimitStats() LimitStats { return g.limits.stats() }

func (g *Group) isClosed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed
}

// Close stops the listeners and closes every server of the group, and
// with them the connections, at once: it takes no longer than the
// longest WithCloseTimeout of its servers. The listeners' Close runs on a
// goroutine of its own, which the first server's Close waits for and
// counts as its own, and the members' Close each on one, so that one that
// blocks holds neither the caller nor the rest. The goroutines of
// the group's accepted connections (their TLS handshakes, with the
// callbacks of the application's tls.Config) are waited for until the
// same deadline; one still running then is abandoned and counted
// (Group.Abandoned, Group.AbandonedRunning). Called from a member's
// Handler, decision hook or observations, Close closes each member as
// that member's Close does when called there.
//
// A Close called while another one is in progress returns once that one
// has returned (since v1.28.0); called from a member's Handler, decision
// hook or observations, it returns at once. A Close called on a goroutine
// the application starts from such code, and that code waits for, waits
// until WithCloseTimeout, as Server.Close does.
func (g *Group) Close() error {
	serving, observing := appframe.InServe(), appframe.InObserve()
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		// Another Close is in progress or done: wait until it has
		// returned, except on a goroutine that the first one may be
		// waiting for.
		if !serving && !observing {
			<-g.closeDone
		}
		return nil
	}
	defer close(g.closeDone)
	g.closed = true
	listeners := make([]net.Listener, 0, len(g.listeners))
	for l := range g.listeners {
		listeners = append(listeners, l)
	}
	g.mu.Unlock()
	var timeout time.Duration
	for _, s := range g.servers {
		timeout = max(timeout, s.opts.closeTimeout)
	}
	expired := time.NewTimer(timeout)
	defer expired.Stop()
	if len(listeners) > 0 {
		// Counted among the first server's goroutines, whose logger it
		// writes to: its Close waits for it before it closes the logger.
		first := g.servers[0]
		first.wg.Go(func() { closeListeners(first.log, listeners) })
	}
	var closing sync.WaitGroup
	for _, s := range g.servers {
		closing.Go(func() { _ = s.close(serving, observing) })
	}
	closing.Wait()
	if n := g.wg.WaitUntil(0, expired.C); n > 0 {
		g.abandoned.Add(int64(n))
		g.servers[0].log.Warn("close: goroutines of the group abandoned in the application's code", "count", n, "timeout", timeout)
	}
	return nil
}

// Abandoned returns the number of goroutines of the group's own, those of
// its accepted connections (their TLS handshakes and serving them), that
// Close returned without. The count never decreases; the members count
// theirs (Server.Abandoned). Since v1.24.0.
func (g *Group) Abandoned() int { return int(g.abandoned.Load()) }

// AbandonedRunning returns the number of goroutines counted in Abandoned
// that have not ended yet. Since v1.24.0.
func (g *Group) AbandonedRunning() int { return g.wg.Left() }
