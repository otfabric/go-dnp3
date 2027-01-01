// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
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
)

// DefaultPort is the registered DNP3 port.
const DefaultPort = 20000

// DefaultTLSPort is the port of DNP3 over TLS: IEEE 1815-2012 clause
// 7.8.8 makes 19999 the default, and clause 13.2.2.2 requires devices that
// use TLS to support it.
const DefaultTLSPort = 19999

// Server is a DNP3 outstation: a point database served to masters over
// any number of channels.
type Server struct {
	opts  options
	db    *Database
	clock *clock
	log   *logx.Logger
	sm    dnp3.ServerMetrics
	// maxAssocs is the limit of WithMaxAssociations.
	maxAssocs int
	// connShare, assocShare and freezeShare are the shares of
	// WithMaxConnectionsPerSource, WithMaxAssociationsPerSource and
	// WithMaxScheduledFreezesPerAssociation; idleAge is
	// WithAssociationIdleAge.
	connShare, assocShare, freezeShare int
	idleAge                            time.Duration
	// timeSync is the synchronization state of clock.
	timeSync syncState
	// handles assigns file handles, unique to the outstation.
	handles fileHandles

	mu        sync.Mutex
	assocs    map[link.Address]*association
	channels  map[*channel.Channel]struct{}
	listeners map[net.Listener]struct{}
	// listenedOn are the listeners of ListenAndServe that serve, in the order
	// they began (ListenAddr).
	listenedOn boundListeners
	indication app.IIN
	freezes    map[string]*scheduledFreeze // FREEZE_AT_TIME schedules, by the points they name
	// pending counts the connections Serve and ServeByMasterIP accepted
	// that are not among channels yet, in their TLS handshake: they count
	// against WithMaxConnections from the moment they are accepted.
	pending int
	closed  bool
	// connSources counts the connections reserve took a place for, by
	// source (WithMaxConnectionsPerSource); assocSources the associations
	// a frame made, by the source they are charged to
	// (WithMaxAssociationsPerSource).
	connSources, assocSources sourceCounts
	// idleQ orders the associations a frame made by when they may be
	// idle (reclaimable); srcIdleQ those of each source, forgotten when it
	// has none.
	idleQ    idleQueue
	srcIdleQ map[source]*idleQueue
	// placePasses bounds the passes of associate (maxPlacePasses).
	placePasses int
	// placeVisits counts the associations reclaimable took from the front
	// of an idle queue, which a test bounds.
	placeVisits int
	// bound are the associations bound to each channel that has not
	// ended (bindLocked): whether an association has a live connection.
	bound map[*channel.Channel][]*association
	// placeSeq numbers the associations in the order they were made.
	placeSeq uint64
	// limits counts what the limits refused or reclaimed (LimitStats).
	limits limitCounts

	// users are the secure authentication users (users.go); userGen
	// numbers their credentials.
	usersMu sync.RWMutex
	users   map[uint16]*userEntry
	userGen uint64

	closeCh chan struct{}
	// closeDone is closed when the first Close returns: a Close called
	// meanwhile waits for it.
	closeDone chan struct{}
	// closeCtx is canceled by Close: it ends the TLS handshakes of accepted
	// connections.
	closeCtx    context.Context
	cancelClose context.CancelFunc
	wg          workers.Group
	// lane delivers the calls of the application's logger and metrics,
	// and sec those of WithSecurityEvents, off the outstation's
	// goroutines: each lane has its own goroutine, bound and counts, so
	// that the security events are neither dropped for nor held behind the
	// other calls.
	lane, sec *logx.Lane
	// batchMu guards batched, the refusal events that wait in sec, by
	// kind and reason: the next refusal of the same kind and reason is
	// counted into the one that waits (observeBatched).
	batchMu sync.Mutex
	batched map[batchKey]*batchedEvent
	// abandoned counts the goroutines Close returned without: still in
	// the application's code at its deadline.
	abandoned atomic.Int64
	// pubMu orders publish: a commit takes it before it unlocks the
	// database, so every association gets the events in commit order.
	pubMu sync.Mutex
	// accepts carries what the accept loops of Serve and ServeByMasterIP
	// report to the logger and WithSecurityEvents, off those loops.
	accepts *acceptReports
	// authHook and classifyHook bound the calls of WithAuthorizer and
	// SecureAuth.Classify (WithDecisionTimeout).
	authHook, classifyHook *decision.Hook
}

// New returns an outstation configured by opts. Add points to its
// Database, then serve it with ListenAndServe, Serve or ServeConn.
func New(opts ...Option) (*Server, error) {
	o := defaultOptions()
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	maxAssocs, err := o.maxAssociations()
	if err != nil {
		return nil, err
	}
	connShare, err := checkShare("max connections", o.connShare, o.maxConns)
	if err != nil {
		return nil, err
	}
	assocShare, err := checkShare("max associations", o.assocShare, maxAssocs)
	if err != nil {
		if len(o.masters) == 0 {
			return nil, err
		}
		// With WithMasters no frame makes an association: no share applies.
		assocShare = o.assocShare
	}
	freezeShare := o.freezeShare
	if freezeShare == 0 {
		freezeShare = shareOf(MaxScheduledFreezes)
	}
	lane := logx.NewLane()
	s := &Server{
		opts:         o,
		clock:        newClock(),
		lane:         lane,
		sec:          logx.NewLane(),
		batched:      make(map[batchKey]*batchedEvent),
		log:          logx.New(o.logger, "server", "outstation", o.address).On(lane),
		freezes:      make(map[string]*scheduledFreeze),
		assocs:       make(map[link.Address]*association),
		channels:     make(map[*channel.Channel]struct{}),
		listeners:    make(map[net.Listener]struct{}),
		closeCh:      make(chan struct{}),
		closeDone:    make(chan struct{}),
		maxAssocs:    maxAssocs,
		connShare:    connShare,
		assocShare:   assocShare,
		freezeShare:  freezeShare,
		idleAge:      o.associationIdleAge(),
		connSources:  sourceCounts{},
		assocSources: sourceCounts{},
		placePasses:  maxPlacePasses,
		idleQ:        idleQueue{global: true},
		srcIdleQ:     map[source]*idleQueue{},
		bound:        make(map[*channel.Channel][]*association),
	}
	s.authHook = decision.New("Authorizer", o.decisionTimeout)
	s.classifyHook = decision.New("SecureAuth.Classify", o.decisionTimeout)
	s.closeCtx, s.cancelClose = context.WithCancel(context.Background())
	var observe func(SecurityEvent)
	if o.securityEvents != nil {
		observe = s.observe
	}
	s.accepts = newAcceptReports(s.log, observe, s.spawn)
	s.initUsers()
	// The application's metrics are called guarded: a callback that does
	// not return normally is logged, and the outstation goes on.
	sm, _ := o.metrics.(dnp3.ServerMetrics)
	s.sm = logx.ServerMetrics(sm, s.log, lane)
	if o.metrics != nil {
		// A wrapper around the application's Metrics that does not forward
		// dnp3.ServerMetrics hides it: say which was found.
		s.log.Debug("metrics configured", "server_metrics", sm != nil)
	}
	s.opts.metrics = logx.Metrics(o.metrics, s.log, lane, s.sec)
	s.db = newDatabase(s)
	for _, m := range o.masters {
		s.configure(m)
	}
	return s, nil
}

// Database returns the point database.
func (s *Server) Database() *Database { return s.db }

// Address returns the link address of the outstation.
func (s *Server) Address() link.Address { return s.opts.address }

// Now returns the time of the outstation's clock, which time
// synchronization sets.
func (s *Server) Now() time.Time { return s.clock.time() }

// SetIndications sets or clears the application controlled internal
// indications of every association: app.IINLocalControl,
// app.IINDeviceTrouble and app.IINConfigCorrupt. Other bits are ignored.
func (s *Server) SetIndications(bits app.IIN, on bool) {
	bits &= app.IINLocalControl | app.IINDeviceTrouble | app.IINConfigCorrupt
	s.mu.Lock()
	if on {
		s.indication |= bits
	} else {
		s.indication &^= bits
	}
	s.mu.Unlock()
}

func (s *Server) indications() app.IIN {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.indication
}

// Restart behaves as after a restart of the outstation: every association
// reports IIN1.7 (DEVICE_RESTART) again, its event buffer is cleared,
// unsolicited responses start over with a null unsolicited response, and,
// with WithTimeSync, its time counts as unsynchronized until the next time
// synchronization (IIN1.4). Points get the classes they were added with
// again, undoing ASSIGN_CLASS (IEEE 1815-2012 4.4.14, p. 63); deadbands
// written by a master are kept.
//
// Restart does not wait for the associations: each restarts on its own
// goroutine, before it handles anything else.
func (s *Server) Restart() {
	s.db.revertClasses()
	for _, a := range s.associations() {
		a.restartPending.Store(true)
		a.wake()
	}
}

func (s *Server) associations() []*association {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*association, 0, len(s.assocs))
	for _, a := range s.assocs {
		out = append(out, a)
	}
	return out
}

// forget frees the place of an association that ended.
func (s *Server) forget(a *association) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assocs[a.master] == a {
		delete(s.assocs, a.master)
	}
}

func (s *Server) masterAllowed(m link.Address) bool {
	if len(s.opts.masters) == 0 {
		return m <= link.MaxStationAddress
	}
	return slices.Contains(s.opts.masters, m)
}

// publish hands new events to every association, in the order of the
// commits: see publishLocked.
func (s *Server) publish(evs []event) {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.publishLocked(evs)
}

// publishLocked is publish for a caller that holds s.pubMu, which a
// commit takes before it unlocks the database: the events of two commits
// reach every association in the order of the commits.
func (s *Server) publishLocked(evs []event) {
	for _, a := range s.associations() {
		discarded := a.events.add(evs)
		for c := 1; c <= 3; c++ {
			if discarded[c] > 0 {
				s.log.Warn("event buffer overflow", "master", a.master, "class", c, "discarded", discarded[c])
				if s.sm != nil {
					s.sm.OnEventsDiscarded(c, discarded[c])
				}
			}
		}
		a.wake()
	}
}

// ListenAndServe listens on the TCP address addr, with TLS when WithTLS
// was given, and serves until Close. An empty addr is ":20000", or
// ":19999" ([DefaultTLSPort]) with TLS. ListenAddr reports the address it
// listens on.
func (s *Server) ListenAndServe(addr string) error {
	l, err := net.Listen("tcp", listenAddr(addr, s.opts.tls != nil))
	if err != nil {
		return err
	}
	// The address of the library's own listener: no code of the
	// application runs for it.
	bound := l.Addr()
	if s.opts.tls != nil {
		l = tls.NewListener(l, s.opts.tls)
	}
	return s.serveListener(l, bound)
}

// ListenAddr returns the address a ListenAndServe of the server listens
// on, for example the port the system chose for an addr with port 0: from
// when it listens, before it accepts its first connection, until it
// returns. With several in progress, it returns that of the one that
// began first; nil when none is. The listeners given to Serve are the
// application's, whose address it knows: ListenAddr leaves them out. A
// caller that runs ListenAndServe on a goroutine of its own polls
// ListenAddr until it is not nil. Since v1.29.0.
func (s *Server) ListenAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listenedOn.first()
}

// Serve accepts connections on l and serves each until Close. It returns
// nil after Close, otherwise the error that stopped the listener.
func (s *Server) Serve(l net.Listener) error { return s.serveListener(l, nil) }

// serveListener is Serve; addr, when not nil, is the address of the
// listener of ListenAndServe, which ListenAddr reports while
// serveListener runs.
func (s *Server) serveListener(l net.Listener, addr net.Addr) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		return dnp3.ErrClosed
	}
	s.listeners[l] = struct{}{}
	s.listenedOn.add(l, addr)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.listeners, l)
		s.listenedOn.remove(l)
		s.mu.Unlock()
	}()
	s.log.Info("listening", "address", l.Addr().String())
	var delay time.Duration
	// The loop calls the listener and its connections, and no other code
	// of the application: what it logs and its security events go through
	// s.accepts.
	for {
		c, remote, err := acceptConn(s.accepts, l)
		if err != nil {
			if s.isClosed() {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else, such as running out of file descriptors, may
			// pass: keep accepting after a pause.
			s.accepts.acceptFailed(err)
			delay = acceptDelay(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if !s.opts.masterIPAllowed(remote) {
			_ = c.Close()
			s.accepts.refused(refusedNotMasterIP, remote, 0, errNotMasterIP)
			continue
		}
		src := sourceOf(remote)
		if err := s.admit(src, func() { s.serveAccepted(c, remote, src) }); err != nil {
			_ = c.Close()
			if errors.Is(err, dnp3.ErrClosed) {
				return nil // accepted as Close closed the listener
			}
			s.refused(remote, err)
			continue
		}
	}
}

// The reasons of EventConnectionRefused.
var (
	errNotMasterIP    = fmt.Errorf("%w: address not among WithMasterIPs", dnp3.ErrRefused)
	errMaxConnections = fmt.Errorf("%w: WithMaxConnections reached", dnp3.ErrRefused)
	errMasterRefused  = fmt.Errorf("%w: link address not among WithMasters", dnp3.ErrRefused)
	// errSourceConnections: the source of the connection holds its share
	// (WithMaxConnectionsPerSource).
	errSourceConnections = fmt.Errorf("%w: WithMaxConnectionsPerSource reached", dnp3.ErrRefused)
)

// connIDs numbers the connections the servers of the process serve.
var connIDs atomic.Uint64

// reserve counts a connection of source src against WithMaxConnections and
// the share of src (WithMaxConnectionsPerSource), before its TLS
// handshake, and returns the reason it is refused: errMaxConnections when
// the server already holds that many, the connections it serves and those
// still in their handshake, errSourceConnections when src holds its share.
// Each refusal is counted (LimitStats).
func (s *Server) reserve(src source) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reserveLocked(src)
}

// admit is reserve for an accepted connection, and starts f, its
// goroutine, under the same lock as spawn does: it returns dnp3.ErrClosed,
// with nothing counted or started, once the server is closed.
func (s *Server) admit(src source, f func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return dnp3.ErrClosed
	}
	if err := s.reserveLocked(src); err != nil {
		return err
	}
	s.wg.Go(f)
	return nil
}

// reserveLocked is reserve for a caller that holds s.mu.
func (s *Server) reserveLocked(src source) error {
	if len(s.channels)+s.pending >= s.opts.maxConns {
		s.limits.connections.Add(1)
		return errMaxConnections
	}
	if !s.connSources.take(src, s.connShare) {
		s.limits.connectionsPerSource.Add(1)
		return errSourceConnections
	}
	s.pending++
	return nil
}

// unreserve gives back the place of a connection of src that reserve
// counted that will not be served.
func (s *Server) unreserve(src source) {
	s.mu.Lock()
	s.pending--
	s.connSources.give(src)
	s.mu.Unlock()
}

// refused reports a connection from remote that reserve refused with err,
// which is closed: logged by the accept reports, and an
// EventConnectionRefused.
func (s *Server) refused(remote net.Addr, err error) {
	kind, limit := refusedLimit, s.opts.maxConns
	if errors.Is(err, errSourceConnections) {
		kind, limit = refusedSourceLimit, s.connShare
	}
	s.accepts.refused(kind, remote, limit, err)
}

// serveAccepted runs in the goroutine of a connection that reserve
// counted: the TLS handshake, then the connection is served, counted among
// the channels instead of pending from then on.
//
// A tls.Config callback that ends the goroutine (runtime.Goexit) during
// the handshake fails it as an error would: the connection is closed and
// its place given back.
func (s *Server) serveAccepted(c net.Conn, remote net.Addr, src source) {
	handshaken := false
	defer func() {
		if !handshaken {
			s.unreserve(src)
			_ = c.Close()
			s.log.Error("callback ended its goroutine during the TLS handshake: connection closed", "remote", addrString(remote))
			s.observe(SecurityEvent{Kind: EventHandshakeFailed, Remote: remote, Err: dnp3.ErrCallbackExited})
		}
	}()
	err := handshake(s.closeCtx, s.log, c)
	handshaken = true
	if err != nil {
		s.unreserve(src)
		s.log.Warn("TLS handshake failed", "remote", addrString(remote), "error", err)
		s.observe(SecurityEvent{Kind: EventHandshakeFailed, Remote: remote, Err: err})
		return
	}
	_ = serveConn(c, remote, []*Server{s}, &src)
}

// errNoAccept is an Accept that returned neither a connection nor an error.
var errNoAccept = errors.New("net.Listener.Accept returned neither a connection nor an error")

// acceptConn accepts the next connection of l, with its remote address
// read once. The listener and its connections may be the application's:
// an Accept that does not return normally, or returns neither a
// connection nor an error, is an Accept error, and so is a connection
// whose RemoteAddr does not return normally, which is closed.
func acceptConn(r *acceptReports, l net.Listener) (net.Conn, net.Addr, error) {
	var c net.Conn
	fail, err := logx.Try("net.Listener.Accept", func() (err error) {
		c, err = l.Accept()
		return err
	})
	r.failure(failedAccept, fail)
	if err != nil {
		return nil, nil, err
	}
	if c == nil {
		return nil, nil, errNoAccept
	}
	var remote net.Addr
	fail, err = logx.Try("net.Conn.RemoteAddr", func() error {
		remote = c.RemoteAddr()
		return nil
	})
	if fail != nil {
		r.failure(failedRemoteAddr, fail)
		closeFail, _ := logx.Try("net.Conn.Close", c.Close)
		r.failure(failedClose, closeFail)
		return nil, nil, err
	}
	return c, remote, nil
}

// spawn runs f in a goroutine that Close waits for, and reports false,
// without running it, once the server is closed. The check and the Add
// are under s.mu, which Close holds as it marks the server closed: every
// Add from zero happens before Close's Wait, as sync.WaitGroup requires,
// and no goroutine starts after Close returned.
func (s *Server) spawn(f func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.wg.Go(f)
	return true
}

// acceptDelay is the pause after an Accept error: doubling from 5 ms up to
// a second.
func acceptDelay(d time.Duration) time.Duration {
	return min(max(2*d, 5*time.Millisecond), time.Second)
}

// handshakeTimeout bounds the TLS handshake of an accepted connection, so
// that a peer that stalls it cannot hold a connection slot.
var handshakeTimeout = 10 * time.Second

// handshake completes the TLS handshake of an accepted connection within
// handshakeTimeout, or until ctx ends (Close cancels it), closing it on
// failure. Other connections pass. A handshake that does not return
// normally, in a callback of the application's tls.Config, fails; log
// reports it.
func handshake(ctx context.Context, log *logx.Logger, c net.Conn) error {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := logx.Do(log, "TLS handshake", func() error { return tc.HandshakeContext(ctx) }); err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

// defaultPort returns DefaultTLSPort with TLS, DefaultPort without.
func defaultPort(tls bool) int {
	if tls {
		return DefaultTLSPort
	}
	return DefaultPort
}

// listenAddr is the address ListenAndServe listens on: addr, or every
// interface at defaultPort when addr is empty.
func listenAddr(addr string, tls bool) string {
	if addr == "" {
		return fmt.Sprintf(":%d", defaultPort(tls))
	}
	return addr
}

// streamConnected reports whether a master is connected over a stream
// (TCP, TLS or serial) that is open: DialAndServe does not connect while
// one is. A master is connected once it has been heard on the stream: a
// session of a master the server serves (WithMasters) received a frame
// addressed to the outstation. A connection on which no such master has
// spoken, also one bound at open to the only master of WithMasters, does
// not count.
func (s *Server) streamConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.channels {
		if ch.Datagram() || closing(ch) {
			continue
		}
		for _, sess := range ch.Sessions() {
			if !sess.Heard().IsZero() {
				return true
			}
		}
	}
	return false
}

// connections returns the number of connections served, and of accepted
// ones in their TLS handshake.
func (s *Server) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.channels) + s.pending
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// ServeConn serves one stream, for example a serial port or a connection
// accepted elsewhere, until it ends or the server is closed. remote names
// the peer in logs and metrics and may be nil. It returns the reason the
// stream ended: nil after Close.
//
// Since v1.25.0 the stream counts against WithMaxConnections and the share
// of its source (WithMaxConnectionsPerSource), as an accepted connection
// does; every stream whose remote is nil or not an IP address is of one
// source. A stream beyond either is closed at once and not served:
// ServeConn returns an error that matches dnp3.ErrRefused, reported as an
// EventConnectionRefused and counted (Server.LimitStats).
func (s *Server) ServeConn(rw io.ReadWriteCloser, remote net.Addr) error {
	src := sourceOf(remote)
	if err := s.reserve(src); err != nil {
		_ = rw.Close()
		s.refused(remote, err)
		return err
	}
	return serveConn(rw, remote, []*Server{s}, &src)
}

// serveStream serves a stream that takes no place of a source: a socket of
// the UDP functions, a connection of DialAndServe.
func (s *Server) serveStream(rw io.ReadWriteCloser, remote net.Addr) error {
	return serveConn(rw, remote, []*Server{s}, nil)
}

// takes reports whether a frame to local is for the server: its own
// address, a broadcast address, or the self address when enabled.
func (s *Server) takes(local link.Address) bool {
	return local == s.opts.address || local.Broadcast() || (s.opts.selfAddress && local == link.SelfAddress)
}

// serveConn serves one stream for the outstations of servers, which have
// distinct addresses: each takes the frames to its address, all of them
// the broadcasts. The channel's metrics and log are the first server's.
// With reserved, the stream is a connection that the single server's
// reserve counted for the source *reserved: it moves from pending to the
// channels in one step, so that the server's count never misses it, and
// its source's place is given back when it ends.
func serveConn(rw io.ReadWriteCloser, remote net.Addr, servers []*Server, reserved *source) error {
	lead := servers[0]
	var ch *channel.Channel
	ch = channel.New(rw, channel.Config{
		ID:      connIDs.Add(1),
		Remote:  remote,
		Metrics: lead.opts.metrics,
		Log:     lead.log.With("remote", addrString(remote)),
		Accept: func(local, master link.Address) *channel.Session {
			var first *channel.Session
			for _, s := range servers {
				if !s.takes(local) {
					continue
				}
				if !s.masterAllowed(master) {
					s.log.Debug("frame from unknown master ignored", "master", master)
					s.observe(SecurityEvent{Kind: EventMasterRefused, Connection: ch.ID(), Remote: frameRemote(ch), Master: master, Err: errMasterRefused})
					continue
				}
				sess := ch.Session(s.opts.address, master)
				if sess == nil {
					sess = s.bind(ch, master)
				}
				if sess != nil && first == nil {
					first = sess
				}
			}
			return first
		},
	})
	for i, s := range servers {
		s.mu.Lock()
		if reserved != nil {
			s.pending--
		}
		if s.closed {
			if reserved != nil {
				s.connSources.give(*reserved)
			}
			s.mu.Unlock()
			for _, o := range servers[:i] {
				o.mu.Lock()
				delete(o.channels, ch)
				o.mu.Unlock()
			}
			_ = rw.Close()
			return dnp3.ErrClosed
		}
		s.channels[ch] = struct{}{}
		s.mu.Unlock()
	}
	for _, s := range servers {
		s.log.Info("connection opened", "remote", addrString(remote))
		s.observe(SecurityEvent{Kind: EventConnectionOpened, Connection: ch.ID(), Remote: remote})
		// With a single configured master the association is known before
		// the master speaks, so that the null unsolicited response can go
		// out.
		if len(s.opts.masters) == 1 {
			s.bind(ch, s.opts.masters[0])
		}
	}
	ch.Start()
	if wait, ok := silentLimit(remote, servers); ok && len(ch.Sessions()) == 0 {
		// The keep-alive of IEEE 1815-2012 clause 13.2.3.3.1 runs per
		// master, and no master has spoken yet: a TCP connection that
		// stays silent for a keep-alive interval and a link timeout is
		// deemed broken, as an unanswered keep-alive would be.
		t := time.AfterFunc(wait, func() {
			if len(ch.Sessions()) == 0 {
				ch.Close(fmt.Errorf("%w: no master spoke on the connection within the keep-alive interval", dnp3.ErrTimeout))
			}
		})
		defer t.Stop()
	}
	<-ch.Done()

	err := ch.Err()
	for _, s := range servers {
		s.mu.Lock()
		delete(s.channels, ch)
		if reserved != nil {
			s.connSources.give(*reserved)
		}
		s.unbindLocked(ch, time.Now())
		s.mu.Unlock()
		s.log.Info("connection closed", "remote", addrString(remote), "error", err)
		s.observe(SecurityEvent{Kind: EventConnectionClosed, Connection: ch.ID(), Remote: remote, Err: err})
	}
	return err
}

// silentLimit returns how long a TCP connection may stay without a
// master: the longest keep-alive interval plus link timeout of servers.
// It is false for other streams, such as serial lines and datagram
// sockets, and when a server has disabled its keep-alive.
func silentLimit(remote net.Addr, servers []*Server) (time.Duration, bool) {
	if _, ok := remote.(*net.TCPAddr); !ok {
		return 0, false
	}
	var wait time.Duration
	for _, s := range servers {
		ka, to := s.opts.link.KeepAlive, s.opts.link.Timeout
		if ka < 0 {
			return 0, false
		}
		if ka == 0 {
			ka = 60 * time.Second
		}
		if to <= 0 {
			to = 2 * time.Second
		}
		wait = max(wait, ka+to)
	}
	return wait, true
}

// bind adds the session of master on ch and attaches it to the master's
// association, which a frame on ch makes when there is none: charged to
// the source of the frame (frameRemote).
func (s *Server) bind(ch *channel.Channel, master link.Address) *channel.Session {
	remote := frameRemote(ch)
	a, err := s.associate(master, ch, sourceOf(remote))
	if err != nil {
		if s.log.DebugEnabled() {
			limit := s.maxAssocs
			if errors.Is(err, errSourceAssociations) {
				limit = s.assocShare
			}
			s.log.Debug("frame of a new master dropped: association limit reached", "master", master, "limit", limit, "error", err)
		}
		if m := s.opts.metrics; m != nil {
			m.OnDecodeError(ch.Remote(), err)
		}
		s.observe(SecurityEvent{Kind: EventMasterRefused, Connection: ch.ID(), Remote: remote, Master: master, Err: err})
		return nil
	}
	if a == nil {
		return nil
	}
	ka := s.opts.link.KeepAlive
	if ka == 0 {
		ka = 60 * time.Second
	}
	var sess *channel.Session
	sess = ch.AddSession(channel.SessionConfig{
		Local:           s.opts.address,
		Remote:          master,
		SelfAddress:     s.opts.selfAddress,
		Confirmed:       s.opts.link.Confirmed,
		ResponseTimeout: s.opts.link.Timeout,
		Retries:         s.opts.link.Retries,
		KeepAlive:       max(ka, 0),
		MaxFragment:     s.opts.maxRxFragment,
		OnFragment: func(frag []byte, dest link.Address) {
			a.receive(sess, frag, dest)
		},
	})
	return s.attachSession(a, sess)
}

// CloseConnections closes every current client connection without
// stopping the listeners: masters may reconnect. Associations and their
// event buffers are kept.
func (s *Server) CloseConnections() {
	s.mu.Lock()
	chans := make([]*channel.Channel, 0, len(s.channels))
	for ch := range s.channels {
		chans = append(chans, ch)
	}
	s.mu.Unlock()
	for _, ch := range chans {
		ch.Close(nil)
	}
}

// Close stops the listeners, closes every connection, ends the TLS
// handshakes in progress and stops the associations. It waits for their
// goroutines to end, and for the calls of the logger, metrics and
// WithSecurityEvents that wait to be made, for at most the time of
// WithCloseTimeout. The application's code that Close calls, the Close of
// the listeners and of the streams given to ServeConn, runs on goroutines
// of their own, which Close waits for within the same bound. A goroutine
// still in the application's code then, a [Handler] method, a decision
// hook, a listener's or stream's Close, a tls.Config callback or one of
// those calls, is abandoned: Close returns without it, it ends when that
// code returns, and it serves nothing more. Abandoned counts them, and
// AbandonedRunning those that have not ended yet; the calls not made are
// counted as discarded (Observations).
//
// Called from a Handler method or a decision hook, Close does not wait for
// the goroutine it is called on: it waits until at most one goroutine of
// the server is left, and counts that one as abandoned (it is its
// caller's, or one it left because the caller is a Handler of another
// server). Called from the logger, metrics or WithSecurityEvents, it does
// not wait for the goroutine that calls them while one is in progress, nor
// (since v1.25.0, when WithSecurityEvents has a goroutine of its own) for a
// call in progress on the other of the two, and counts each as abandoned
// likewise.
//
// A Close called while another one is in progress, the Close of a
// [Group] of the server's included, returns once that one has returned,
// so that the connections are closed by then (since v1.28.0); called from
// a Handler method, a decision hook, the logger, metrics or
// WithSecurityEvents, it returns at once.
//
// The library knows its own goroutines only: a goroutine the application
// starts from a Handler method or a decision hook, and that code then
// waits for, is not one of them. A Close called there, the first or one
// while another is in progress, waits for that code, which waits for it,
// until WithCloseTimeout: the code's goroutine is then abandoned and both
// return. Call Close from that code itself, or do not wait for the
// goroutine that calls it.
func (s *Server) Close() error {
	return s.close(appframe.InServe(), appframe.InObserve())
}

// close is Close: serving and observing say whether it is called from a
// goroutine that runs Handler methods or decision hooks
// (appframe.InServe), or from one that runs the observations
// (appframe.InObserve).
func (s *Server) close(serving, observing bool) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		// Another Close is in progress or done: wait until it has
		// returned, so that the connections are closed when this one
		// returns, except on a goroutine that the first one may be
		// waiting for.
		if !serving && !observing {
			<-s.closeDone
		}
		return nil
	}
	defer close(s.closeDone)
	deadline := time.Now().Add(s.opts.closeTimeout)
	s.closed = true
	close(s.closeCh)
	s.cancelClose()
	for _, f := range s.freezes {
		f.timer.Stop()
	}
	clear(s.freezes)
	listeners := make([]net.Listener, 0, len(s.listeners))
	for l := range s.listeners {
		listeners = append(listeners, l)
	}
	chans := make([]*channel.Channel, 0, len(s.channels))
	for ch := range s.channels {
		chans = append(chans, ch)
	}
	assocs := make([]*association, 0, len(s.assocs))
	for _, a := range s.assocs {
		assocs = append(assocs, a)
	}
	s.mu.Unlock()
	for _, a := range assocs {
		a.close()
	}
	// The listeners and the streams may be the application's: they are
	// closed on goroutines Close waits for within its bound, as for the
	// associations, so that a Close of theirs that blocks holds neither
	// the caller nor the rest of Close. A Serve that has not registered
	// its listener yet sees closed and closes it itself.
	if len(listeners) > 0 {
		s.wg.Go(func() { closeListeners(s.log, listeners) })
	}
	for _, ch := range chans {
		s.wg.Go(func() { ch.Close(nil) })
	}
	keep := 0
	if serving {
		keep = 1
	}
	expired := time.NewTimer(time.Until(deadline))
	defer expired.Stop()
	if n := s.wg.WaitUntil(keep, expired.C); n > 0 {
		s.abandoned.Add(int64(n))
		s.log.Warn("close: goroutines abandoned in the application's code", "count", n, "timeout", s.opts.closeTimeout)
	}
	if s.lane.Close(max(time.Until(deadline), 0), observing) {
		s.abandoned.Add(1)
	}
	if s.sec.Close(max(time.Until(deadline), 0), observing) {
		s.abandoned.Add(1)
	}
	s.discardBatched()
	return nil
}

// Abandoned returns the number of goroutines Close returned without:
// they were still in the application's code at its deadline
// (WithCloseTimeout), or Close was called on one of them. Each ends when
// that code returns. The count never decreases; AbandonedRunning counts
// those that have not ended.
func (s *Server) Abandoned() int { return int(s.abandoned.Load()) }

// ServerDecisionStats counts the calls of the decision hooks of a server
// (see WithDecisionTimeout). Since v1.24.0.
type ServerDecisionStats struct {
	Authorizer dnp3.DecisionStats
	Classify   dnp3.DecisionStats
}

// DecisionStats returns the counts of the calls of the server's decision
// hooks, WithAuthorizer and SecureAuth.Classify, since New (see
// WithDecisionTimeout). Since v1.24.0.
func (s *Server) DecisionStats() ServerDecisionStats {
	return ServerDecisionStats{Authorizer: s.authHook.Stats(), Classify: s.classifyHook.Stats()}
}

// AbandonedRunning returns the number of goroutines that Close returned
// without (Abandoned) that have not ended yet: they are still in the
// application's code. Since v1.24.0.
func (s *Server) AbandonedRunning() int {
	n := s.wg.Left()
	if s.lane.Left() {
		n++
	}
	if s.sec.Left() {
		n++
	}
	return n
}

// Observations returns what became of the calls of the logger, metrics
// and WithSecurityEvents: they are made on goroutines of their own, never
// on one of the outstation's. Since v1.25.0 the calls of
// WithSecurityEvents have a goroutine, a bound and counts of their own
// (the Security fields), which the totals include.
func (s *Server) Observations() dnp3.Observations {
	st, ss := s.lane.Stats(), s.sec.Stats()
	return dnp3.Observations{
		Delivered: st.Delivered + ss.Delivered, Dropped: st.Dropped + ss.Dropped, Discarded: st.Discarded + ss.Discarded,
		SecurityDelivered: ss.Delivered, SecurityDropped: ss.Dropped, SecurityDiscarded: ss.Discarded,
	}
}

// closeListeners closes ls, which may be the application's listeners. A
// Close that panics is logged; one that ends the goroutine
// (runtime.Goexit) does not leave the listeners after it open.
func closeListeners(log *logx.Logger, ls []net.Listener) {
	for i, l := range ls {
		returned := false
		func() {
			defer func() {
				if !returned {
					log.Error("callback ended its goroutine", "callback", "net.Listener.Close", "error", dnp3.ErrCallbackExited)
					closeListeners(log, ls[i+1:])
				}
			}()
			_ = logx.Do(log, "net.Listener.Close", l.Close)
			returned = true
		}()
	}
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// clock is the outstation's time: the system clock plus the offset that
// time synchronization established.
type clock struct {
	mu     sync.Mutex
	offset time.Duration
}

func newClock() *clock { return &clock{} }

func (c *clock) time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *clock) now() app.Timestamp { return app.TimestampOf(c.time()) }

// set makes the clock read t at the system time at.
func (c *clock) set(t, at time.Time) {
	c.mu.Lock()
	c.offset = t.Sub(at)
	c.mu.Unlock()
}

// handlerContext returns the context handler calls run with: canceled
// when the server closes. Until cancel, the association that calls it
// counts as inside the application's code (workers.Group.Enter): Close
// called from the handler does not wait for it.
func (s *Server) handlerContext() (context.Context, context.CancelFunc) {
	ctx, cancel := s.closeContext()
	s.wg.Enter()
	return ctx, func() {
		cancel()
		s.wg.Leave()
	}
}

// closeContext returns a context canceled when the server closes.
func (s *Server) closeContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-s.closeCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
