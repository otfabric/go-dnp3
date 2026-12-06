// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// Tests of the per-source shares of the connection and association places
// (WithMaxConnectionsPerSource, WithMaxAssociationsPerSource), and of the
// association places given to new masters (WithAssociationIdleAge). Most
// run in a synctest bubble, on net.Pipe connections with chosen remote
// addresses, so that the idle age passes at once.

// tcpFrom is a TCP address of ip.
func tcpFrom(ip string, port uint16) net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), port))
}

// frameFrom is a single-frame request of master src to outstation dest.
func frameFrom(t *testing.T, dest, src link.Address, f *app.Fragment) link.Frame {
	t.Helper()
	fr := requestFrame(t, dest, f)
	fr.Src = src
	return fr
}

// placePeer is a master's end of a stream the outstation serves: it sends
// requests of any master address and records what it receives, answering
// the outstation's keep-alives.
type placePeer struct {
	t      *testing.T
	conn   net.Conn
	mu     sync.Mutex
	got    map[link.Address]int // responses received, by master
	done   chan struct{}        // closed when the outstation closed the stream
	served chan error           // what serve returned
}

// newPlacePeer serves a pipe with serve (ServeConn, a group's ServeConn)
// from remote.
func newPlacePeer(t *testing.T, serve func(io.ReadWriteCloser, net.Addr) error, remote net.Addr) *placePeer {
	t.Helper()
	near, far := net.Pipe()
	p := &placePeer{t: t, conn: far, got: map[link.Address]int{}, done: make(chan struct{}), served: make(chan error, 1)}
	t.Cleanup(func() { _ = far.Close() })
	go func() { p.served <- serve(near, remote) }()
	go p.read()
	return p
}

// newAcceptedPeer hands l a connection from remote.
func newAcceptedPeer(t *testing.T, l *placeListener, remote net.Addr) *placePeer {
	t.Helper()
	near, far := net.Pipe()
	p := &placePeer{t: t, conn: far, got: map[link.Address]int{}, done: make(chan struct{}), served: make(chan error, 1)}
	t.Cleanup(func() { _ = far.Close() })
	l.conns <- remoteConn{Conn: near, remote: remote}
	go p.read()
	return p
}

func (p *placePeer) read() {
	defer close(p.done)
	r := link.NewReader(p.conn)
	for {
		f, err := r.ReadFrame()
		if err != nil {
			return
		}
		switch f.Function {
		case link.PrimaryRequestLinkStatus:
			b, _ := (&link.Frame{Dir: true, Function: link.SecondaryLinkStatus, Dest: f.Src, Src: f.Dest}).Encode()
			go func() { _, _ = p.conn.Write(b) }()
		case link.PrimaryUnconfirmedUserData:
			p.mu.Lock()
			p.got[f.Dest]++
			p.mu.Unlock()
		default: // nothing else is answered or counted
		}
	}
}

// request sends a READ of the internal indications from master.
func (p *placePeer) request(master link.Address, seq uint8) {
	p.t.Helper()
	b := encodeFrames(p.t, frameFrom(p.t, 10, master, readIIN(seq)))
	go func() { _, _ = p.conn.Write(b) }()
}

// answered returns how many fragments the outstation sent to master.
func (p *placePeer) answered(master link.Address) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.got[master]
}

// closed reports whether the outstation closed the stream.
func (p *placePeer) closed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// placeListener hands out the connections sent on conns.
type placeListener struct {
	conns  chan net.Conn
	done   chan struct{}
	closer sync.Once
}

func newPlaceListener() *placeListener {
	return &placeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *placeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *placeListener) Close() error   { l.closer.Do(func() { close(l.done) }); return nil }
func (l *placeListener) Addr() net.Addr { return tcpFrom("127.0.0.1", DefaultPort) }

// refusals records the refusal events, by reason, counting what each
// stands for.
type refusals struct {
	mu sync.Mutex
	n  map[string]uint64
	ev []SecurityEvent
}

func newRefusals() *refusals { return &refusals{n: map[string]uint64{}} }

func (r *refusals) observe(e SecurityEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ev = append(r.ev, e)
	if (e.Kind == EventConnectionRefused || e.Kind == EventMasterRefused) && e.Err != nil {
		r.n[e.Err.Error()] += e.Count
	}
}

func (r *refusals) count(err error) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[err.Error()]
}

func (r *refusals) events(k SecurityEventKind) []SecurityEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []SecurityEvent
	for _, e := range r.ev {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

// TestSourceOf: IPv4 addresses, mapped into IPv6 or not, are a source each;
// IPv6 addresses by their /64; every address without an IP address is one
// source.
func TestSourceOf(t *testing.T) {
	same := [][2]net.Addr{
		{tcpFrom("192.0.2.1", 1), tcpFrom("192.0.2.1", 2)},
		{tcpFrom("192.0.2.1", 1), tcpFrom("::ffff:192.0.2.1", 2)},
		{tcpFrom("192.0.2.1", 1), udpAt("192.0.2.1", 3)},
		{tcpFrom("2001:db8:1:2::1", 1), tcpFrom("2001:db8:1:2:ffff::9", 2)},
		{tcpFrom("fe80::1%eth0", 1), tcpFrom("fe80::2%eth1", 1)},
		{nil, &net.UnixAddr{Name: "/run/dnp3", Net: "unix"}},
		{nil, (*net.TCPAddr)(nil)},
		{nil, (*net.UDPAddr)(nil)},
		{nil, &net.TCPAddr{}},
		{nil, pipeAddr{}},
	}
	for _, p := range same {
		if a, b := sourceOf(p[0]), sourceOf(p[1]); a != b {
			t.Errorf("%v and %v: sources %v and %v, want one", p[0], p[1], a, b)
		}
	}
	other := [][2]net.Addr{
		{tcpFrom("192.0.2.1", 1), tcpFrom("192.0.2.2", 1)},
		{tcpFrom("2001:db8:1:2::1", 1), tcpFrom("2001:db8:1:3::1", 1)},
		{nil, tcpFrom("192.0.2.1", 1)},
		{nil, tcpFrom("::", 1)},
	}
	for _, p := range other {
		if a, b := sourceOf(p[0]), sourceOf(p[1]); a == b {
			t.Errorf("%v and %v: one source %v, want two", p[0], p[1], a)
		}
	}
	if got := sourceOf(stringAddr("198.51.100.7:20000")); got != sourceOf(tcpFrom("198.51.100.7", 1)) {
		t.Errorf("an address that only prints as IP and port: source %v", got)
	}
}

// pipeAddr is the address of a net.Pipe.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// stringAddr is an address of a type of its own, which prints as s.
type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

// TestShareOptions: the shares are an eighth of the total by default, at
// least 1; an explicit share must be positive and below the total, or 1
// with a total of 1; with WithMasters, where no share applies, positive.
func TestShareOptions(t *testing.T) {
	for _, tc := range []struct {
		opts              []Option
		conns, assocs, fz int
		ok                bool
	}{
		{opts: nil, conns: 2, assocs: 2, fz: 2, ok: true},
		{opts: []Option{WithMaxConnections(1), WithMaxAssociations(1)}, conns: 1, assocs: 1, fz: 2, ok: true},
		{opts: []Option{WithMaxConnections(1), WithMaxConnectionsPerSource(1)}, conns: 1, assocs: 2, fz: 2, ok: true},
		{opts: []Option{WithMaxConnections(2), WithMaxAssociations(3)}, conns: 1, assocs: 1, fz: 2, ok: true},
		{opts: []Option{WithMaxConnections(64), WithMaxAssociations(100)}, conns: 8, assocs: 12, fz: 2, ok: true},
		{opts: []Option{WithMaxConnections(3), WithMaxConnectionsPerSource(2)}, conns: 2, assocs: 2, fz: 2, ok: true},
		{opts: []Option{WithMaxAssociationsPerSource(15), WithMaxScheduledFreezesPerAssociation(15)}, conns: 2, assocs: 15, fz: 15, ok: true},
		{opts: []Option{WithMasters(1, 2), WithMaxAssociationsPerSource(2)}, conns: 2, assocs: 2, fz: 2, ok: true},
		{opts: []Option{WithMasters(1, 2), WithMaxAssociationsPerSource(0)}},
		{opts: []Option{WithMaxConnections(3), WithMaxConnectionsPerSource(3)}},
		{opts: []Option{WithMaxConnectionsPerSource(16)}},
		{opts: []Option{WithMaxConnections(1), WithMaxConnectionsPerSource(2)}},
		{opts: []Option{WithMaxAssociationsPerSource(16)}},
		{opts: []Option{WithMaxConnectionsPerSource(0)}},
		{opts: []Option{WithMaxAssociationsPerSource(-1)}},
		{opts: []Option{WithMaxScheduledFreezesPerAssociation(0)}},
		{opts: []Option{WithMaxScheduledFreezesPerAssociation(MaxScheduledFreezes)}},
	} {
		srv, err := New(tc.opts...)
		if !tc.ok {
			if !errors.Is(err, dnp3.ErrInvalidOption) {
				t.Errorf("%d options: %v, want an invalid option", len(tc.opts), err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if srv.connShare != tc.conns || srv.assocShare != tc.assocs || srv.freezeShare != tc.fz {
			t.Errorf("shares %d, %d, %d; want %d, %d, %d", srv.connShare, srv.assocShare, srv.freezeShare, tc.conns, tc.assocs, tc.fz)
		}
		_ = srv.Close()
	}
}

// TestAssociationIdleAgeOption: the idle age is a minute or twice the
// keep-alive interval, whichever is longer; an explicit one is positive and
// at most MaxAssociationIdleAge.
func TestAssociationIdleAgeOption(t *testing.T) {
	for _, tc := range []struct {
		opts []Option
		want time.Duration
	}{
		{nil, 2 * time.Minute},
		{[]Option{WithLink(Link{KeepAlive: 10 * time.Second})}, time.Minute},
		{[]Option{WithLink(Link{KeepAlive: 5 * time.Minute})}, 10 * time.Minute},
		{[]Option{WithLink(Link{KeepAlive: -1})}, 2 * time.Minute},
		{[]Option{WithAssociationIdleAge(time.Second)}, time.Second},
		{[]Option{WithAssociationIdleAge(MaxAssociationIdleAge)}, MaxAssociationIdleAge},
	} {
		srv, err := New(tc.opts...)
		if err != nil {
			t.Fatal(err)
		}
		if srv.idleAge != tc.want {
			t.Errorf("idle age %v, want %v", srv.idleAge, tc.want)
		}
		_ = srv.Close()
	}
	for _, d := range []time.Duration{0, -time.Second, MinAssociationIdleAge - 1, MaxAssociationIdleAge + 1} {
		if _, err := New(WithAssociationIdleAge(d)); !errors.Is(err, dnp3.ErrInvalidOption) {
			t.Errorf("WithAssociationIdleAge(%v): %v", d, err)
		}
	}
}

// TestConnectionPlacesShareOfSource: with the default options, a source
// that opens connections and says nothing holds its share of the places,
// 2 of 16; its further connections are closed at once and counted, and a
// connection of another source is served.
func TestConnectionPlacesShareOfSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		gate := make(chan struct{})
		close(gate)
		log := &waitingLog{gate: gate}
		srv := newSyncServer(t, WithSecurityEvents(r.observe), WithLogger(log))
		l := newPlaceListener()
		served := make(chan error, 1)
		go func() { served <- srv.Serve(l) }()
		t.Cleanup(func() {
			_ = srv.Close()
			if err := <-served; err != nil {
				t.Errorf("Serve after Close: %v", err)
			}
		})
		var peers []*placePeer
		for i := range 16 {
			peers = append(peers, newAcceptedPeer(t, l, tcpFrom("192.0.2.1", uint16(40000+i))))
		}
		other := newAcceptedPeer(t, l, tcpFrom("198.51.100.7", 40000))
		synctest.Wait()
		for i, p := range peers {
			if p.closed() != (i >= 2) {
				t.Errorf("connection %d of the source: closed %v", i, p.closed())
			}
		}
		if other.closed() {
			t.Fatal("a connection of another source was refused")
		}
		other.request(1, 1)
		synctest.Wait()
		if other.answered(1) == 0 {
			t.Fatal("the master of another source was not served")
		}
		srv.settle()
		if st := srv.LimitStats(); st.ConnectionsRefusedPerSource != 14 || st.ConnectionsRefused != 0 {
			t.Errorf("LimitStats %+v, want 14 refused per source", st)
		}
		if n := r.count(errSourceConnections); n != 14 {
			t.Errorf("refusal events count %d, want 14", n)
		}
		synctest.Wait()
		if n := log.count("connection refused: limit per source reached"); n != 14 {
			t.Errorf("log entries count %d refusals, want 14", n)
		}
		if n := srv.connections(); n != 3 {
			t.Errorf("%d connections, want 3", n)
		}
		// A place the source gives back is the source's again.
		_ = peers[0].conn.Close()
		synctest.Wait()
		again := newAcceptedPeer(t, l, tcpFrom("192.0.2.1", 41000))
		synctest.Wait()
		if again.closed() {
			t.Fatal("the source's place was not given back when its connection ended")
		}
	})
}

// TestConnectionPlacesSources: the sources a connection is counted
// against: an IPv4 address with or without IPv6 mapping, an IPv6 /64, and
// streams without an IP address (nil or not an IP address), which are one
// source. Each holds its share of ServeConn's places, and the next is
// refused with an error matching dnp3.ErrRefused, its stream closed.
func TestConnectionPlacesSources(t *testing.T) {
	for _, tc := range []struct {
		name         string
		first, again net.Addr
		other        net.Addr
	}{
		{"IPv4", tcpFrom("192.0.2.1", 1), tcpFrom("::ffff:192.0.2.1", 2), tcpFrom("192.0.2.2", 1)},
		{"IPv6 /64", tcpFrom("2001:db8:0:1::1", 1), tcpFrom("2001:db8:0:1:abcd::2", 1), tcpFrom("2001:db8:0:2::1", 1)},
		{"no address", nil, pipeAddr{}, tcpFrom("192.0.2.2", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newSyncServer(t, WithMaxConnections(4))
				first := newPlacePeer(t, srv.ServeConn, tc.first)
				synctest.Wait()
				again := newPlacePeer(t, srv.ServeConn, tc.again)
				synctest.Wait()
				other := newPlacePeer(t, srv.ServeConn, tc.other)
				synctest.Wait()
				if first.closed() || other.closed() {
					t.Fatal("a connection within its source's share was refused")
				}
				if !again.closed() {
					t.Fatal("the second connection of the source was served")
				}
				if err := <-again.served; !errors.Is(err, errSourceConnections) || !errors.Is(err, dnp3.ErrRefused) {
					t.Fatalf("ServeConn of the refused stream: %v", err)
				}
				other.request(1, 1)
				synctest.Wait()
				if other.answered(1) == 0 {
					t.Fatal("the other source's master was not served")
				}
			})
		})
	}
}

// TestConnectionPlacesSmallLimits: with WithMaxConnections 2 and 3 the
// share is 1, or what WithMaxConnectionsPerSource gives below the total;
// the total refuses as before once every place is taken.
func TestConnectionPlacesSmallLimits(t *testing.T) {
	for _, tc := range []struct {
		total, share int
		opts         []Option
	}{
		{1, 1, nil},
		{2, 1, nil},
		{3, 1, nil},
		{3, 2, []Option{WithMaxConnectionsPerSource(2)}},
	} {
		synctest.Test(t, func(t *testing.T) {
			srv := newSyncServer(t, append(tc.opts, WithMaxConnections(tc.total))...)
			var mine []*placePeer
			for i := range tc.share + 1 {
				mine = append(mine, newPlacePeer(t, srv.ServeConn, tcpFrom("192.0.2.1", uint16(i+1))))
				synctest.Wait()
			}
			for i, p := range mine {
				if p.closed() != (i == tc.share) {
					t.Errorf("total %d, share %d: connection %d closed %v", tc.total, tc.share, i, p.closed())
				}
			}
			// Other sources take the rest; the one beyond the total is
			// refused.
			ip := netip.MustParseAddr("198.51.100.1")
			var others []*placePeer
			for range tc.total - tc.share + 1 {
				others = append(others, newPlacePeer(t, srv.ServeConn, net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 1))))
				ip = ip.Next()
				synctest.Wait()
			}
			for i, p := range others {
				if p.closed() != (i == tc.total-tc.share) {
					t.Errorf("total %d: connection %d of another source closed %v", tc.total, i, p.closed())
				}
			}
			if err := <-others[len(others)-1].served; !errors.Is(err, errMaxConnections) {
				t.Errorf("beyond the total: %v", err)
			}
			// With one place, the total is taken before the share counts:
			// both refusals are of the total.
			wantTotal, wantShare := uint64(1), uint64(1)
			if tc.total == 1 {
				wantTotal, wantShare = 2, 0
			}
			if st := srv.LimitStats(); st.ConnectionsRefused != wantTotal || st.ConnectionsRefusedPerSource != wantShare {
				t.Errorf("total %d: LimitStats %+v", tc.total, st)
			}
		})
	}
}

// placeTarget serves the connections of a placeListener: with Serve,
// Group.Serve or ServeByMasterIP to a server or a group. Each server has
// address 10 or 11 and WithMaxConnections(4): a share of 1.
type placeTarget struct {
	name  string
	serve func(t *testing.T, l *placeListener, opts ...Option) func() LimitStats
}

func placeServers(t *testing.T, opts ...Option) []*Server {
	t.Helper()
	var out []*Server
	for _, a := range []link.Address{10, 11} {
		s, err := New(append([]Option{WithAddress(a), WithMaxConnections(4)}, opts...)...)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func placeTargets() []placeTarget {
	all := netip.MustParsePrefix("0.0.0.0/0")
	run := func(t *testing.T, l *placeListener, close func() error, serve func() error) {
		served := make(chan error, 1)
		go func() { served <- serve() }()
		t.Cleanup(func() {
			_ = close()
			_ = l.Close()
			// ServeByMasterIP returns the listener's error, which wraps
			// net.ErrClosed after l.Close; the others return nil.
			if err := <-served; err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("serving after Close: %v", err)
			}
		})
	}
	return []placeTarget{
		{"Serve", func(t *testing.T, l *placeListener, opts ...Option) func() LimitStats {
			s := placeServers(t, opts...)[0]
			run(t, l, s.Close, func() error { return s.Serve(l) })
			return s.LimitStats
		}},
		{"Group.Serve", func(t *testing.T, l *placeListener, opts ...Option) func() LimitStats {
			g, err := NewGroup(placeServers(t, opts...)...)
			if err != nil {
				t.Fatal(err)
			}
			run(t, l, g.Close, func() error { return g.Serve(l) })
			return g.LimitStats
		}},
		{"ServeByMasterIP/Server", func(t *testing.T, l *placeListener, opts ...Option) func() LimitStats {
			s := placeServers(t, opts...)[0]
			run(t, l, s.Close, func() error { return ServeByMasterIP(l, Route{Masters: all, Server: s}) })
			return s.LimitStats
		}},
		{"ServeByMasterIP/Group", func(t *testing.T, l *placeListener, opts ...Option) func() LimitStats {
			g, err := NewGroup(placeServers(t, opts...)...)
			if err != nil {
				t.Fatal(err)
			}
			run(t, l, g.Close, func() error { return ServeByMasterIP(l, Route{Masters: all, Group: g}) })
			return g.LimitStats
		}},
	}
}

// TestConnectionPlacesShareOnEveryAcceptPath: Serve, Group.Serve and
// ServeByMasterIP to a server or a group take a source's place when they
// accept, before the TLS handshake: with the share held by connections
// whose handshake is pending, or that are served, the source's next
// connection is closed at once, and another source's is accepted. No
// goroutine is left for the refused one.
func TestConnectionPlacesShareOnEveryAcceptPath(t *testing.T) {
	for _, target := range placeTargets() {
		for _, useTLS := range []bool{false, true} {
			name := target.name + "/plain"
			if useTLS {
				name = target.name + "/TLS handshake pending"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cert := selfSignedCert(t)
					wrap := func(c net.Conn) net.Conn { return c }
					if useTLS {
						cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
						wrap = func(c net.Conn) net.Conn { return tls.Server(c, cfg) }
					}
					l := newPlaceListener()
					stats := target.serve(t, l)
					accept := func(remote net.Addr) *placePeer {
						near, far := net.Pipe()
						p := &placePeer{t: t, conn: far, got: map[link.Address]int{}, done: make(chan struct{})}
						t.Cleanup(func() { _ = far.Close() })
						l.conns <- wrap(remoteConn{Conn: near, remote: remote})
						if !useTLS {
							go p.read()
						} else {
							go func() {
								defer close(p.done)
								// The handshake never gets an octet: the
								// stream ends when the outstation closes it.
								_, _ = io.Copy(io.Discard, far)
							}()
						}
						synctest.Wait()
						return p
					}
					first := accept(tcpFrom("192.0.2.1", 1))
					second := accept(tcpFrom("192.0.2.1", 2))
					other := accept(tcpFrom("198.51.100.7", 1))
					if first.closed() || other.closed() {
						t.Fatal("a connection within its source's share was closed")
					}
					if !second.closed() {
						t.Fatal("the source's connection beyond its share was not closed at once")
					}
					if !useTLS {
						other.request(1, 1)
						synctest.Wait()
						if other.answered(1) == 0 {
							t.Fatal("the other source's master was not served")
						}
					}
					if st := stats(); st.ConnectionsRefusedPerSource != 1 || st.ConnectionsRefused != 0 {
						t.Errorf("LimitStats %+v", st)
					}
				})
			})
		}
	}
}

// TestGroupServeConnShare: Group.ServeConn counts a stream against the
// group's places and the share of its source, the smallest of its
// servers'; the place is given back when the stream ends.
func TestGroupServeConnShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, err := NewGroup(placeServers(t)...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Close() })
		first := newPlacePeer(t, g.ServeConn, nil)
		synctest.Wait()
		second := newPlacePeer(t, g.ServeConn, nil)
		synctest.Wait()
		if first.closed() || !second.closed() {
			t.Fatalf("first closed %v, second closed %v; want the second only", first.closed(), second.closed())
		}
		if err := <-second.served; !errors.Is(err, errSourceConnections) {
			t.Fatalf("Group.ServeConn beyond the share: %v", err)
		}
		_ = first.conn.Close()
		synctest.Wait()
		third := newPlacePeer(t, g.ServeConn, nil)
		synctest.Wait()
		if third.closed() {
			t.Fatal("the place was not given back when the stream ended")
		}
		if st := g.LimitStats(); st.ConnectionsRefusedPerSource != 1 {
			t.Errorf("LimitStats %+v", st)
		}
		_ = g.Close()
		if err := <-third.served; err != nil {
			t.Fatalf("Group.ServeConn ended by Close: %v", err)
		}
		late := newPlacePeer(t, g.ServeConn, tcpFrom("192.0.2.9", 1))
		if err := <-late.served; !errors.Is(err, dnp3.ErrClosed) {
			t.Fatalf("Group.ServeConn after Close: %v", err)
		}
		g.mu.Lock()
		n := g.conns
		g.mu.Unlock()
		if n != 0 {
			t.Fatalf("%d places held after Close", n)
		}
	})
}

// assocServer is a server in a synctest bubble with keep-alives disabled
// (the idle age is then 2 minutes), its refusal events in r.
func assocServer(t *testing.T, r *refusals, opts ...Option) *Server {
	t.Helper()
	return newSyncServer(t, append([]Option{WithLink(Link{KeepAlive: -1}), WithSecurityEvents(r.observe)}, opts...)...)
}

// connect opens a stream from remote and has master send a READ on it; it
// returns the stream once the outstation has handled it.
func connect(t *testing.T, srv *Server, remote net.Addr, master link.Address) *placePeer {
	t.Helper()
	p := newPlacePeer(t, srv.ServeConn, remote)
	synctest.Wait()
	p.request(master, 1)
	synctest.Wait()
	return p
}

// hangUp closes the stream from the master's end and waits until the
// outstation has seen it end.
func (p *placePeer) hangUp() {
	_ = p.conn.Close()
	synctest.Wait()
}

// reclaimedMasters returns the masters of the EventAssociationReclaimed
// events, in order.
func reclaimedMasters(srv *Server, r *refusals) []link.Address {
	srv.settle()
	var out []link.Address
	for _, e := range r.events(EventAssociationReclaimed) {
		out = append(out, e.Master)
	}
	return out
}

// TestAssociationPlacesShareOfSource: with the default options (no
// WithMasters), one source that sends frames of 16 master addresses makes
// its share of the associations, 2 of 16, and the frames of the others
// are dropped and counted; a master of another source is served. Once the
// first source's connection has closed and the idle age has passed, its
// associations no longer keep a new master out.
func TestAssociationPlacesShareOfSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r)
		one := newPlacePeer(t, srv.ServeConn, tcpFrom("192.0.2.1", 40000))
		synctest.Wait()
		for a := range link.Address(16) {
			one.request(100+a, 1)
			synctest.Wait()
		}
		for a := range link.Address(16) {
			if got := one.answered(100 + a); (got > 0) != (a < 2) {
				t.Errorf("master %d of the source answered %d times", 100+a, got)
			}
		}
		if n := len(srv.masterSet()); n != 2 {
			t.Fatalf("%d associations made by one source, want 2", n)
		}
		if two := connect(t, srv, tcpFrom("198.51.100.7", 40000), 1); two.answered(1) == 0 {
			t.Fatal("the master of another source was not served")
		}
		srv.settle()
		if st := srv.LimitStats(); st.AssociationsRefusedPerSource != 14 {
			t.Errorf("LimitStats %+v, want 14 refused per source", st)
		}
		if n := r.count(errSourceAssociations); n != 14 {
			t.Errorf("refusal events count %d, want 14", n)
		}
		// Every other place taken, by sources of two masters each.
		var peers []*placePeer
		for i := range 6 {
			p := connect(t, srv, tcpFrom(fmt.Sprintf("203.0.113.%d", 1+i), 1), link.Address(200+2*i))
			p.request(link.Address(201+2*i), 2)
			peers = append(peers, p)
		}
		synctest.Wait()
		connect(t, srv, tcpFrom("203.0.113.9", 1), 300)
		if n := len(srv.masterSet()); n != 16 {
			t.Fatalf("%d associations, want 16", n)
		}
		// The first source leaves: its associations are not yet idle long
		// enough, and a new master is refused.
		one.hangUp()
		late := connect(t, srv, tcpFrom("198.51.100.99", 1), 400)
		if late.answered(400) != 0 {
			t.Fatal("a new master took a place of an association with a live connection a moment ago")
		}
		time.Sleep(srv.idleAge)
		late.request(400, 2)
		synctest.Wait()
		if late.answered(400) == 0 {
			t.Fatal("the associations of the source that left still keep a new master out after the idle age")
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 100 {
			t.Errorf("reclaimed %v, want master 100", got)
		}
		if st := srv.LimitStats(); st.AssociationsReclaimed != 1 || st.AssociationsRefused != 1 {
			t.Errorf("LimitStats %+v", st)
		}
		for _, p := range peers {
			if p.closed() {
				t.Error("a connection of another source was closed")
			}
		}
	})
}

// TestAssociationReclaimNotBeforeIdleAge: a source that keeps connecting
// with a new master while every place is taken cannot take the place of an
// association whose connection ended less than the idle age ago, however
// often it tries; each refusal is counted, and nothing waits. At the idle
// age the place is given.
func TestAssociationReclaimNotBeforeIdleAge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4))
		first := connect(t, srv, tcpFrom("192.0.2.1", 1), 1)
		for i := range 3 {
			connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 2+i), 1), link.Address(2+i))
		}
		first.hangUp()
		start := time.Now()
		tries := 0
		for time.Since(start)+10*time.Second < srv.idleAge {
			time.Sleep(10 * time.Second)
			p := connect(t, srv, tcpFrom("198.51.100.7", uint16(tries+1)), 9)
			if p.answered(9) != 0 {
				t.Fatalf("a new master took the place %v after the connection ended, before the idle age %v", time.Since(start), srv.idleAge)
			}
			p.hangUp()
			tries++
		}
		srv.settle()
		if st := srv.LimitStats(); st.AssociationsRefused != uint64(tries) || st.AssociationsReclaimed != 0 {
			t.Fatalf("LimitStats %+v after %d tries", st, tries)
		}
		if n := r.count(errTooManyAssociations); n != uint64(tries) {
			t.Errorf("refusal events count %d, want %d", n, tries)
		}
		time.Sleep(srv.idleAge - time.Since(start))
		if p := connect(t, srv, tcpFrom("198.51.100.7", 999), 9); p.answered(9) == 0 {
			t.Fatal("no place given at the idle age")
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 1 {
			t.Errorf("reclaimed %v, want master 1", got)
		}
	})
}

// TestAssociationReclaimLeastRecentlyLive: of the associations that may
// give their place, the one whose connection ended first gives it first;
// one with a live connection never does.
func TestAssociationReclaimLeastRecentlyLive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4))
		var peers []*placePeer
		for i := range 4 {
			peers = append(peers, connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), link.Address(1+i)))
		}
		// Masters 3, 1 and 2 leave in that order; master 4 stays.
		peers[2].hangUp()
		time.Sleep(10 * time.Second)
		peers[0].hangUp()
		time.Sleep(10 * time.Second)
		peers[1].hangUp()
		time.Sleep(srv.idleAge)
		for i := range 3 {
			if p := connect(t, srv, tcpFrom(fmt.Sprintf("198.51.100.%d", 1+i), 1), link.Address(10+i)); p.answered(link.Address(10+i)) == 0 {
				t.Fatalf("new master %d not served", 10+i)
			}
		}
		if p := connect(t, srv, tcpFrom("198.51.100.9", 1), 20); p.answered(20) != 0 {
			t.Fatal("the association with a live connection gave its place")
		}
		if got := reclaimedMasters(srv, r); len(got) != 3 || got[0] != 3 || got[1] != 1 || got[2] != 2 {
			t.Errorf("reclaimed %v, want masters 3, 1, 2", got)
		}
		peers[3].request(4, 2)
		synctest.Wait()
		if peers[3].answered(4) < 2 {
			t.Error("master 4 not served after the others gave their places")
		}
	})
}

// TestAssociationReclaimDropsEventsAndSchedules: an association that gives
// its place loses its buffered events, counted in its
// EventAssociationReclaimed and in LimitStats, its FREEZE_AT_TIME
// schedules end, and its source's charge is given back.
func TestAssociationReclaimDropsEventsAndSchedules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(2))
		db := srv.Database()
		_ = db.AddBinaryInput(0, PointConfig{Class: 1}, app.Binary{Flags: app.FlagOnline})
		_ = db.AddCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline})
		_ = db.AddFrozenCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline})
		src := tcpFrom("192.0.2.1", 1)
		first := connect(t, srv, src, 1)
		b := encodeFrames(t, frameFrom(t, 10, 1, freezeAt(2, time.Now().Add(time.Hour), 0, app.AllObjects(app.G20V0))))
		go func() { _, _ = first.conn.Write(b) }()
		synctest.Wait()
		srv.mu.Lock()
		schedules := len(srv.freezes)
		srv.mu.Unlock()
		if schedules != 1 {
			t.Fatalf("%d schedules, want 1", schedules)
		}
		connect(t, srv, tcpFrom("192.0.2.2", 1), 2)
		const changes = 5
		for i := range changes {
			_ = db.UpdateBinaryInput(0, app.Binary{Value: i%2 == 0, Flags: app.FlagOnline})
		}
		first.hangUp()
		time.Sleep(srv.idleAge)
		if p := connect(t, srv, tcpFrom("198.51.100.7", 1), 3); p.answered(3) == 0 {
			t.Fatal("the new master was not served")
		}
		srv.settle()
		ev := r.events(EventAssociationReclaimed)
		if len(ev) != 1 || ev[0].Master != 1 || ev[0].DroppedEvents != changes || !errors.Is(ev[0].Err, errReclaimed) {
			t.Fatalf("reclaim events %+v, want master 1 with %d events dropped", ev, changes)
		}
		if st := srv.LimitStats(); st.EventsDropped != changes || st.AssociationsReclaimed != 1 {
			t.Errorf("LimitStats %+v", st)
		}
		srv.mu.Lock()
		schedules, charged := len(srv.freezes), srv.assocSources[sourceOf(src)]
		srv.mu.Unlock()
		if schedules != 0 || charged != 0 {
			t.Errorf("after the reclaim: %d schedules, the source charged %d; want 0, 0", schedules, charged)
		}
	})
}

// TestAssociationsOfWithMastersNeverReclaimed: the associations of
// WithMasters keep their place and their events however long their
// masters are away, while other masters are refused.
func TestAssociationsOfWithMastersNeverReclaimed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMasters(1, 2))
		_ = srv.Database().AddBinaryInput(0, PointConfig{Class: 1}, app.Binary{Flags: app.FlagOnline})
		before := srv.associations()
		connect(t, srv, tcpFrom("192.0.2.1", 1), 1).hangUp()
		connect(t, srv, tcpFrom("192.0.2.2", 1), 2).hangUp()
		_ = srv.Database().UpdateBinaryInput(0, app.Binary{Value: true, Flags: app.FlagOnline})
		time.Sleep(10 * srv.idleAge)
		// Frames of other masters are refused before an association place
		// is sought; were one sought, none of these would give its place.
		srv.mu.Lock()
		v := srv.reclaimable(time.Now(), nil)
		srv.mu.Unlock()
		if v != nil {
			t.Fatalf("the association of master %d of WithMasters may give its place", v.master)
		}
		for i := range 4 {
			connect(t, srv, tcpFrom(fmt.Sprintf("198.51.100.%d", 1+i), 1), link.Address(10+i))
		}
		after := srv.associations()
		if len(after) != 2 || !sameAssociations(before, after) {
			t.Fatal("an association of WithMasters was replaced")
		}
		for _, a := range after {
			if a.events.len() != 1 {
				t.Errorf("master %d: %d events buffered, want 1", a.master, a.events.len())
			}
		}
		if got := reclaimedMasters(srv, r); len(got) != 0 {
			t.Errorf("reclaimed %v", got)
		}
		if n := r.count(errMasterRefused); n != 4 {
			t.Errorf("%d refusals of other masters, want 4", n)
		}
	})
}

func sameAssociations(a, b []*association) bool {
	set := map[*association]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if !set[x] {
			return false
		}
	}
	return len(a) == len(b)
}

// TestAssociationsKeptWhilePlacesFree: while places are free, an
// association whose master has long left keeps its place and its events.
func TestAssociationsKeptWhilePlacesFree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4))
		_ = srv.Database().AddBinaryInput(0, PointConfig{Class: 1}, app.Binary{Flags: app.FlagOnline})
		connect(t, srv, tcpFrom("192.0.2.1", 1), 1).hangUp()
		_ = srv.Database().UpdateBinaryInput(0, app.Binary{Value: true, Flags: app.FlagOnline})
		time.Sleep(10 * srv.idleAge)
		for i := range 3 {
			connect(t, srv, tcpFrom(fmt.Sprintf("198.51.100.%d", 1+i), 1), link.Address(10+i))
		}
		got := srv.masterSet()
		if len(got) != 4 || !got[1] {
			t.Fatalf("masters %v, want 1 kept with three new ones", got)
		}
		if a := srv.association(1); a.events.len() != 1 {
			t.Errorf("%d events kept, want 1", a.events.len())
		}
		if st := srv.LimitStats(); st != (LimitStats{}) {
			t.Errorf("LimitStats %+v, want nothing refused or reclaimed", st)
		}
	})
}

// datagramPoll sends a READ of master from addr over pc, and reports
// whether the outstation answered it.
func datagramPoll(t *testing.T, pc *packetConn, addr net.Addr, master link.Address, seq uint8) bool {
	t.Helper()
	pc.send(t, addr, frameFrom(t, 10, master, readIIN(seq)))
	synctest.Wait()
	answered := false
	for {
		select {
		case p := <-pc.out:
			if f, _, err := link.Decode(p.b); err == nil && f.Dest == master && f.Function == link.PrimaryUnconfirmedUserData {
				answered = true
			}
		default:
			return answered
		}
	}
}

// TestDatagramAssociationsShareAndReclaim: an association a datagram makes
// is charged to the datagram's source, which holds its share; a master
// not heard for the idle age gives its place, least recently heard first,
// and its next datagram is a new master's.
func TestDatagramAssociationsShareAndReclaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(3), WithMaxAssociationsPerSource(2))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		a, b, c := udpAt("192.0.2.1", 40000), udpAt("192.0.2.1", 40001), udpAt("198.51.100.7", 40000)
		if !datagramPoll(t, pc, a, 1, 1) || !datagramPoll(t, pc, b, 2, 1) {
			t.Fatal("the source's masters within its share not served")
		}
		if datagramPoll(t, pc, a, 3, 1) {
			t.Fatal("the source's master beyond its share was served")
		}
		if !datagramPoll(t, pc, c, 4, 1) {
			t.Fatal("the other source's master not served")
		}
		srv.settle()
		if n := r.count(errSourceAssociations); n != 1 {
			t.Fatalf("%d refusals per source, want 1", n)
		}
		ev := r.events(EventMasterRefused)
		if len(ev) != 1 || ev[0].Remote.String() != a.String() {
			t.Fatalf("refusal events %+v, want one from %v", ev, a)
		}
		// Master 2 is heard later than master 1; master 4 keeps polling.
		time.Sleep(time.Minute)
		datagramPoll(t, pc, b, 2, 2)
		time.Sleep(time.Minute)
		datagramPoll(t, pc, c, 4, 2)
		time.Sleep(srv.idleAge - time.Minute)
		if !datagramPoll(t, pc, udpAt("203.0.113.1", 1), 5, 1) {
			t.Fatal("no place for a new master after the idle age")
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 1 {
			t.Fatalf("reclaimed %v, want master 1", got)
		}
		// Master 1's next datagram is a new master's: no place is free, and
		// none may be given (master 2 polls again first).
		datagramPoll(t, pc, b, 2, 3)
		if datagramPoll(t, pc, a, 1, 2) {
			t.Fatal("a reclaimed master was answered on its old association")
		}
		if st := srv.LimitStats(); st.AssociationsRefused != 1 {
			t.Errorf("LimitStats %+v, want the reclaimed master refused once", st)
		}
	})
}
