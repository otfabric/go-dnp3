// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/link"
)

// pipeListener hands out the outstation's ends of pipes, each with a
// chosen remote address; it holds up to 64 not yet accepted.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn, 64), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000} }

// remoteConn is the outstation's end of a pipe, with a chosen remote
// address.
type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.remote }

// dial hands the outstation a connection from ip and returns the master's
// end.
func (l *pipeListener) dial(t *testing.T, ip string) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	l.conns <- remoteConn{Conn: a, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}
	return b
}

// answered reports whether the outstation answers a link status request on
// conn within d.
func answered(conn net.Conn, d time.Duration) bool {
	_ = conn.SetDeadline(time.Now().Add(d))
	f := rls(10)
	b, err := f.Encode()
	if err != nil {
		return false
	}
	if _, err := conn.Write(b); err != nil {
		return false
	}
	r, err := link.NewReader(conn).ReadFrame()
	return err == nil && r.Function == link.SecondaryLinkStatus && r.Src == 10
}

// waitingLog is a logger whose warnings of refused connections wait until
// gate is closed; it keeps the warnings as formatted lines.
type waitingLog struct {
	gate  chan struct{}
	mu    sync.Mutex
	lines []string
}

func (l *waitingLog) DebugEnabled() bool    { return false }
func (l *waitingLog) Debugf(string, ...any) {}
func (l *waitingLog) Infof(string, ...any)  {}
func (l *waitingLog) Errorf(string, ...any) {}
func (l *waitingLog) Warnf(f string, a ...any) {
	line := fmt.Sprintf(f, a...)
	if strings.Contains(line, "connection refused") {
		<-l.gate
	}
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
}

var countOf = regexp.MustCompile(` count=(\d+)`)

// count returns the occurrences the lines with msg report: the count field
// of each, 1 for a line without one.
func (l *waitingLog) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if !strings.Contains(line, ": "+msg) {
			continue
		}
		if m := countOf.FindStringSubmatch(line); m != nil {
			c, _ := strconv.Atoi(m[1])
			n += c
		} else {
			n++
		}
	}
	return n
}

// waitingObserver is a WithSecurityEvents function that waits until gate
// is closed for the events of refused connections, and keeps the events.
type waitingObserver struct {
	gate   chan struct{}
	mu     sync.Mutex
	events []SecurityEvent
}

func (o *waitingObserver) observe(e SecurityEvent) {
	if e.Kind == EventConnectionRefused {
		<-o.gate
	}
	o.mu.Lock()
	o.events = append(o.events, e)
	o.mu.Unlock()
}

func (o *waitingObserver) refused() []SecurityEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	var r []SecurityEvent
	for _, e := range o.events {
		if e.Kind == EventConnectionRefused {
			r = append(r, e)
		}
	}
	return r
}

// acceptTarget serves a pipeListener: with Server.Serve, Group.Serve, or
// ServeByMasterIP for a server or a group. It returns after the cleanup
// that ends the serving is registered.
type acceptTarget struct {
	name  string
	serve func(t *testing.T, l net.Listener, opts ...Option)
}

func acceptTargets() []acceptTarget {
	all := netip.MustParsePrefix("0.0.0.0/0")
	group := func(t *testing.T, opts ...Option) *Group {
		g, err := NewGroup(newServer(t, opts...))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Close() })
		return g
	}
	run := func(t *testing.T, l net.Listener, f func() error) {
		done := make(chan error, 1)
		go func() { done <- f() }()
		t.Cleanup(func() {
			_ = l.Close()
			if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("serving after the listener closed: %v", err)
			}
		})
	}
	return []acceptTarget{
		{"Server", func(t *testing.T, l net.Listener, opts ...Option) {
			s := newServer(t, opts...)
			run(t, l, func() error { return s.Serve(l) })
		}},
		{"Group", func(t *testing.T, l net.Listener, opts ...Option) {
			g := group(t, opts...)
			run(t, l, func() error { return g.Serve(l) })
		}},
		{"routed Server", func(t *testing.T, l net.Listener, opts ...Option) {
			s := newServer(t, opts...)
			run(t, l, func() error { return ServeByMasterIP(l, Route{Masters: all, Server: s}) })
		}},
		{"routed Group", func(t *testing.T, l net.Listener, opts ...Option) {
			g := group(t, opts...)
			run(t, l, func() error { return ServeByMasterIP(l, Route{Masters: all, Group: g}) })
		}},
	}
}

// The refusals of the accept loops, as acceptBlocker counts them.
const (
	byMasterIP = iota
	byLimit
)

// acceptBlocker is application code that does not return while connections
// are refused: the logger or the WithSecurityEvents function. count returns
// the refusals of a kind (byMasterIP, byLimit) it was given once released.
type acceptBlocker struct {
	name string
	make func(gate chan struct{}) (opt Option, count func(refusal int) int)
}

func acceptBlockers() []acceptBlocker {
	return []acceptBlocker{
		{"logger", func(gate chan struct{}) (Option, func(int) int) {
			l := &waitingLog{gate: gate}
			msgs := []string{"connection refused: address not among WithMasterIPs", "connection refused: limit reached"}
			return WithLogger(l), func(refusal int) int { return l.count(msgs[refusal]) }
		}},
		{"security events", func(gate chan struct{}) (Option, func(int) int) {
			o := &waitingObserver{gate: gate}
			errs := []error{errNotMasterIP, errMaxConnections}
			return WithSecurityEvents(o.observe), func(refusal int) int {
				n := 0
				for _, e := range o.refused() {
					if errors.Is(e.Err, errs[refusal]) {
						n += int(e.Count)
					}
				}
				return n
			}
		}},
	}
}

const floods = 10

// TestRefusalsAtAcceptLeaveMastersServed: while the logger, or the
// WithSecurityEvents function, does not return, connections from an
// address outside WithMasterIPs are refused, and a master from
// WithMasterIPs is accepted and served; for Server.Serve, Group.Serve and
// ServeByMasterIP. Once the application's code returns, every refusal is
// reported.
func TestRefusalsAtAcceptLeaveMastersServed(t *testing.T) {
	for _, target := range acceptTargets() {
		for _, blocker := range acceptBlockers() {
			t.Run(target.name+"/"+blocker.name, func(t *testing.T) {
				gate := make(chan struct{})
				opt, count := blocker.make(gate)
				l := newPipeListener()
				target.serve(t, l, WithAddress(10), WithMasters(1),
					WithMasterIPs(netip.MustParsePrefix("192.0.2.0/24")), opt)
				t.Cleanup(func() {
					select {
					case <-gate:
					default:
						close(gate)
					}
				})
				for range floods {
					l.dial(t, "198.51.100.66")
				}
				if !answered(l.dial(t, "192.0.2.1"), 2*time.Second) {
					t.Fatal("a master from WithMasterIPs was not served while the application's code did not return")
				}
				close(gate)
				waitUntil(t, "every refusal reported", func() bool { return count(byMasterIP) == floods })
			})
		}
	}
}

// TestLimitRefusalsAtAcceptLeaveMastersServed: while the logger, or the
// WithSecurityEvents function, does not return, connections beyond
// WithMaxConnections are refused, and once the master holding the place
// leaves, another master is accepted and served; for Server.Serve,
// Group.Serve and ServeByMasterIP. The refusals are reported once the
// application's code returns.
func TestLimitRefusalsAtAcceptLeaveMastersServed(t *testing.T) {
	for _, target := range acceptTargets() {
		for _, blocker := range acceptBlockers() {
			t.Run(target.name+"/"+blocker.name, func(t *testing.T) {
				gate := make(chan struct{})
				opt, count := blocker.make(gate)
				l := newPipeListener()
				target.serve(t, l, WithAddress(10), WithMasters(1), WithMaxConnections(1), opt)
				t.Cleanup(func() {
					select {
					case <-gate:
					default:
						close(gate)
					}
				})
				first := l.dial(t, "192.0.2.1")
				if !answered(first, 2*time.Second) {
					t.Fatal("the first master was not served")
				}
				for range floods {
					// Closed by the master at once: one the loop takes only
					// after the place is free ends without keeping it.
					_ = l.dial(t, "198.51.100.66").Close()
				}
				_ = first.Close()
				// The place is free once the first connection's goroutine
				// ended: until then, a master is refused, and one accepted
				// is closed again when it is not answered at once, so that
				// it does not keep the place.
				deadline := time.Now().Add(3 * time.Second)
				for {
					conn := l.dial(t, "192.0.2.2")
					if answered(conn, 500*time.Millisecond) {
						break
					}
					_ = conn.Close()
					if time.Now().After(deadline) {
						t.Fatal("no master was served after the place was free, while the application's code did not return")
					}
				}
				// How many were refused depends on when the place was free;
				// the exact count is TestRefusalsAtAcceptLeaveMastersServed's.
				close(gate)
				waitUntil(t, "the refusals reported", func() bool { return count(byLimit) > 0 })
			})
		}
	}
}

// TestRefusedConnectionEventsInOrder: while WithSecurityEvents does not
// return, the refusals of connections are counted into the event that
// waits (SecurityEvent.Count), which carries the latest; the events are
// delivered in the order of the refusals, and every refusal is counted in
// one, none dropped.
func TestRefusedConnectionEventsInOrder(t *testing.T) {
	const refused = 80
	gate := make(chan struct{})
	o := &waitingObserver{gate: gate}
	log := &waitingLog{gate: make(chan struct{})}
	close(log.gate)
	l := newPipeListener()
	s := newServer(t, WithAddress(10), WithMasters(1), WithMasterIPs(netip.MustParsePrefix("192.0.2.0/24")),
		WithSecurityEvents(o.observe), WithLogger(log))
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	t.Cleanup(func() {
		select {
		case <-gate:
		default:
			close(gate)
		}
		_ = l.Close()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve after the listener closed: %v", err)
		}
	})
	for i := range refused {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		l.conns <- remoteConn{Conn: a, remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.66"), Port: 1 + i}}
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := b.Read(make([]byte, 1)); err == nil {
			t.Fatalf("connection %d not refused", i+1)
		}
	}
	close(gate)
	dropped := func() int { return int(s.Observations().Dropped) }
	counted := func() int {
		n := 0
		for _, e := range o.refused() {
			n += int(e.Count)
		}
		return n
	}
	waitUntil(t, "every refusal delivered or counted", func() bool { return counted()+dropped() == refused })
	events := o.refused()
	if len(events) >= refused {
		t.Errorf("%d events for %d refusals while the function did not return: not counted into the one that waited", len(events), refused)
	}
	for i := 1; i < len(events); i++ {
		if events[i].Remote.(*net.TCPAddr).Port <= events[i-1].Remote.(*net.TCPAddr).Port {
			t.Fatalf("event %d is for port %d after port %d: not in the order of the refusals", i, events[i].Remote.(*net.TCPAddr).Port, events[i-1].Remote.(*net.TCPAddr).Port)
		}
	}
	if dropped() != 0 {
		t.Errorf("%d events dropped", dropped())
	}
}

// TestAcceptReportsWithoutATarget: a Group not made by NewGroup has no
// reports; a refusal for it reports nothing and does not fail.
func TestAcceptReportsWithoutATarget(t *testing.T) {
	var r *acceptReports
	r.refused(refusedLimit, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}, 1, errMaxConnections)
	r.acceptFailed(errors.New("accept: too many open files"))
	r.failure(failedAccept, nil)
}

// TestRefusedConnectionEventsCountedWhenLate: the security events of
// refused connections go to the lane of the security events at once, also
// while the goroutine that writes the accept loop's log entries has not
// started: while the function does not return, every further refusal is
// counted into the one event that waits, however many there are, so that
// none is dropped and none is lost uncounted.
func TestRefusedConnectionEventsCountedWhenLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const beyond = 10
		gate := make(chan struct{})
		var mu sync.Mutex
		delivered, counted := 0, 0
		log := &waitingLog{gate: make(chan struct{})}
		close(log.gate)
		s := newServer(t, WithLogger(log), WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind != EventConnectionRefused {
				return
			}
			<-gate
			mu.Lock()
			delivered++
			counted += int(e.Count)
			mu.Unlock()
		}))
		// The goroutine of the log entries starts late: when held runs.
		var held []func()
		r := newAcceptReports(s.log, s.observe, func(f func()) bool {
			held = append(held, f)
			return true
		})
		remote := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 66), Port: 20000}
		// The first event is in the function, which does not return; the
		// next ones are counted into one that waits.
		r.refused(refusedLimit, remote, 1, errMaxConnections)
		synctest.Wait()
		for range logx.LaneDepth + beyond {
			r.refused(refusedLimit, remote, 1, errMaxConnections)
		}
		close(gate)
		synctest.Wait()
		for _, f := range held {
			f()
		}
		s.settle()
		mu.Lock()
		got, n := delivered, counted
		mu.Unlock()
		if got != 2 || n != 1+logx.LaneDepth+beyond {
			t.Errorf("%d events delivered counting %d refusals, want 2 counting %d", got, n, 1+logx.LaneDepth+beyond)
		}
		if d := s.Observations().Dropped; d != 0 {
			t.Errorf("Observations().Dropped = %d, want 0", d)
		}
		if n := log.count("connection refused: limit reached"); n != 1+logx.LaneDepth+beyond {
			t.Errorf("entries count %d refused connections, want %d", n, 1+logx.LaneDepth+beyond)
		}
	})
}
