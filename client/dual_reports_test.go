// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// gatedLog is a logger whose warnings and errors wait until gate is
// closed, and which keeps them as formatted lines. It writes no debug
// entries.
type gatedLog struct {
	gate  chan struct{}
	mu    sync.Mutex
	lines []string
	// exits ends the goroutine of that many calls (runtime.Goexit)
	// instead of writing them.
	exits atomic.Int32
}

func (l *gatedLog) DebugEnabled() bool        { return false }
func (l *gatedLog) Debugf(string, ...any)     {}
func (l *gatedLog) Infof(string, ...any)      {}
func (l *gatedLog) Warnf(f string, a ...any)  { l.write(fmt.Sprintf(f, a...)) }
func (l *gatedLog) Errorf(f string, a ...any) { l.write(fmt.Sprintf(f, a...)) }

func (l *gatedLog) write(line string) {
	<-l.gate
	if l.exits.Add(-1) >= 0 {
		runtime.Goexit()
	}
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
}

var countField = regexp.MustCompile(` count=(\d+)`)

// count returns the occurrences the lines with msg report: the count field
// of each, 1 for a line without one.
func (l *gatedLog) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if !strings.Contains(line, ": "+msg+" ") {
			continue
		}
		if m := countField.FindStringSubmatch(line); m != nil {
			c, _ := strconv.Atoi(m[1])
			n += c
		} else {
			n++
		}
	}
	return n
}

const (
	shareUsed  = "outstation connection refused: too many decisions of allow in progress for its address"
	placesFull = "outstation connection refused: too many decisions of allow in progress"
	stalledIP  = "203.0.113.66"
)

// reportRig is a dual end point with a gatedLog, whose allow stalls for
// connections from 203.0.113.0/24 (stalledIP among them) until stalled is
// closed and accepts the others. Its listener holds up to 64 connections not yet accepted.
type reportRig struct {
	c       *Client
	l       *scriptedListener
	log     *gatedLog
	stalled chan struct{}
	mu      sync.Mutex
	decided []string
	peers   []net.Conn
}

func newReportRig(t *testing.T, outstation string) *reportRig {
	t.Helper()
	r := &reportRig{
		l:       &scriptedListener{conns: make(chan net.Conn, 64), done: make(chan struct{})},
		log:     &gatedLog{gate: make(chan struct{})},
		stalled: make(chan struct{}),
	}
	allow := func(a net.Addr) bool {
		ip := a.(*net.TCPAddr).IP.String()
		if strings.HasPrefix(ip, "203.0.113.") {
			<-r.stalled
			return false
		}
		r.mu.Lock()
		r.decided = append(r.decided, ip)
		r.mu.Unlock()
		return true
	}
	c, err := New(outstation, quiet(WithDualEndpoint(r.l, allow), WithLogger(r.log))...)
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	c.mu.Lock()
	c.dialing = true // the connections allow accepts wait to be taken
	c.mu.Unlock()
	startAccept(c)
	return r
}

// connect hands the end point a connection from ip, waits until nothing
// moves, and returns the far end.
func (r *reportRig) connect(ip string) net.Conn {
	conn, peer := net.Pipe()
	r.peers = append(r.peers, peer)
	r.l.conns <- sourcedConn{Conn: conn, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}
	synctest.Wait()
	return peer
}

func (r *reportRig) wasDecided(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.decided {
		if d == ip {
			return true
		}
	}
	return false
}

// closedNow reports whether the client closed its end of a pipe, without
// waiting for it to.
func closedNow(peer net.Conn) bool {
	_ = peer.SetReadDeadline(time.Now().Add(time.Millisecond))
	_, err := peer.Read(make([]byte, 1))
	return errors.Is(err, io.EOF)
}

// release lets the logger write, then the stalled decisions return.
func (r *reportRig) release() {
	select {
	case <-r.log.gate:
	default:
		close(r.log.gate)
	}
	select {
	case <-r.stalled:
	default:
		close(r.stalled)
	}
	synctest.Wait()
}

func (r *reportRig) close() {
	r.release()
	r.c.mu.Lock()
	r.c.dialing = false
	r.c.mu.Unlock()
	_ = r.c.Close()
	for _, p := range r.peers {
		_ = p.Close()
	}
}

// TestDualEndpointOutstationDecidedWhileTheLoggerWaits: while the logger
// does not return, connections from one address beyond its share are
// closed, and a connection from the outstation's address is still decided.
func TestDualEndpointOutstationDecidedWhileTheLoggerWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newReportRig(t, "192.0.2.1:20000")
		r.connect(stalledIP) // holds the share of its address
		for range 8 {
			r.connect(stalledIP)
		}
		r.connect("192.0.2.1")
		if !r.wasDecided("192.0.2.1") {
			t.Error("the outstation's connection was not decided while the logger did not return")
		}
		r.close()
	})
}

// TestDualEndpointRefusalsCountedWhileTheLoggerWaits: connections refused
// while the logger does not return are closed at once, and every one is
// counted in the entries written once it returns.
func TestDualEndpointRefusalsCountedWhileTheLoggerWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const refused = 20
		r := newReportRig(t, "192.0.2.1:20000")
		r.connect(stalledIP)
		for i := range refused {
			if peer := r.connect(stalledIP); !closedNow(peer) {
				t.Errorf("refused connection %d not closed while the logger did not return", i+1)
			}
		}
		close(r.log.gate)
		synctest.Wait()
		if n := r.log.count(shareUsed); n != refused {
			t.Errorf("entries count %d refused connections, want %d", n, refused)
		}
		r.close()
	})
}

// TestDualEndpointReportsEndAtClose: Close while the logger does not
// return waits for it; when Close returns, the connections refused before
// it are all counted, and no goroutine of the end point is left (the
// bubble of synctest.Test ends with none).
func TestDualEndpointReportsEndAtClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const refused = 20
		r := newReportRig(t, "192.0.2.1:20000")
		r.connect(stalledIP)
		for range refused {
			r.connect(stalledIP)
		}
		close(r.stalled)
		synctest.Wait()
		r.c.mu.Lock()
		r.c.dialing = false
		r.c.mu.Unlock()
		closed := make(chan struct{})
		go func() {
			_ = r.c.Close()
			close(closed)
		}()
		synctest.Wait()
		close(r.log.gate)
		<-closed
		if n := r.log.count(shareUsed); n != refused {
			t.Errorf("when Close returned, entries count %d refused connections, want %d", n, refused)
		}
		r.close()
	})
}

// TestDualEndpointReportsAfterTheLoggerEndsItsGoroutine: a logger that
// ends the goroutine writing the end point's entries loses the entry in
// hand; the later ones are written, and Close returns.
func TestDualEndpointReportsAfterTheLoggerEndsItsGoroutine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newReportRig(t, "192.0.2.1:20000")
		r.log.exits.Store(1)
		close(r.log.gate)
		r.connect(stalledIP)
		r.connect(stalledIP) // its entry is lost
		r.connect(stalledIP)
		if n := r.log.count(shareUsed); n != 1 {
			t.Errorf("entries count %d refused connections after one entry was lost, want 1", n)
		}
		r.close()
	})
}

// TestDualEndpointReportsEachKind: the entries of the accept loop keep
// their messages and fields, with count: places full, a source at its
// share, a connection while one is in use, and an Accept that ended its
// goroutine.
func TestDualEndpointReportsEachKind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newReportRig(t, "192.0.2.1:20000")
		close(r.log.gate)
		for i := range maxDecisions - 1 {
			// 7 sources whose decisions stall, the share of each.
			r.connect(fmt.Sprintf("203.0.113.%d", 66+i))
		}
		r.connect("198.51.100.7") // no place for it
		if n := r.log.count(placesFull); n != 1 {
			t.Errorf("places full: %d, want 1\n%s", n, r.log.dump())
		}
		r.close()
	})
	synctest.Test(t, func(t *testing.T) {
		log := &gatedLog{gate: make(chan struct{})}
		close(log.gate)
		a, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		l := newScriptedListener()
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(l, nil), WithLogger(log))...)
		if err != nil {
			t.Fatal(err)
		}
		c.dual.mu.Lock()
		c.dual.inUse = true
		c.dual.mu.Unlock()
		startAccept(c)
		l.conns <- a
		synctest.Wait()
		if n := log.count("outstation connection refused: already connected"); n != 1 {
			t.Errorf("already connected: %d, want 1\n%s", n, log.dump())
		}
		_ = c.Close()
	})
	synctest.Test(t, func(t *testing.T) {
		log := &gatedLog{gate: make(chan struct{})}
		close(log.gate)
		l := &exitingListener{scriptedListener: newScriptedListener()}
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(l, nil), WithLogger(log))...)
		if err != nil {
			t.Fatal(err)
		}
		startAccept(c)
		synctest.Wait()
		time.Sleep(10 * time.Millisecond) // the pause before the loop goes on
		synctest.Wait()
		if n := log.count("callback ended its goroutine: the dual end point goes on accepting"); n != 1 {
			t.Errorf("Accept ended its goroutine: %d, want 1\n%s", n, log.dump())
		}
		_ = c.Close()
	})
}

func (l *gatedLog) dump() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// exitingListener ends the goroutine of its first Accept.
type exitingListener struct {
	*scriptedListener
	exited atomic.Bool
}

func (l *exitingListener) Accept() (net.Conn, error) {
	if l.exited.CompareAndSwap(false, true) {
		runtime.Goexit()
	}
	return l.scriptedListener.Accept()
}

// exitingAddrConn ends the goroutine that asks for its remote address.
type exitingAddrConn struct{ net.Conn }

func (exitingAddrConn) RemoteAddr() net.Addr {
	runtime.Goexit()
	return nil
}

// TestDualEndpointClosesConnectionInHandOnGoexit: a connection whose
// RemoteAddr ends the accept loop's goroutine is closed, the exit is
// logged, and the loop goes on accepting.
func TestDualEndpointClosesConnectionInHandOnGoexit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := &gatedLog{gate: make(chan struct{})}
		close(log.gate)
		conn, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		l := newScriptedListener(exitingAddrConn{Conn: conn})
		c, err := New("192.0.2.1:20000", quiet(WithDualEndpoint(l, nil), WithLogger(log))...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		startAccept(c)
		synctest.Wait()
		if !closedNow(peer) {
			t.Fatal("connection in hand not closed when its RemoteAddr ended the goroutine")
		}
		c.lane.Settle()
		if n := log.count("callback ended its goroutine: the dual end point goes on accepting"); n != 1 {
			t.Fatalf("goroutine ended: %d entries, want 1\n%s", n, log.dump())
		}
		time.Sleep(10 * time.Millisecond) // the pause before the loop goes on
		next, nextPeer := net.Pipe()
		defer func() { _ = nextPeer.Close() }()
		c.dual.mu.Lock()
		c.dual.inUse = true
		c.dual.mu.Unlock()
		l.conns <- next
		synctest.Wait()
		if n := log.count("outstation connection refused: already connected"); n != 1 {
			t.Fatalf("next connection after the pause: %d refusals, want 1 (not accepted)\n%s", n, log.dump())
		}
	})
}
