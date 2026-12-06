// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// closeGate blocks every call of wait until open.
type closeGate struct {
	entered chan struct{}
	enter   sync.Once
	release chan struct{}
	rel     sync.Once
}

func newCloseGate() *closeGate {
	return &closeGate{entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *closeGate) wait() {
	g.enter.Do(func() { close(g.entered) })
	<-g.release
}

func (g *closeGate) open() { g.rel.Do(func() { close(g.release) }) }

func noAnswer(*app.Fragment) []app.Header { return nil }

// closeWithin reports how long Close took and whether it returned within
// limit.
func closeWithin(c *Client, limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); _ = c.Close() }()
	select {
	case <-done:
		return time.Since(start), true
	case <-time.After(limit):
		return time.Since(start), false
	}
}

// closeSettles waits up to 5 s for cond.
func closeSettles(cond func() bool) bool {
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// TestCloseBoundedWhileStateHandlerBlocks (C11): the last state change,
// StateDisconnected, is delivered on the goroutine that delivers the
// notices, which Close waits for within WithCloseTimeout and counts as
// abandoned when the state handler blocks. Before v1.24.0 Close called
// the state handler on its own goroutine, without a bound.
func TestCloseBoundedWhileStateHandlerBlocks(t *testing.T) {
	const closeTimeout = 200 * time.Millisecond
	g := newCloseGate()
	defer g.open()
	c, _ := pipeClient(t, noAnswer, WithCloseTimeout(closeTimeout),
		WithStateHandler(func(s dnp3.State, _ error) {
			if s == dnp3.StateDisconnected {
				g.wait()
			}
		}))
	took, ok := closeWithin(c, closeTimeout+2*time.Second)
	if !ok {
		t.Fatalf("Client.Close has not returned %v after it started (WithCloseTimeout %v): it runs the state handler on its own goroutine", took, closeTimeout)
	}
	if c.Abandoned() != 1 || c.AbandonedRunning() != 1 {
		t.Errorf("Abandoned %d, AbandonedRunning %d; want 1, 1: the blocked state handler", c.Abandoned(), c.AbandonedRunning())
	}
	g.open()
	if !closeSettles(func() bool { return c.AbandonedRunning() == 0 }) {
		t.Errorf("AbandonedRunning %d after the state handler returned", c.AbandonedRunning())
	}
}

// gatedStream's Close blocks on the gate, then closes the pipe.
type gatedStream struct {
	net.Conn
	g *closeGate
}

func (s gatedStream) Close() error { s.g.wait(); return s.Conn.Close() }

// TestCloseBoundedWhileStreamCloseBlocks (C11): Client.Close closes the
// application's stream (StreamOpener) on a goroutine of its own, which it
// waits for within WithCloseTimeout and counts as abandoned when the
// stream's Close blocks. Before v1.24.0 it was called on Close's
// goroutine, without a bound.
func TestCloseBoundedWhileStreamCloseBlocks(t *testing.T) {
	const closeTimeout = 200 * time.Millisecond
	g := newCloseGate()
	defer g.open()
	near, far := net.Pipe()
	o := newPipeOutstation(far, noAnswer)
	defer o.close()
	var once sync.Once
	open := func(context.Context) (io.ReadWriteCloser, net.Addr, error) {
		var s io.ReadWriteCloser
		once.Do(func() { s = gatedStream{Conn: near, g: g} })
		if s == nil {
			return nil, nil, errors.New("one stream only")
		}
		return s, near.RemoteAddr(), nil
	}
	c, err := New("outstation", WithStream(open), WithStartup(Startup{}), WithAutoIntegrity(false),
		WithAutoEventPoll(false), WithCloseTimeout(closeTimeout))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	took, ok := closeWithin(c, closeTimeout+2*time.Second)
	if !ok {
		t.Fatalf("Client.Close has not returned %v after it started (WithCloseTimeout %v): it waits in the application's stream Close", took, closeTimeout)
	}
	if c.Abandoned() < 1 {
		t.Errorf("Abandoned %d, want the blocked stream Close counted", c.Abandoned())
	}
	g.open()
}

// gatedListener's Close blocks on the gate.
type gatedListener struct {
	net.Listener
	g *closeGate
}

func (l gatedListener) Close() error { l.g.wait(); return l.Listener.Close() }

// TestCloseBoundedWhileDualListenerCloseBlocks (C11): Client.Close closes
// the dual end point's listener (WithDualEndpoint, the application's) on
// a goroutine of its own, which it waits for within WithCloseTimeout and
// counts as abandoned when the listener's Close blocks. Before v1.24.0 it
// was called on Close's goroutine, without a bound.
func TestCloseBoundedWhileDualListenerCloseBlocks(t *testing.T) {
	const closeTimeout = 200 * time.Millisecond
	g := newCloseGate()
	defer g.open()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New("127.0.0.1:1", WithDualEndpoint(gatedListener{Listener: inner, g: g}, nil),
		WithCloseTimeout(closeTimeout), WithStartup(Startup{}), WithAutoIntegrity(false), WithAutoEventPoll(false))
	if err != nil {
		t.Fatal(err)
	}
	took, ok := closeWithin(c, closeTimeout+2*time.Second)
	if !ok {
		t.Fatalf("Client.Close has not returned %v after it started (WithCloseTimeout %v): it waits in the dual end point listener's Close", took, closeTimeout)
	}
	if c.Abandoned() != 1 {
		t.Errorf("Abandoned %d, want 1: the blocked listener Close", c.Abandoned())
	}
	g.open()
}

// acceptGoroutines counts the goroutines in the Accept of an opener of
// Accept.
func acceptGoroutines() int {
	buf := make([]byte, 1<<20)
	stacks := string(buf[:runtime.Stack(buf, true)])
	n := 0
	for _, g := range strings.Split(stacks, "\n\n") {
		if strings.Contains(g, "client.(*acceptor).open") {
			n++
		}
	}
	return n
}

// TestAcceptCountedAtClose (C11): the goroutine of an Accept opener that
// waits in the application's listener's Accept when the client closes is
// counted as abandoned (Abandoned, AbandonedRunning until the application
// closes the listener). Before v1.24.0 it was left uncounted.
func TestAcceptCountedAtClose(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	c, err := New("outstation", WithStream(Accept(l)), WithStartup(Startup{}), WithAutoIntegrity(false),
		WithAutoEventPoll(false), WithCloseTimeout(200*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_ = c.Connect(ctx) // no outstation connects
	cancel()
	_ = c.Close()
	if left := acceptGoroutines(); left != 1 || c.Abandoned() != 1 || c.AbandonedRunning() != 1 {
		t.Fatalf("after Client.Close: %d goroutine(s) of the Accept opener in net.Listener.Accept; Abandoned %d, AbandonedRunning %d; want 1, 1, 1",
			left, c.Abandoned(), c.AbandonedRunning())
	}
	_ = l.Close()
	if !closeSettles(func() bool { return c.AbandonedRunning() == 0 && acceptGoroutines() == 0 }) {
		t.Errorf("after the listener closed: AbandonedRunning %d, %d goroutine(s) in Accept", c.AbandonedRunning(), acceptGoroutines())
	}
	if c.Abandoned() != 1 {
		t.Errorf("Abandoned %d after the Accept returned, want 1 (cumulative)", c.Abandoned())
	}
}

// TestDualAllowBoundedByDecisionTimeout (C11): an allow of the dual end
// point that does not return within WithDecisionTimeout refuses (closes)
// its connection, keeps its place until it returns, and its late answer is
// discarded and counted. Before v1.24.0 the connection waited for allow
// without a bound of the library's.
func TestDualAllowBoundedByDecisionTimeout(t *testing.T) {
	const bound = 100 * time.Millisecond
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var relOnce sync.Once
	defer relOnce.Do(func() { close(release) })
	allow := func(net.Addr) bool {
		close(entered)
		<-release
		return true // too late
	}
	c, err := New(deadAddr(t), WithDualEndpoint(l, allow), WithAutoIntegrity(false), WithDecisionTimeout(bound))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Connect(ctx) }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	<-entered
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatal("the connection is held while allow blocks: not refused at the decision timeout")
	}
	deciding := func() int { c.dual.mu.Lock(); defer c.dual.mu.Unlock(); return c.dual.deciding }
	if st := c.DecisionStats(); st != (dnp3.DecisionStats{Running: 1, Abandoned: 1, AbandonedTotal: 1}) || deciding() != 1 {
		t.Errorf("DecisionStats %+v, places held %d while the late call runs; want 1 running and abandoned, 1 place", st, deciding())
	}
	relOnce.Do(func() { close(release) })
	if !closeSettles(func() bool { return deciding() == 0 }) {
		t.Fatal("the place was not given back once allow returned")
	}
	if st := c.DecisionStats(); st != (dnp3.DecisionStats{AbandonedTotal: 1, Late: 1}) {
		t.Errorf("DecisionStats %+v after the late call returned, want 1 abandoned in total, 1 late", st)
	}
}

// TestCloseAndDecisionTimeoutOptions: WithCloseTimeout takes positive
// durations up to MaxCloseTimeout (the upper bound since v1.24.0), and
// WithDecisionTimeout up to dnp3.MaxDecisionTimeout.
func TestCloseAndDecisionTimeoutOptions(t *testing.T) {
	for _, o := range []Option{WithCloseTimeout(MaxCloseTimeout + 1), WithCloseTimeout(0),
		WithDecisionTimeout(0), WithDecisionTimeout(-time.Second), WithDecisionTimeout(dnp3.MaxDecisionTimeout + 1)} {
		if _, err := New("127.0.0.1", o); !errors.Is(err, dnp3.ErrInvalidOption) {
			t.Errorf("option accepted: %v", err)
		}
	}
	c, err := New("127.0.0.1", WithCloseTimeout(MaxCloseTimeout), WithDecisionTimeout(dnp3.MaxDecisionTimeout))
	if err != nil {
		t.Fatalf("the largest timeouts: %v", err)
	}
	if st := c.DecisionStats(); st != (dnp3.DecisionStats{}) {
		t.Errorf("DecisionStats %+v without a dual end point", st)
	}
	_ = c.Close()
}

// chanListener returns the connections sent on conns from Accept.
type chanListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} }

// TestAcceptConnAfterCloseIsClosed: a connection the pending Accept of an
// opener of Accept returns once the client that waited for it is closed is
// closed, whether the Accept returned it just before the close or after.
func TestAcceptConnAfterCloseIsClosed(t *testing.T) {
	for _, before := range []bool{false, true} {
		for attempt := 0; ; attempt++ {
			if attempt == 100 {
				t.Fatal("the closed client took the connection 100 times")
			}
			l := newChanListener()
			a := &acceptor{l: l}
			ended, end := context.WithCancel(context.Background())
			end()
			if _, _, err := a.open(ended); err == nil { // starts the Accept, ends by its context
				t.Fatal("an attempt without a connection returned one")
			}
			near, far := net.Pipe()
			if before {
				l.conns <- near // the Accept returns it: its goroutine holds it
			}
			closed, cancel := context.WithCancelCause(context.Background())
			cancel(dnp3.ErrClosed)
			if _, _, err := a.open(closed); err == nil {
				// Both were ready, and it took the connection: again.
				_ = near.Close()
				_ = far.Close()
				_ = l.Close()
				continue
			}
			if !before {
				l.conns <- near
			}
			_ = far.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Errorf("before %v: the connection accepted for a closed client is open: %v", before, err)
			}
			_ = far.Close()
			_ = l.Close()
			break
		}
	}
}

// TestAcceptConnClosedWhateverEndedTheLastAttempt: when the client's last
// attempt ended by its own context, Close abandons the pending Accept all
// the same. A connection it returns after Close, or returned before Close
// with no attempt to take it, is closed, and its goroutine is counted as
// abandoned until it ends. Before v1.24.1 that connection stayed open, and
// one returned before Close was not counted.
func TestAcceptConnClosedWhateverEndedTheLastAttempt(t *testing.T) {
	for _, before := range []bool{false, true} {
		l := &enteredListener{chanListener: newChanListener(), entered: make(chan struct{})}
		c, err := New("outstation", WithStream(Accept(l)), WithStartup(Startup{}), WithAutoIntegrity(false),
			WithAutoEventPoll(false), WithCloseTimeout(200*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		connected := make(chan error, 1)
		go func() { connected <- c.Connect(ctx) }()
		<-l.entered // the attempt's Accept is in progress
		cancel()
		if err := <-connected; err == nil {
			t.Fatal("Connect returned nil without an outstation")
		}
		near, far := net.Pipe()
		if before {
			l.conns <- near // the Accept returns it, with no attempt to take it
		}
		_ = c.Close()
		if !before {
			l.conns <- near
		}
		_ = far.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("returned before Close %v: the connection is open after Close: %v", before, err)
		}
		if !closeSettles(func() bool { return c.AbandonedRunning() == 0 }) {
			t.Errorf("returned before Close %v: AbandonedRunning %d after the connection was closed", before, c.AbandonedRunning())
		}
		if c.Abandoned() != 1 {
			t.Errorf("returned before Close %v: Abandoned %d, want 1 (the pending Accept)", before, c.Abandoned())
		}
		_ = far.Close()
		_ = l.Close()
	}
}

// enteredListener closes entered at its first Accept.
type enteredListener struct {
	*chanListener
	entered chan struct{}
	once    sync.Once
}

func (l *enteredListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.entered) })
	return l.chanListener.Accept()
}

// TestCloseFromDualAllow (C4): Client.Close called from the dual end
// point's allow returns without waiting for the goroutine that waits for
// that call, which it counts as abandoned.
func TestCloseFromDualAllow(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var c *Client
	closed := make(chan struct{})
	allow := func(net.Addr) bool {
		_ = c.Close()
		close(closed)
		return true
	}
	c, err = New(deadAddr(t), WithDualEndpoint(l, allow), WithAutoIntegrity(false), WithCloseTimeout(MaxCloseTimeout))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Connect(ctx) }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close from allow waited for its own decision")
	}
	if n := c.Abandoned(); n != 1 {
		t.Errorf("Abandoned %d, want 1: the decision allow is called from", n)
	}
}
