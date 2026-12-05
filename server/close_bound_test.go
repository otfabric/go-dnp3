// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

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

// gatedStream is the application's stream (ServeConn): its Close blocks
// on the gate, then closes the pipe.
type gatedStream struct {
	net.Conn
	g *closeGate
}

func (s gatedStream) Close() error { s.g.wait(); return s.Conn.Close() }

// gatedListener is the application's listener (Serve): its Close blocks
// on the gate, then closes the listener.
type gatedListener struct {
	net.Listener
	g *closeGate
}

func (l gatedListener) Close() error { l.g.wait(); return l.Listener.Close() }

// closeWithin reports how long closeFn took, and whether it returned
// within limit.
func closeWithin(closeFn func() error, limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); _ = closeFn() }()
	select {
	case <-done:
		return time.Since(start), true
	case <-time.After(limit):
		return time.Since(start), false
	}
}

// within5s waits up to 5 s for cond.
func within5s(cond func() bool) bool {
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// TestCloseBoundedWhileStreamCloseBlocks (C11): Server.Close closes the
// connections through the application's Stream.Close (ServeConn) on a
// goroutine of its own, waits for it within WithCloseTimeout, and counts
// it as abandoned when it blocks. Before v1.24.0 it was called on Close's
// goroutine, without a bound.
func TestCloseBoundedWhileStreamCloseBlocks(t *testing.T) {
	const closeTimeout = 200 * time.Millisecond
	srv, err := New(WithMasters(1), WithCloseTimeout(closeTimeout))
	if err != nil {
		t.Fatal(err)
	}
	g := newCloseGate()
	defer g.open()
	near, far := net.Pipe()
	defer func() { _ = far.Close() }()
	served := make(chan error, 1)
	go func() { served <- srv.ServeConn(gatedStream{Conn: near, g: g}, nil) }()
	if !within5s(func() bool { return srv.connections() == 1 }) {
		t.Fatal("the stream is not served")
	}
	took, ok := closeWithin(srv.Close, closeTimeout+2*time.Second)
	if !ok {
		t.Fatalf("Server.Close has not returned %v after it started (WithCloseTimeout %v): it waits in the application's Stream.Close", took, closeTimeout)
	}
	if srv.Abandoned() != 1 || srv.AbandonedRunning() != 1 {
		t.Errorf("Abandoned %d, AbandonedRunning %d; want 1, 1: the blocked Stream.Close", srv.Abandoned(), srv.AbandonedRunning())
	}
	g.open()
	if err := <-served; err != nil {
		t.Errorf("Serve after Close: %v", err)
	}
	if !within5s(func() bool { return srv.AbandonedRunning() == 0 }) {
		t.Errorf("AbandonedRunning %d after Stream.Close returned", srv.AbandonedRunning())
	}
}

// TestCloseBoundedWhileListenerCloseBlocks (C11): Server.Close closes the
// application's listeners on a goroutine of its own, closes the
// connections and associations meanwhile, and counts the listener's Close
// as abandoned when it blocks. Before v1.24.0 it was called on Close's
// goroutine first, without a bound, and the rest of Close waited for it.
func TestCloseBoundedWhileListenerCloseBlocks(t *testing.T) {
	const closeTimeout = 200 * time.Millisecond
	srv, err := New(WithMasters(1), WithCloseTimeout(closeTimeout))
	if err != nil {
		t.Fatal(err)
	}
	g := newCloseGate()
	defer g.open()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(gatedListener{Listener: inner, g: g}) }()
	if !within5s(func() bool { srv.mu.Lock(); defer srv.mu.Unlock(); return len(srv.listeners) == 1 }) {
		t.Fatal("Serve did not register the listener")
	}
	took, ok := closeWithin(srv.Close, closeTimeout+2*time.Second)
	if !ok {
		t.Fatalf("Server.Close has not returned %v after it started (WithCloseTimeout %v): it waits in the application's net.Listener.Close", took, closeTimeout)
	}
	if srv.Abandoned() != 1 {
		t.Errorf("Abandoned %d, want 1: the blocked net.Listener.Close", srv.Abandoned())
	}
	g.open()
	if err := <-served; err != nil {
		t.Errorf("Serve after Close: %v", err)
	}
}

// TestGroupCloseBoundedWhileTLSCallbackBlocks (C11): the goroutines of a
// Group's accepted connections run their TLS handshake, with the
// callbacks of the application's tls.Config (here GetConfigForClient,
// reached by any peer's ClientHello). Group.Close waits for them within
// its members' WithCloseTimeout and counts one that blocks
// (Group.Abandoned), as Server.Close does for its own. Before v1.24.0
// Group.Close waited for them without a bound.
func TestGroupCloseBoundedWhileTLSCallbackBlocks(t *testing.T) {
	const closeTimeout = 200 * time.Millisecond
	for _, group := range []bool{false, true} {
		name := "Server"
		if group {
			name = "Group"
		}
		t.Run(name, func(t *testing.T) {
			g := newCloseGate()
			defer g.open()
			cfg := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				g.wait()
				return nil, io.EOF
			}}
			srv, err := New(WithMasters(1), WithCloseTimeout(closeTimeout))
			if err != nil {
				t.Fatal(err)
			}
			inner, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			l := tls.NewListener(inner, cfg)
			closeFn, abandoned, running := srv.Close, srv.Abandoned, srv.AbandonedRunning
			served := make(chan error, 1)
			if group {
				grp, err := NewGroup(srv)
				if err != nil {
					t.Fatal(err)
				}
				closeFn, abandoned, running = grp.Close, grp.Abandoned, grp.AbandonedRunning
				go func() { served <- grp.Serve(l) }()
			} else {
				go func() { served <- srv.Serve(l) }()
			}
			go func() { // a peer's ClientHello
				c, err := tls.Dial("tcp", inner.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test peer
				if err == nil {
					_ = c.Close()
				}
			}()
			select {
			case <-g.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the TLS callback was not called")
			}
			took, ok := closeWithin(closeFn, closeTimeout+2*time.Second)
			if !ok {
				t.Fatalf("%s.Close has not returned %v after it started (WithCloseTimeout %v) while a TLS callback blocks", name, took, closeTimeout)
			}
			if n, r := abandoned(), running(); n != 1 || r != 1 {
				t.Errorf("%s.Close returned after %v with Abandoned %d, AbandonedRunning %d; want 1, 1", name, took, n, r)
			}
			g.open()
			select {
			case err := <-served:
				if err != nil {
					t.Errorf("Serve after Close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("Serve did not return")
			}
			if !within5s(func() bool { return running() == 0 }) {
				t.Errorf("%s: AbandonedRunning %d after the callback returned", name, running())
			}
		})
	}
}

// TestCloseWaitsForScheduledFreeze: a FREEZE_AT_TIME whose time came
// before Close is committed before Close returns: Close waits for it
// (within WithCloseTimeout), and no freeze commits after Close. Before
// v1.24.0 Close did not wait for a freeze that had passed its check.
func TestCloseWaitsForScheduledFreeze(t *testing.T) {
	m := newMaster(t, WithCloseTimeout(2*time.Second))
	db := m.srv.Database()
	if err := db.AddFrozenCounter(0, PointConfig{}, app.Counter{Flags: app.FlagOnline}); err != nil {
		t.Fatal(err)
	}
	due := time.Now().Add(50 * time.Millisecond)
	m.send(freezeAt(1, due, 0, app.IndexRange(app.G20V0, 0, 0)))
	m.recvFunc(app.FuncResponse)
	// The freeze, once due, waits for the database.
	db.mu.Lock()
	locked := true
	defer func() {
		if locked {
			db.mu.Unlock()
		}
	}()
	time.Sleep(time.Until(due) + 100*time.Millisecond)
	closed := make(chan struct{})
	go func() { _ = m.srv.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a scheduled freeze that had started waited for the database: it commits after Close")
	case <-time.After(200 * time.Millisecond):
	}
	locked = false
	db.mu.Unlock()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the freeze")
	}
	if v, _ := db.Get(FrozenCounter, 0); v.(app.Counter).Value != 1 {
		t.Errorf("frozen counter %v after Close, want the frozen value 1", v)
	}
	if n := m.srv.Abandoned(); n != 0 {
		t.Errorf("Abandoned %d, want 0: the freeze runs no application code", n)
	}
}

// restartHandlerCallsRestart calls Server.Restart
// from RestartHandler.Restart.
type restartHandlerCallsRestart struct {
	handlerFuncs
	srv    **Server
	called chan struct{}
}

func (h restartHandlerCallsRestart) Restart(context.Context, bool) (time.Duration, error) {
	(*h.srv).Restart()
	close(h.called)
	return time.Second, nil
}

// TestRestartFromRestartHandler (C2): Server.Restart called from the
// RestartHandler of the association it restarts returns, the master's
// COLD_RESTART is answered, and the association serves the next READ.
func TestRestartFromRestartHandler(t *testing.T) {
	var srv *Server
	h := restartHandlerCallsRestart{srv: &srv, called: make(chan struct{})}
	var err error
	srv, err = New(WithMasters(1), WithHandler(h))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, PointConfig{}, app.Binary{Flags: app.FlagOnline})
	m := newPipeMasters(t, srv)
	m.read(1, 0)
	answered := func(f *app.Fragment) bool {
		m.sendAsync(1, f)
		select {
		case <-m.inbox(1):
			return true
		case <-time.After(time.Second):
			return false
		}
	}
	if !answered(req(1, app.FuncColdRestart)) {
		t.Fatal("COLD_RESTART not answered when the RestartHandler calls Server.Restart")
	}
	select {
	case <-h.called:
	default:
		t.Fatal("Server.Restart from the RestartHandler did not return")
	}
	if !answered(req(2, app.FuncRead, app.ClassHeaders(0)...)) {
		t.Error("the association does not serve a READ after Restart from its RestartHandler")
	}
}
