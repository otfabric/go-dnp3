// SPDX-License-Identifier: MIT

package channel

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/link"
)

// closingMetrics is a Metrics whose OnDisconnect closes the channel again,
// as an application's does that stops its server or drops every
// connection when a peer hangs up.
type closingMetrics struct {
	dnp3.NopMetrics
	ch          atomic.Pointer[Channel]
	disconnects atomic.Int32
}

func (m *closingMetrics) OnDisconnect(net.Addr, error) {
	m.disconnects.Add(1)
	m.ch.Load().Close(errors.New("closed again from OnDisconnect"))
}

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// TestCloseFromOnDisconnect (C4, policy 1.8 DNP-3): a Close made from
// Metrics.OnDisconnect, which Close calls, returns at once instead of
// waiting for the Close it runs in: the channel stops, with the first
// reason, and OnDisconnect is reported once. Both the reader (the peer hung
// up) and the application (Close) as the first closer.
func TestCloseFromOnDisconnect(t *testing.T) {
	for _, first := range []string{"peer", "application"} {
		t.Run(first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				near, far := net.Pipe()
				m := &closingMetrics{}
				ch := New(near, Config{Metrics: m})
				m.ch.Store(ch)
				ch.Start()
				if first == "peer" {
					_ = far.Close()
				} else {
					ch.Close(nil)
					_ = far.Close()
				}
				synctest.Wait()
				if !closed(ch.Done()) {
					t.Fatal("the channel did not stop")
				}
				if n := m.disconnects.Load(); n != 1 {
					t.Errorf("OnDisconnect reported %d times, want 1", n)
				}
				err := ch.Err()
				if first == "peer" && !errors.Is(err, dnp3.ErrConnectionLost) {
					t.Errorf("Err: %v, want the peer's hang-up", err)
				}
				if first == "application" && err != nil {
					t.Errorf("Err: %v, want nil, the application's reason", err)
				}
			})
		})
	}
}

// blockingCloseStream is a stream whose Close waits for release.
type blockingCloseStream struct {
	net.Conn
	entered, release chan struct{}
}

func (s *blockingCloseStream) Close() error {
	close(s.entered)
	<-s.release
	return s.Conn.Close()
}

// TestBlockingStreamCloseHoldsNoOtherCloser (C1, policy 1.8 DNP-3): while
// the application's Stream.Close blocks in the first Close, a Close of
// another goroutine returns at once, and the channel reports that it is
// closing; it stops once Stream.Close returns.
func TestBlockingStreamCloseHoldsNoOtherCloser(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := net.Pipe()
		defer func() { _ = far.Close() }()
		s := &blockingCloseStream{Conn: near, entered: make(chan struct{}), release: make(chan struct{})}
		ch := New(s, Config{})
		ch.Start()
		go ch.Close(nil)
		<-s.entered
		second := make(chan struct{})
		go func() {
			ch.Close(errors.New("second"))
			close(second)
		}()
		synctest.Wait()
		if !closed(second) {
			t.Fatal("a second Close waits for the application's Stream.Close")
		}
		if !closed(ch.Closing()) || closed(ch.Done()) {
			t.Fatalf("closing %t, done %t: want closing and not yet done", closed(ch.Closing()), closed(ch.Done()))
		}
		close(s.release)
		synctest.Wait()
		if !closed(ch.Done()) {
			t.Fatal("the channel did not stop once Stream.Close returned")
		}
		if err := ch.Err(); err != nil {
			t.Errorf("Err: %v, want nil, the first Close's reason", err)
		}
	})
}

// sendingMetrics is a Metrics whose first OnFrameSent sends another
// fragment on the session, as a metric that calls into its client does.
type sendingMetrics struct {
	dnp3.NopMetrics
	sess   atomic.Pointer[Session]
	armed  atomic.Bool
	frames atomic.Int32
	nested chan error
}

func (m *sendingMetrics) OnFrameSent(net.Addr, *link.Frame, int) {
	m.frames.Add(1)
	if m.armed.CompareAndSwap(true, false) {
		m.nested <- m.sess.Load().Send(context.Background(), payload(10))
	}
}

// pipePair is a master and an outstation session over a net.Pipe, for a
// synctest bubble; the master's channel has metrics m.
func pipePair(t *testing.T, m dnp3.Metrics) (*Session, *inbox) {
	t.Helper()
	a, b := net.Pipe()
	in := newInbox()
	mch, och := New(a, Config{Metrics: m}), New(b, Config{})
	ms := mch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
	och.AddSession(SessionConfig{Local: outstationAddr, Remote: masterAddr, OnFragment: in.fn})
	mch.Start()
	och.Start()
	t.Cleanup(func() {
		mch.Close(nil)
		och.Close(nil)
		<-mch.Done()
		<-och.Done()
	})
	return ms, in
}

// TestOnFrameSentAfterSessionLock (C2, policy 1.8 DNP-4): OnFrameSent is
// reported after the session's send lock is released, so a metric may
// send on the same session: both fragments arrive.
func TestOnFrameSentAfterSessionLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &sendingMetrics{nested: make(chan error, 1)}
		sess, in := pipePair(t, m)
		m.sess.Store(sess)
		m.armed.Store(true)
		if err := sess.Send(context.Background(), payload(20)); err != nil {
			t.Fatal(err)
		}
		if err := <-m.nested; err != nil {
			t.Fatalf("Send from OnFrameSent: %v", err)
		}
		synctest.Wait()
		for _, n := range []int{20, 10} {
			if d := in.next(t); len(d.frag) != n {
				t.Fatalf("fragment of %d octets, want %d", len(d.frag), n)
			}
		}
	})
}

// TestReportsDeferOnFrameSent: a Send whose context carries Reports
// reports its frames when the Reports are flushed, not before; without
// Reports it reports them on return.
func TestReportsDeferOnFrameSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &sendingMetrics{}
		sess, in := pipePair(t, m)
		r := &Reports{}
		if err := sess.Send(WithReports(context.Background(), r), payload(300)); err != nil {
			t.Fatal(err)
		}
		in.next(t)
		if n := m.frames.Load(); n != 0 {
			t.Fatalf("%d frames reported before Flush", n)
		}
		r.Flush()
		if n := m.frames.Load(); n != 2 { // 300 octets: two segments
			t.Fatalf("%d frames reported by Flush, want 2", n)
		}
		r.Flush() // nothing left
		if err := sess.SendUnconfirmed(context.Background(), payload(5)); err != nil {
			t.Fatal(err)
		}
		in.next(t)
		if n := m.frames.Load(); n != 3 {
			t.Fatalf("%d frames reported, want 3", n)
		}
		var none *Reports
		none.Flush()
		if ReportsFrom(WithReports(context.Background(), nil)) != nil {
			t.Error("WithReports(nil) carries Reports")
		}
	})
}

// discardStream takes every write and never returns a read.
type discardStream struct{ closed chan struct{} }

func (s discardStream) Read([]byte) (int, error)    { <-s.closed; return 0, net.ErrClosed }
func (s discardStream) Write(b []byte) (int, error) { return len(b), nil }
func (s discardStream) Close() error                { return nil }

// TestSendAllocationsWithoutMetrics (C12, policy 1.8 DNP-4): without
// metrics, reporting the frames written under the session's send lock
// after it allocates nothing: a send of one segment costs its segment, the
// list of segments and the encoded frame (v1.18.1: 4, the frame escaping
// to the metrics' interface call).
func TestSendAllocationsWithoutMetrics(t *testing.T) {
	ch := New(discardStream{closed: make(chan struct{})}, Config{})
	s := ch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
	defer s.Remove()
	frag := payload(100)
	ctx := context.Background()
	if n := testing.AllocsPerRun(200, func() { _ = s.Send(ctx, frag) }); n > 3 {
		t.Errorf("Send of one segment without metrics: %v allocations, budget 3", n)
	}
	if n := testing.AllocsPerRun(200, func() { _ = s.SendUnconfirmed(ctx, frag) }); n > 3 {
		t.Errorf("SendUnconfirmed of one segment without metrics: %v allocations, budget 3", n)
	}
}

// TestFailedWriteReportsNothing: a frame that does not encode, and one,
// unconfirmed or waiting for its answer, written on a session of a channel
// that is closing, fail and are not reported to OnFrameSent.
func TestFailedWriteReportsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &sendingMetrics{}
		near, far := net.Pipe()
		defer func() { _ = far.Close() }()
		ch := New(near, Config{Metrics: m})
		s := ch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
		f := link.Frame{Dir: true, Function: link.PrimaryUnconfirmedUserData, Dest: outstationAddr, Src: masterAddr}
		s.pmu.Lock()
		err := s.write(&link.Frame{Dir: true, Function: link.PrimaryUnconfirmedUserData, Dest: outstationAddr, Src: masterAddr, Data: make([]byte, link.MaxUserData+1)})
		s.unlock(context.Background())
		if err == nil {
			t.Fatal("a frame of more than the maximum user data was written")
		}
		ch.Close(nil) // never started: the reader is not running
		f.Data = segmentOf([]byte{9})
		s.pmu.Lock()
		err = s.write(&f)
		s.unlock(context.Background())
		if !errors.Is(err, dnp3.ErrClosed) {
			t.Fatalf("a write on a closed channel: %v, want dnp3.ErrClosed", err)
		}
		// A primary frame that waits for its answer fails at its write.
		s.pmu.Lock()
		_, err = s.transact(context.Background(), &link.Frame{Dir: true, Function: link.PrimaryRequestLinkStatus, Dest: outstationAddr, Src: masterAddr})
		s.unlock(context.Background())
		if !errors.Is(err, dnp3.ErrClosed) {
			t.Fatalf("a confirmed write on a closed channel: %v, want dnp3.ErrClosed", err)
		}
		if n := m.frames.Load(); n != 0 {
			t.Fatalf("%d frames reported, want none", n)
		}
	})
}

// exitingWriteStream is a stream whose Write ends the goroutine that
// calls it (runtime.Goexit), which recover does not see.
type exitingWriteStream struct{ net.Conn }

func (exitingWriteStream) Write([]byte) (int, error) {
	runtime.Goexit()
	return 0, nil
}

// TestStreamWriteGoexitUnlocksWrites (C10, policy 1.8): a Stream.Write
// that ends its goroutine leaves the channel's write lock and the
// session's send lock unlocked, and closes the channel, as a failed write
// does, so the next writer is not blocked for ever.
func TestStreamWriteGoexitUnlocksWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := net.Pipe()
		defer func() { _ = far.Close() }()
		ch := New(exitingWriteStream{near}, Config{})
		s := ch.AddSession(SessionConfig{Local: masterAddr, Remote: outstationAddr, Master: true})
		returned := make(chan struct{})
		go func() {
			defer close(returned)
			_ = s.SendUnconfirmed(context.Background(), payload(5))
		}()
		<-returned
		select {
		case ch.wmu <- struct{}{}:
			<-ch.wmu
		default:
			t.Fatal("the channel's write lock is held after Stream.Write ended its goroutine")
		}
		if !s.pmu.TryLock() {
			t.Fatal("the session's send lock is held after Stream.Write ended its goroutine")
		}
		s.pmu.Unlock()
		if !closed(ch.Closing()) {
			t.Fatal("the channel is not closing")
		}
		if err := ch.Err(); !errors.Is(err, dnp3.ErrConnectionLost) || !errors.Is(err, dnp3.ErrCallbackExited) {
			t.Fatalf("Err: %v, want dnp3.ErrConnectionLost and dnp3.ErrCallbackExited", err)
		}
	})
}
