// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// hungRestart is a Handler whose Restart ignores its context until
// release, as one waiting on a hung field bus would, and counts the calls
// that have not returned.
type hungRestart struct {
	NopHandler
	release chan struct{}
	in      chan struct{} // one token per call that has not returned
}

func (h hungRestart) Restart(context.Context, bool) (time.Duration, error) {
	h.in <- struct{}{}
	defer func() { <-h.in }()
	<-h.release
	return 0, nil
}

// TestReclaimKeepsAssociationInHandler (CONC-R02 requirement 3): with
// WithMaxAssociations(1), masters of sources of their own connect in turn,
// each sends COLD_RESTART to a handler that blocks, and hangs up. The
// association in the handler is not reclaimed once the idle age has
// passed: the next masters are refused, and no more than one association
// goroutine is in the handler. Before v1.26.0 each master's association
// was reclaimed and left its goroutine in the handler, one more each time.
func TestReclaimKeepsAssociationInHandler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := hungRestart{release: make(chan struct{}), in: make(chan struct{}, 16)}
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(1), WithHandler(h))
		const masters = 6
		for i := range masters {
			m := link.Address(1 + i)
			p := connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), m)
			b := encodeFrames(t, frameFrom(t, 10, m, req(2, app.FuncColdRestart)))
			go func() { _, _ = p.conn.Write(b) }()
			synctest.Wait()
			p.hangUp()
			time.Sleep(srv.idleAge + time.Second)
			synctest.Wait()
		}
		in := len(h.in)
		reclaimed := reclaimedMasters(srv, r)
		close(h.release)
		synctest.Wait()
		if in != 1 || len(reclaimed) != 0 {
			t.Fatalf("%d calls in the handler, reclaimed %v: want 1, none", in, reclaimed)
		}
		if got := srv.masterSet(); len(got) != 1 || !got[1] {
			t.Fatalf("associations of masters %v, want master 1's", got)
		}
		// Once the handler has returned, the idle association gives its
		// place to the next master.
		time.Sleep(srv.idleAge + time.Second)
		connect(t, srv, tcpFrom("192.0.2.100", 1), 100)
		synctest.Wait()
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 1 {
			t.Fatalf("reclaimed %v, want master 1 once its handler returned", got)
		}
	})
}

// TestReclaimKeepsAbandonedDecisions (CONC-R02 requirement 4): an
// Authorizer that ignores its context is abandoned at its bound. The
// association that abandoned it is not reclaimed while the call runs, so
// no new association starts with a fresh budget: with
// WithMaxAssociations(1), at most one call runs however many masters come.
func TestReclaimKeepsAbandonedDecisions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(1), WithDecisionTimeout(100*time.Millisecond),
			WithAuthorizer(func(context.Context, Request) error { <-release; return nil }))
		const masters = 6
		for i := range masters {
			p := connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), link.Address(1+i))
			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			p.hangUp()
			time.Sleep(srv.idleAge + time.Second)
			synctest.Wait()
		}
		st := srv.DecisionStats().Authorizer
		reclaimed := reclaimedMasters(srv, r)
		close(release)
		synctest.Wait()
		if st.Running != 1 || len(reclaimed) != 0 {
			t.Fatalf("Authorizer %+v, reclaimed %v: want 1 call running, none reclaimed", st, reclaimed)
		}
	})
}

type hungCloseFile struct {
	release chan struct{}
	in      chan struct{}
}

func (hungCloseFile) Read([]byte) (int, error)  { return 0, nil }
func (hungCloseFile) Write([]byte) (int, error) { return 0, nil }
func (hungCloseFile) Size() uint32              { return 1 }
func (f hungCloseFile) Close(bool) error {
	f.in <- struct{}{}
	defer func() { <-f.in }()
	<-f.release
	return nil
}

type hungCloseFiles struct{ f hungCloseFile }

func (s hungCloseFiles) Open(context.Context, FileRequest) (File, app.FileStatus) {
	return s.f, app.FileSuccess
}
func (hungCloseFiles) Delete(context.Context, string, uint32) app.FileStatus { return app.FileSuccess }
func (hungCloseFiles) Info(context.Context, string) (app.FileDescriptor, app.FileStatus) {
	return app.FileDescriptor{}, app.FileSuccess
}

// TestReclaimKeepsAssociationInFileClose (CONC-R02 requirement 3): a
// File whose Close blocks, called when the master's connection is lost,
// keeps its association's place as a Handler does: with
// WithMaxAssociations(1), at most one goroutine is in File.Close however
// many masters come. Before v1.26.0 each was reclaimed and left one there.
func TestReclaimKeepsAssociationInFileClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := hungCloseFile{release: make(chan struct{}), in: make(chan struct{}, 16)}
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(1), WithFileServer(hungCloseFiles{f}))
		const masters = 6
		for i := range masters {
			m := link.Address(1 + i)
			p := connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), m)
			b := encodeFrames(t, frameFrom(t, 10, m, openReq("a")))
			go func() { _, _ = p.conn.Write(b) }()
			synctest.Wait()
			p.hangUp()
			time.Sleep(srv.idleAge + time.Second)
			synctest.Wait()
		}
		in := len(f.in)
		reclaimed := reclaimedMasters(srv, r)
		close(f.release)
		synctest.Wait()
		if in != 1 || len(reclaimed) != 0 {
			t.Fatalf("%d calls in File.Close, reclaimed %v: want 1, none", in, reclaimed)
		}
	})
}

// TestReclaimKeepsAssociationWithOpenFile (CONC-R02 requirement 3): over
// UDP a master that goes silent leaves its file open until
// WithFileTimeout; an association with an open file keeps its place, so
// the File.Close that ends the file runs for an association that still
// holds it: with WithMaxAssociations(1), at most one goroutine is in
// File.Close however many masters come.
func TestReclaimKeepsAssociationWithOpenFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := hungCloseFile{release: make(chan struct{}), in: make(chan struct{}, 16)}
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(1), WithFileServer(hungCloseFiles{f}))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		const masters = 6
		for i := range masters {
			m := link.Address(1 + i)
			addr := udpAt(fmt.Sprintf("192.0.2.%d", 1+i), 20000)
			datagramPoll(t, pc, addr, m, 1)
			pc.send(t, addr, frameFrom(t, 10, m, openReq("a")))
			synctest.Wait()
			for len(pc.out) > 0 {
				<-pc.out
			}
			time.Sleep(srv.idleAge + time.Second)
			synctest.Wait()
		}
		datagramPoll(t, pc, udpAt("203.0.113.9", 1), 99, 1)
		synctest.Wait()
		in := len(f.in)
		reclaimed := reclaimedMasters(srv, r)
		close(f.release)
		synctest.Wait()
		if in > 1 || len(reclaimed) != 0 {
			t.Errorf("%d calls in File.Close, reclaimed %v: want at most 1, none", in, reclaimed)
		}
		_ = pc.Close()
	})
}
