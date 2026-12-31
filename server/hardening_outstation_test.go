// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
)

// Tests of the outstation's request budgets and of the isolation of the
// application's file callbacks.

// hardeningServer serves a server with opts on a TCP listener.
func hardeningServer(t *testing.T, opts ...Option) (*Server, string) {
	t.Helper()
	srv, err := New(append([]Option{WithConfirmTimeout(300 * time.Millisecond)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, l.Addr().String()
}

// hardeningDial connects a scripted master with link address local.
func hardeningDial(t *testing.T, srv *Server, addr string, local link.Address) *master {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	m := &master{t: t, in: make(chan *app.Fragment, 64), srv: srv}
	m.ch = channel.New(conn, channel.Config{})
	m.sess = m.ch.AddSession(channel.SessionConfig{Local: local, Remote: 10, Master: true,
		OnFragment: func(b []byte, _ link.Address) {
			if f, err := app.Decode(b); err == nil {
				m.in <- f
			}
		}})
	m.ch.Start()
	t.Cleanup(func() { m.ch.Close(nil); <-m.ch.Done() })
	return m
}

// repeatHdr returns n copies of h.
func repeatHdr(h app.Header, n int) []app.Header {
	hs := make([]app.Header, n)
	for i := range hs {
		hs[i] = h
	}
	return hs
}

// blockingFiles serves files whose Read blocks until release is closed.
type blockingFiles struct{ entered, release chan struct{} }

func (s blockingFiles) Open(context.Context, FileRequest) (File, app.FileStatus) {
	return blockingFile(s), app.FileSuccess
}
func (blockingFiles) Delete(context.Context, string, uint32) app.FileStatus { return app.FileSuccess }
func (blockingFiles) Info(context.Context, string) (app.FileDescriptor, app.FileStatus) {
	return app.FileDescriptor{Type: app.FileTypeSimple, Size: 3}, app.FileSuccess
}

type blockingFile blockingFiles

func (f blockingFile) Read(b []byte) (int, error) {
	close(f.entered)
	<-f.release
	return copy(b, "abc"), io.EOF
}
func (blockingFile) Write(b []byte) (int, error) { return len(b), nil }
func (blockingFile) Size() uint32                { return 3 }
func (blockingFile) Close(bool) error            { return nil }

// TestHardeningFileReadOutsideDatabaseLock: the application's File.Read
// runs without the database locked, so that a slow or blocked read holds
// only its own master's association (LIMITATIONS.md, application code):
// the application's Database updates and another master's READ go on.
func TestHardeningFileReadOutsideDatabaseLock(t *testing.T) {
	fs := blockingFiles{entered: make(chan struct{}), release: make(chan struct{})}
	srv, addr := hardeningServer(t, WithMasters(1, 2), WithFileServer(fs))
	db := srv.Database()
	_ = db.AddCounter(0, PointConfig{Class: 1}, app.Counter{Value: 1, Flags: app.FlagOnline})
	m1 := hardeningDial(t, srv, addr, 1)
	m2 := hardeningDial(t, srv, addr, 2)
	released := false
	release := func() {
		if !released {
			released = true
			close(fs.release)
		}
	}
	t.Cleanup(release)

	m1.send(req(1, app.FuncOpenFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/f", Mode: app.FileModeRead, RequestID: 1})))
	st := fileStatus(t, m1.recvFunc(app.FuncResponse))
	if st.Status != app.FileSuccess {
		t.Fatalf("open: %v", st.Status)
	}
	m1.send(req(2, app.FuncRead, app.FreeFormat(app.G70V5, app.FileTransport{Handle: st.Handle, Block: 0}), app.AllObjects(app.G20V0)))
	select {
	case <-fs.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("File.Read not called")
	}

	updated := make(chan struct{})
	go func() {
		_ = db.UpdateCounter(0, app.Counter{Value: 2, Flags: app.FlagOnline})
		close(updated)
	}()
	select {
	case <-updated:
	case <-time.After(2 * time.Second):
		release()
		t.Fatal("Database.UpdateCounter waited for a blocked File.Read")
	}
	m2.send(req(1, app.FuncRead, app.AllObjects(app.G20V0)))
	f := m2.recvFunc(app.FuncResponse)
	if c, ok := f.Headers[0].Objects[0].Value.(app.Counter); !ok || c.Value != 2 {
		t.Fatalf("master 2's READ while master 1's File.Read blocks: %v", f)
	}

	// Once the read returns, its block comes before the counters, in the
	// order of the request's headers.
	release()
	f = m1.recvFunc(app.FuncResponse)
	if len(f.Headers) != 2 || f.Headers[0].GV != app.G70V5 || f.Headers[1].GV.Group() != 20 {
		t.Fatalf("file block and counters: %v", f)
	}
	if b := f.Headers[0].Objects[0].Value.(app.FileTransport); string(b.Data) != "abc" || !b.Last {
		t.Fatalf("block %+v", b)
	}
}

// TestHardeningFileReadsCharged: a READ of file blocks is charged with one
// object per block against the READ budget, as before the blocks were read
// outside the database lock: past the budget no block is read and the
// request gets IIN2.2.
func TestHardeningFileReadsCharged(t *testing.T) {
	var reads atomic.Int32
	fs := &panicFiles{read: func([]byte) (int, error) { reads.Add(1); return 0, io.EOF }}
	fs.size = func() uint32 { return 0 }
	m := newMaster(t, WithFileServer(fs))
	db := m.srv.Database()
	for i := uint32(2); i < 302; i++ {
		_ = db.AddBinaryInput(i, PointConfig{}, app.Binary{Flags: app.FlagOnline})
	}
	m.send(req(1, app.FuncOpenFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/f", Mode: app.FileModeRead, RequestID: 1})))
	st := fileStatus(t, m.recvFunc(app.FuncResponse))
	// 304 points: a budget of 2240 objects. Seven reads of the 302
	// binary inputs leave 126, too few for 150 blocks.
	block := app.FreeFormat(app.G70V5, app.FileTransport{Handle: st.Handle, Block: 0})
	for range 149 {
		block.Objects = append(block.Objects, block.Objects[0])
	}
	hs := append(repeatHdr(app.AllObjects(app.G1V0), 7), block)
	m.send(req(2, app.FuncRead, hs...))
	r := m.recvFunc(app.FuncResponse)
	if !r.IIN.Has(app.IINParameterError) {
		t.Fatalf("READ of 150 blocks past the budget: %v", r.IIN)
	}
	for _, h := range r.Headers {
		if h.GV.Group() == 70 {
			t.Fatalf("READ of 150 blocks past the budget answered with %v", h.GV)
		}
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("%d File.Read calls for a refused READ", n)
	}
	// One block is read and answered.
	m.send(req(3, app.FuncRead, app.FreeFormat(app.G70V5, app.FileTransport{Handle: st.Handle, Block: 0})))
	if r := m.recvFunc(app.FuncResponse); r.IIN.Has(app.IINParameterError) || len(r.Headers) != 1 || reads.Load() != 1 {
		t.Fatalf("READ of one block: %v, %d reads", r, reads.Load())
	}
}

// panicFiles is a FileServer whose callbacks run the functions set, and
// panic when open is nil and panicOpen is set.
type panicFiles struct {
	panicOpen bool
	read      func([]byte) (int, error)
	write     func([]byte) (int, error)
	size      func() uint32
	closed    atomic.Int32
}

func (s *panicFiles) Open(context.Context, FileRequest) (File, app.FileStatus) {
	if s.panicOpen {
		panic("Open")
	}
	return panicFile{s}, app.FileSuccess
}
func (*panicFiles) Delete(context.Context, string, uint32) app.FileStatus { return app.FileSuccess }
func (*panicFiles) Info(context.Context, string) (app.FileDescriptor, app.FileStatus) {
	return app.FileDescriptor{Type: app.FileTypeSimple}, app.FileSuccess
}

type panicFile struct{ s *panicFiles }

func (f panicFile) Read(b []byte) (int, error) {
	if f.s.read == nil {
		panic("Read")
	}
	return f.s.read(b)
}
func (f panicFile) Write(b []byte) (int, error) {
	if f.s.write == nil {
		panic("Write")
	}
	return f.s.write(b)
}
func (f panicFile) Size() uint32 {
	if f.s.size == nil {
		panic("Size")
	}
	return f.s.size()
}
func (f panicFile) Close(bool) error { f.s.closed.Add(1); return nil }

// openHandles returns the number of file handles in use.
func openHandles(s *Server) int {
	s.handles.mu.Lock()
	defer s.handles.mu.Unlock()
	return len(s.handles.open)
}

// TestHardeningFileCallbackPanics: a FileServer.Open, File.Size, File.Read
// or File.Write that does not return normally fails the operation in
// hand with FILE_FATAL (SECURITY.md, application code): the file's handle
// is released, the file closed, and the association is not left counted
// as inside the application's code (which keeps its place from a new
// master).
func TestHardeningFileCallbackPanics(t *testing.T) {
	check := func(t *testing.T, m *master) {
		t.Helper()
		a := m.srv.association(1)
		if n := openHandles(m.srv); n != 0 {
			t.Fatalf("%d handles left in use", n)
		}
		if n := onAssoc(t, a, func() int { return len(a.files) }); n != 0 {
			t.Fatalf("%d files left open", n)
		}
		if n := a.inApp.Load(); n != 0 {
			t.Fatalf("association counted %d times inside the application's code", n)
		}
	}
	open := func(m *master, seq uint8, mode app.FileMode) app.FileCommandStatus {
		m.send(req(seq, app.FuncOpenFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/f", Mode: mode, Size: 4, RequestID: 1})))
		return fileStatus(t, m.recvFunc(app.FuncResponse))
	}

	t.Run("Open", func(t *testing.T) {
		m := newMaster(t, WithFileServer(&panicFiles{panicOpen: true}))
		if st := open(m, 1, app.FileModeRead); st.Status != app.FileFatal {
			t.Fatalf("open: %v", st.Status)
		}
		check(t, m)
		m.send(req(2, app.FuncDeleteFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/f", RequestID: 2})))
		if st := fileStatus(t, m.recvFunc(app.FuncResponse)); st.Status != app.FileSuccess {
			t.Fatalf("delete after the failed open: %v", st.Status)
		}
	})
	t.Run("Size", func(t *testing.T) {
		fs := &panicFiles{}
		m := newMaster(t, WithFileServer(fs))
		if st := open(m, 1, app.FileModeRead); st.Status != app.FileFatal {
			t.Fatalf("open: %v", st.Status)
		}
		check(t, m)
		if fs.closed.Load() != 1 {
			t.Fatalf("file closed %d times", fs.closed.Load())
		}
	})
	t.Run("Read", func(t *testing.T) {
		fs := &panicFiles{size: func() uint32 { return 4 }}
		m := newMaster(t, WithFileServer(fs))
		st := open(m, 1, app.FileModeRead)
		if st.Status != app.FileSuccess {
			t.Fatalf("open: %v", st.Status)
		}
		m.send(req(2, app.FuncRead, app.FreeFormat(app.G70V5, app.FileTransport{Handle: st.Handle, Block: 0})))
		ts := transportStatus(t, m.recvFunc(app.FuncResponse))
		if ts.Status != app.FileFatal || ts.Text != "" {
			t.Fatalf("read: %+v", ts)
		}
		check(t, m)
	})
	t.Run("Write", func(t *testing.T) {
		fs := &panicFiles{}
		m := newMaster(t, WithFileServer(fs))
		st := open(m, 1, app.FileModeWrite)
		if st.Status != app.FileSuccess {
			t.Fatalf("open: %v", st.Status)
		}
		m.send(req(2, app.FuncWrite, app.FreeFormat(app.G70V5, app.FileTransport{Handle: st.Handle, Block: 0, Data: []byte("abcd")})))
		ts := transportStatus(t, m.recvFunc(app.FuncResponse))
		if ts.Status != app.FileFatal || ts.Text != "" {
			t.Fatalf("write: %+v", ts)
		}
		check(t, m)
	})
}

// freezeDB adds, to the counter 0 of newMaster, counters 1..n-1 with
// value 7 and frozen counters 0..n-1 with an event class.
func freezeDB(t *testing.T, srv *Server, n uint32) {
	t.Helper()
	db := srv.Database()
	for i := range n {
		if i > 0 {
			if err := db.AddCounter(i, PointConfig{Class: 1}, app.Counter{Value: 7, Flags: app.FlagOnline}); err != nil {
				t.Fatal(err)
			}
		}
		if err := db.AddFrozenCounter(i, PointConfig{Class: 1}, app.Counter{Flags: app.FlagOnline}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestHardeningFreezeBudget: the points a freeze request names are charged
// against the budget of a READ, four complete reads of the database and
// 1024; a request beyond it is refused with IIN2.2 (IEEE 1815-2012 4.5.11,
// p. 85) before anything is frozen or scheduled. A FREEZE_AT_TIME is
// charged with the points of all its schedules.
func TestHardeningFreezeBudget(t *testing.T) {
	m := newMaster(t)
	// 4+9+10 points: a budget of 4*23+1024 = 1116 points, 10 counters.
	freezeDB(t, m.srv, 10)
	db := m.srv.Database()
	all := app.AllObjects(app.G20V0)
	frozen := func() uint32 {
		v, _ := db.Get(FrozenCounter, 1)
		return v.(app.Counter).Value
	}
	schedules := func() int {
		m.srv.mu.Lock()
		defer m.srv.mu.Unlock()
		return len(m.srv.freezes)
	}

	for _, fc := range []app.FunctionCode{app.FuncImmediateFreeze, app.FuncFreezeClear} {
		m.send(req(1, fc, repeatHdr(all, 112)...)) // 1120 points
		if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
			t.Fatalf("%v of 112 headers of every counter: %v", fc, f.IIN)
		}
		if v := frozen(); v != 0 {
			t.Fatalf("%v refused, but frozen counter is %d", fc, v)
		}
		if v, _ := db.Get(Counter, 1); v.(app.Counter).Value != 7 {
			t.Fatalf("%v refused, but counter is %v", fc, v)
		}
	}
	m.send(req(2, app.FuncImmediateFreeze, repeatHdr(all, 111)...)) // 1110 points
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) || frozen() != 7 {
		t.Fatalf("IMMED_FREEZE within the budget: %v, frozen %d", f.IIN, frozen())
	}

	// Two schedules of 60 headers each: each alone fits, together they
	// do not.
	sched := func(seq uint8, n int) *app.Fragment {
		at := app.Counted(app.G50V2, app.AbsoluteTime{Time: app.TimestampOf(time.Now().Add(time.Hour)), Interval: 1000})
		hs := append([]app.Header{at}, repeatHdr(all, n)...)
		hs = append(hs, at)
		hs = append(hs, repeatHdr(app.IndexRange(app.G20V0, 0, 9), n)...)
		return req(seq, app.FuncFreezeAtTime, hs...)
	}
	m.send(sched(3, 60))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) || schedules() != 0 {
		t.Fatalf("FREEZE_AT_TIME of 1200 points: %v, %d schedules", f.IIN, schedules())
	}
	m.send(sched(4, 50))
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) || schedules() != 2 {
		t.Fatalf("FREEZE_AT_TIME of 1000 points: %v, %d schedules", f.IIN, schedules())
	}
}

// TestHardeningAssignClassBudget: the points an ASSIGN_CLASS names are
// charged against the budget of a READ; a request beyond it is refused
// with IIN2.2 before any class changes.
func TestHardeningAssignClassBudget(t *testing.T) {
	m := newMaster(t)
	db := m.srv.Database()
	for i := uint32(1); i < 10; i++ {
		_ = db.AddAnalogInput(i, PointConfig{Class: 2}, app.Analog{Flags: app.FlagOnline})
	}
	// 13 points: a budget of 4*13+1024 = 1076 points; 10 analog inputs
	// per header.
	class := func() Class {
		db.mu.RLock()
		defer db.mu.RUnlock()
		return db.points[AnalogInput][5].cfg.Class
	}
	hs := append([]app.Header{app.AllObjects(app.G60V2)}, repeatHdr(app.AllObjects(app.G30V0), 108)...)
	m.send(req(1, app.FuncAssignClass, hs...))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) || class() != 2 {
		t.Fatalf("ASSIGN_CLASS of 1080 points: %v, class %d", f.IIN, class())
	}
	m.send(req(2, app.FuncAssignClass, hs[:108]...))
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) || class() != 1 {
		t.Fatalf("ASSIGN_CLASS of 1070 points: %v, class %d", f.IIN, class())
	}
}

// TestHardeningDialAndServeSilentStream: a stream on which no permitted
// master has spoken does not keep DialAndServe from connecting to its
// master (clause 13.2.3.1.3 gives the master's own connection priority,
// not any connection), with no, one and two WithMasters masters.
func TestHardeningDialAndServeSilentStream(t *testing.T) {
	for _, c := range []struct {
		name string
		opts []Option
	}{
		{"any master", nil},
		{"one master", []Option{WithMasters(5)}},
		{"two masters", []Option{WithMasters(5, 6)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, addr := hardeningServer(t, c.opts...)
			ml, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ml.Close() }()
			accepted := make(chan net.Conn, 4)
			go func() {
				for {
					c, err := ml.Accept()
					if err != nil {
						return
					}
					accepted <- c
				}
			}()
			silent, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = silent.Close() }()
			eventually(t, "the silent connection served", func() bool { return s.connections() == 1 })
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- s.DialAndServe(ctx, ml.Addr().String(), Redial{MinDelay: 20 * time.Millisecond, MaxDelay: 40 * time.Millisecond})
			}()
			select {
			case c := <-accepted:
				_ = c.Close()
			case <-time.After(3 * time.Second):
				t.Fatal("no connection to the master while a silent stream is open")
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("DialAndServe: %v", err)
			}
		})
	}
}

// TestHardeningAggressiveRefusedInWaitForReplyKeepsSelection: IEEE
// 1815-2012 Table 7-8 row 22 (p. 220), column E: in Wait for Reply an
// aggressive mode request that does not authenticate is discarded and the
// outstation stays in Wait for Reply. Discarded, it does not end the
// selection a SELECT made (Table 4-9): the OPERATE whose challenge waits
// is carried out when its reply comes.
func TestHardeningAggressiveRefusedInWaitForReplyKeepsSelection(t *testing.T) {
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}}))
	chf, raw, critical := m.challenge(req(1, app.FuncSelect, specCROB))
	m.reply(chf, raw, critical, testSessionKey)
	if f := m.recvFunc(app.FuncResponse); f.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusSuccess {
		t.Fatalf("SELECT: %v", f)
	}
	chf, raw, critical = m.challenge(req(2, app.FuncOperate, specCROB))
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	m.send(aggressiveReq(3, ch.CSQ+1, raw, []byte("another session key, 32 octets!"), specCROB))
	m.none(100 * time.Millisecond)
	m.reply(chf, raw, critical, testSessionKey)
	f := m.recvFunc(app.FuncResponse)
	if f.Control.Seq != 2 || f.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusSuccess || h.count() != 1 {
		t.Fatalf("OPERATE after a refused aggressive mode request: %v, %d executed", f, h.count())
	}
}
