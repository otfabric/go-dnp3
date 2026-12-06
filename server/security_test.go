// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
)

// spyHandler implements the Handler and every optional handler interface,
// and counts its calls; exit, when set, is called first (a panic or a
// runtime.Goexit).
type spyHandler struct {
	calls atomic.Int32
	exit  func()
}

func (h *spyHandler) call() {
	h.calls.Add(1)
	if h.exit != nil {
		h.exit()
	}
}

func (h *spyHandler) Select(context.Context, Command) app.CommandStatus {
	h.call()
	return app.StatusSuccess
}

func (h *spyHandler) Operate(context.Context, Command, OperateType) app.CommandStatus {
	h.call()
	return app.StatusSuccess
}

func (h *spyHandler) Restart(context.Context, bool) (time.Duration, error) {
	h.call()
	return time.Second, nil
}
func (h *spyHandler) SetTime(context.Context, time.Time) { h.call() }
func (h *spyHandler) Application(context.Context, app.FunctionCode, []app.Header) app.IIN {
	h.call()
	return 0
}

func (h *spyHandler) ActivateConfig(context.Context, []app.Header) (app.ActivateConfigStatus, app.IIN) {
	h.call()
	return app.ActivateConfigStatus{}, 0
}

func (h *spyHandler) WriteAttributeSet(context.Context, uint16, uint8, app.Attribute) error {
	h.call()
	return nil
}

func (h *spyHandler) WriteAttribute(context.Context, uint8, app.Attribute) error {
	h.call()
	return nil
}

func (h *spyHandler) WriteOctetString(context.Context, uint32, []byte) error {
	h.call()
	return nil
}

var (
	_ RestartHandler           = (*spyHandler)(nil)
	_ TimeHandler              = (*spyHandler)(nil)
	_ ApplicationHandler       = (*spyHandler)(nil)
	_ ActivateConfigHandler    = (*spyHandler)(nil)
	_ AttributeSetWriteHandler = (*spyHandler)(nil)
	_ WriteHandler             = (*spyHandler)(nil)
	_ FileAuthenticator        = (*spyFiles)(nil)
)

// spyFiles is a FileServer with a FileAuthenticator that counts its calls.
type spyFiles struct{ calls atomic.Int32 }

func (f *spyFiles) Open(context.Context, FileRequest) (File, app.FileStatus) {
	f.calls.Add(1)
	return nil, app.FileNotFound
}

func (f *spyFiles) Delete(context.Context, string, uint32) app.FileStatus {
	f.calls.Add(1)
	return app.FileNotFound
}

func (f *spyFiles) Info(context.Context, string) (app.FileDescriptor, app.FileStatus) {
	f.calls.Add(1)
	return app.FileDescriptor{}, app.FileNotFound
}

func (f *spyFiles) Authenticate(context.Context, string, string) (uint32, bool) {
	f.calls.Add(1)
	return 1, true
}

// sweepHeaders returns valid headers for a request of fc, or none.
func sweepHeaders(fc app.FunctionCode) []app.Header {
	crob := app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
	counters := app.AllObjects(app.G20V0)
	switch fc {
	case app.FuncRead:
		return []app.Header{app.AllObjects(app.G60V1)}
	case app.FuncWrite:
		return []app.Header{app.Counted(app.G50V1, app.AbsoluteTime{Time: app.TimestampOf(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC))})}
	case app.FuncSelect, app.FuncOperate, app.FuncDirectOperate, app.FuncDirectOperateNoAck:
		return []app.Header{crob}
	case app.FuncImmediateFreeze, app.FuncImmediateFreezeNoAck, app.FuncFreezeClear, app.FuncFreezeClearNoAck:
		return []app.Header{counters}
	case app.FuncFreezeAtTime, app.FuncFreezeAtTimeNoAck:
		return []app.Header{app.Counted(app.G50V2, app.AbsoluteTime{Time: app.Now(), Interval: 1000}), counters}
	case app.FuncEnableUnsolicited, app.FuncDisableUnsolicited:
		return []app.Header{app.AllObjects(app.G60V2), app.AllObjects(app.G60V3), app.AllObjects(app.G60V4)}
	case app.FuncAssignClass:
		return []app.Header{app.AllObjects(app.G60V4), app.AllObjects(app.G1V0)}
	case app.FuncOpenFile:
		return openReq("a").Headers
	case app.FuncDeleteFile:
		return deleteReq("a").Headers
	case app.FuncGetFileInfo:
		return []app.Header{app.FreeFormat(app.G70V7, app.FileDescriptor{Name: "a"})}
	case app.FuncAuthenticateFile:
		return []app.Header{app.FreeFormat(app.G70V2, app.FileAuthentication{UserName: "u", Password: "p"})}
	case app.FuncCloseFile, app.FuncAbortFile:
		return []app.Header{app.FreeFormat(app.G70V4, app.FileCommandStatus{Handle: 1, RequestID: 1})}
	default:
		return nil
	}
}

// TestAuthorizer_RefuseAllSweep sends a request of every function code to
// an outstation whose authorizer refuses everything: no handler, file
// server or library effect, controls echoed NOT_AUTHORIZED, other
// answered requests IIN2.0 with no object, and every served function code
// asked about.
func TestAuthorizer_RefuseAllSweep(t *testing.T) {
	h, fs := &spyHandler{}, &spyFiles{}
	var mu sync.Mutex
	asked := map[app.FunctionCode]int{}
	m := newMaster(t, WithHandler(h), WithFileServer(fs),
		WithAuthorizer(func(_ context.Context, r Request) error {
			mu.Lock()
			asked[r.Function]++
			mu.Unlock()
			if r.Master != 1 || r.Remote == nil || r.Connection == 0 || r.Number == 0 || r.Authenticated || r.TLS != nil {
				t.Errorf("request description %+v", r)
			}
			return errors.New("refused by the test")
		}))
	seq := uint8(0)
	next := func() uint8 { seq = app.NextSeq(seq); return seq }
	for fc := range 256 {
		f := app.FunctionCode(fc)
		s := next()
		m.send(req(s, f, sweepHeaders(f)...))
		// A READ after every request, answered with its own sequence
		// number, orders the answers.
		sync := next()
		m.send(req(sync, app.FuncRead, app.AllObjects(app.G60V1)))
		for {
			r := m.recvFunc(app.FuncResponse)
			if r.Control.Seq == s && served(f) {
				switch f {
				case app.FuncSelect, app.FuncOperate, app.FuncDirectOperate:
					if st := r.Headers[0].Objects[0].Value.(app.CROB).Status; st != app.StatusNotAuthorized {
						t.Errorf("%s: status %s, want NOT_AUTHORIZED", f, st)
					}
				default:
					if r.IIN&app.IINNoFuncCodeSupport == 0 || len(r.Headers) != 0 {
						t.Errorf("%s: answered %s with %d headers", f, r.IIN, len(r.Headers))
					}
				}
			}
			if r.Control.Seq == sync {
				if len(r.Headers) != 0 {
					t.Fatalf("refused READ answered with data: %s", r)
				}
				break
			}
		}
	}
	if n := h.calls.Load() + fs.calls.Load(); n != 0 {
		t.Fatalf("%d handler or file server calls", n)
	}
	if d := time.Since(m.srv.Now()); d < -time.Minute || d > time.Minute {
		t.Fatalf("refused WRITE of the time set the clock: %v", m.srv.Now())
	}
	mu.Lock()
	defer mu.Unlock()
	for fc := range 256 {
		f := app.FunctionCode(fc)
		if served(f) && asked[f] == 0 && sweepHeaders(f) != nil {
			t.Errorf("%s not asked", f)
		}
		if !served(f) && asked[f] != 0 {
			t.Errorf("%s asked, not served", f)
		}
	}
	for _, f := range []app.FunctionCode{app.FuncColdRestart, app.FuncWarmRestart, app.FuncDelayMeasure,
		app.FuncRecordCurrentTime, app.FuncInitializeData, app.FuncSaveConfiguration} {
		if asked[f] == 0 {
			t.Errorf("%s not asked", f)
		}
	}
}

// TestAuthorizer_AllowsAndRefusalAnswers: an allowed request is carried
// out; a RefusalError selects the IIN; a refused SELECT leaves no
// selection.
func TestAuthorizer_AllowsAndRefusalAnswers(t *testing.T) {
	h := &spyHandler{}
	var mu sync.Mutex
	var refusal error
	set := func(err error) { mu.Lock(); refusal = err; mu.Unlock() }
	m := newMaster(t, WithHandler(h), WithAuthorizer(func(context.Context, Request) error {
		mu.Lock()
		defer mu.Unlock()
		return refusal
	}))
	crob := app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
	m.send(req(1, app.FuncDirectOperate, crob))
	if r := m.recvFunc(app.FuncResponse); r.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusSuccess || h.calls.Load() != 1 {
		t.Fatalf("allowed: %s, %d calls", r, h.calls.Load())
	}
	set(&RefusalError{IIN: app.IINParameterError | app.IINDeviceRestart, Err: errors.New("x")})
	m.send(req(2, app.FuncRead, app.AllObjects(app.G60V1)))
	if r := m.recvFunc(app.FuncResponse); r.IIN&app.IINRequestErrors != app.IINParameterError || len(r.Headers) != 0 {
		t.Fatalf("RefusalError: %s", r)
	}
	set(&RefusalError{})
	m.send(req(3, app.FuncSelect, crob))
	if r := m.recvFunc(app.FuncResponse); r.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusNotAuthorized {
		t.Fatalf("refused SELECT: %s", r)
	}
	set(nil)
	m.send(req(4, app.FuncOperate, crob))
	if r := m.recvFunc(app.FuncResponse); r.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusNoSelect || h.calls.Load() != 1 {
		t.Fatalf("OPERATE after a refused SELECT: %s", r)
	}
	if e := (&RefusalError{IIN: app.IINParameterError}); e.Error() == "" || e.Unwrap() != nil {
		t.Fatal("RefusalError without Err")
	}
	if e := (&RefusalError{Err: dnp3.ErrRefused}); !errors.Is(e, dnp3.ErrRefused) || e.Error() == "" {
		t.Fatal("RefusalError does not wrap Err")
	}
}

// TestAuthorizer_DescriptionIsACopy: changing the Request changes nothing
// the outstation does.
func TestAuthorizer_DescriptionIsACopy(t *testing.T) {
	var got []Command
	var mu sync.Mutex
	h := HandlerFunc(func(_ context.Context, c Command, _ OperateType) app.CommandStatus {
		mu.Lock()
		got = append(got, c)
		mu.Unlock()
		return app.StatusSuccess
	})
	m := newMaster(t, WithHandler(h), WithAuthorizer(func(_ context.Context, r Request) error {
		r.Headers[0].Objects[0].Index = 7
		r.Headers[0].Objects[0].Value = app.CROB{Op: app.OpLatchOff, Count: 1}
		return nil
	}))
	m.send(req(1, app.FuncDirectOperate, app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})))
	m.recvFunc(app.FuncResponse)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Index != 0 || got[0].Value.(app.CROB).Op != app.OpLatchOn {
		t.Fatalf("executed %+v", got)
	}
}

// TestAuthorizer_FailuresRefuse: a panic refuses, and so does a
// runtime.Goexit in the authorizer (since v1.24.0: the Authorizer runs on
// a goroutine of its own, so the request is refused instead of left
// unanswered); neither ends the association or the connection.
func TestAuthorizer_FailuresRefuse(t *testing.T) {
	for name, exit := range map[string]func(){"panic": func() { panic("authorizer") }, "Goexit": runtime.Goexit} {
		t.Run(name, func(t *testing.T) {
			h := &spyHandler{}
			var events []SecurityEvent
			var mu sync.Mutex
			var fail atomic.Bool
			fail.Store(true)
			m := newMaster(t, WithHandler(h),
				WithSecurityEvents(func(e SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }),
				WithAuthorizer(func(context.Context, Request) error {
					if fail.Load() {
						exit()
					}
					return nil
				}))
			crob := app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
			m.send(req(1, app.FuncDirectOperate, crob))
			if r := m.recvFunc(app.FuncResponse); r.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusNotAuthorized {
				t.Fatalf("after a %s: %s", name, r)
			}
			fail.Store(false)
			m.send(req(2, app.FuncDirectOperate, crob))
			if r := m.recvFunc(app.FuncResponse); r.Control.Seq != 2 || r.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusSuccess {
				t.Fatalf("next request: %s", r)
			}
			if h.calls.Load() != 1 {
				t.Fatalf("%d handler calls, want 1", h.calls.Load())
			}
			m.srv.settle()
			mu.Lock()
			defer mu.Unlock()
			want := EventDecision
			found := false
			for _, e := range events {
				if e.Kind == want && e.Request == 1 && e.Err != nil && e.Master == 1 && e.Connection != 0 &&
					(name != "Goexit" || errors.Is(e.Err, dnp3.ErrCallbackExited)) {
					found = true
				}
			}
			if !found {
				t.Fatalf("no %s event for request 1: %+v", want, events)
			}
		})
	}
}

// TestHandlerGoexit: a Handler method or file server that calls
// runtime.Goexit leaves its request unanswered, and the association, its
// connection and the server go on; Close returns.
func TestHandlerGoexit(t *testing.T) {
	crob := app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
	cases := map[string]*app.Fragment{
		"Select":           req(1, app.FuncSelect, crob),
		"Operate":          req(1, app.FuncDirectOperate, crob),
		"Restart":          req(1, app.FuncColdRestart),
		"Application":      req(1, app.FuncSaveConfiguration),
		"ActivateConfig":   req(1, app.FuncActivateConfig),
		"SetTime":          req(1, app.FuncWrite, sweepHeaders(app.FuncWrite)...),
		"WriteOctetString": req(1, app.FuncWrite, app.Ranged(app.GV(110, 1), 0, app.OctetString{Data: []byte{1}})),
	}
	for name, f := range cases {
		for _, how := range []string{"panic", "Goexit"} {
			t.Run(name+"/"+how, func(t *testing.T) {
				h := &spyHandler{}
				var once atomic.Bool
				h.exit = func() {
					if once.CompareAndSwap(false, true) {
						if how == "panic" {
							panic(name)
						}
						runtime.Goexit()
					}
				}
				m := newMaster(t, WithHandler(h))
				if name == "WriteOctetString" {
					_ = m.srv.Database().AddOctetString(0, PointConfig{}, []byte{0})
				}
				m.send(f)
				m.none(150 * time.Millisecond)
				m.send(req(2, app.FuncRead, app.AllObjects(app.G60V1)))
				if r := m.recvFunc(app.FuncResponse); r.Control.Seq != 2 || len(r.Headers) == 0 {
					t.Fatalf("after the %s: %s", how, r)
				}
				if h.calls.Load() != 1 {
					t.Fatalf("%d handler calls", h.calls.Load())
				}
			})
		}
	}
}

// TestAuthorizer_LateAllowRefuses: a decision that allows after the
// server was closed, or after the connection of the request ended, does
// not let the request start.
func TestAuthorizer_LateAllowRefuses(t *testing.T) {
	for _, end := range []string{"close", "connection"} {
		t.Run(end, func(t *testing.T) {
			h := &spyHandler{}
			entered, release := make(chan struct{}), make(chan struct{})
			var events []SecurityEvent
			var mu sync.Mutex
			m := newMaster(t, WithHandler(h),
				WithSecurityEvents(func(e SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }),
				WithAuthorizer(func(ctx context.Context, _ Request) error {
					close(entered)
					<-release
					return nil // allows, too late
				}))
			m.send(req(1, app.FuncDirectOperate, app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})))
			<-entered
			closed := make(chan struct{})
			if end == "close" {
				go func() { _ = m.srv.Close(); close(closed) }()
				for !m.srv.isClosed() {
					time.Sleep(time.Millisecond)
				}
			} else {
				m.ch.Close(nil)
				// The outstation sees the end of the connection.
				for m.srv.connections() != 0 {
					time.Sleep(time.Millisecond)
				}
				close(closed)
			}
			close(release)
			<-closed
			_ = m.srv.Close()
			if h.calls.Load() != 0 {
				t.Fatal("request carried out after its decision ended")
			}
			mu.Lock()
			defer mu.Unlock()
			for _, e := range events {
				if e.Kind == EventDecision && !errors.Is(e.Err, ErrDecisionEnded) {
					t.Fatalf("decision event %+v", e)
				}
			}
		})
	}
}

// TestAuthorizer_BlockingHoldsOnlyItsMaster: while the authorizer of one
// master blocks, nothing of its request is carried out, and another
// master is served.
func TestAuthorizer_BlockingHoldsOnlyItsMaster(t *testing.T) {
	h := &spyHandler{}
	release := make(chan struct{})
	srv, err := New(WithMasters(1, 2), WithHandler(h), WithAuthorizer(func(_ context.Context, r Request) error {
		if r.Master == 1 {
			<-release
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	defer close(release)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	dial := func(addr link.Address) (*channel.Session, chan *app.Fragment) {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		in := make(chan *app.Fragment, 8)
		ch := channel.New(conn, channel.Config{})
		s := ch.AddSession(channel.SessionConfig{Local: addr, Remote: 10, Master: true, OnFragment: func(b []byte, _ link.Address) {
			if f, err := app.Decode(b); err == nil && f.Function == app.FuncResponse {
				in <- f
			}
		}})
		ch.Start()
		t.Cleanup(func() { ch.Close(nil) })
		return s, in
	}
	s1, _ := dial(1)
	s2, in2 := dial(2)
	b, _ := req(1, app.FuncDirectOperate, app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})).Encode()
	_ = s1.Send(context.Background(), b)
	b, _ = req(1, app.FuncRead, app.AllObjects(app.G60V1)).Encode()
	_ = s2.Send(context.Background(), b)
	select {
	case <-in2:
	case <-time.After(3 * time.Second):
		t.Fatal("the other master was not served")
	}
	if h.calls.Load() != 0 {
		t.Fatal("a request whose decision blocks was carried out")
	}
}

// TestAuthorizer_SecureAuthentication: a critical request that secure
// authentication verified and the authorizer refuses is answered with
// error 7, AUTHORIZATION_FAILED, and counted; the authorizer sees that the
// request was authenticated, and for which user.
func TestAuthorizer_SecureAuthentication(t *testing.T) {
	h := &spyHandler{}
	var seen []Request
	var mu sync.Mutex
	var events []SecurityEvent
	m := newMaster(t, WithHandler(h),
		WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}}),
		WithSecurityEvents(func(e SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }),
		WithAuthorizer(func(_ context.Context, r Request) error {
			mu.Lock()
			seen = append(seen, r)
			mu.Unlock()
			if r.Function == app.FuncDirectOperate {
				return errors.New("operator may not operate")
			}
			return nil
		}))
	critical, _ := req(1, app.FuncDirectOperate, app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})).Encode()
	m.sendRaw(critical)
	chf := m.recvFunc(app.FuncAuthResponse)
	raw, _ := chf.Encode()
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	mac, _ := secauth.MAC(ch.MAC, testSessionKey, secauth.AuthData(raw, critical))
	m.send(req(1, app.FuncAuthRequest, app.FreeFormat(app.G120V2, app.AuthReply{CSQ: ch.CSQ, User: 1, MAC: mac})))
	f := m.recvFunc(app.FuncAuthResponse)
	if ae, ok := f.Headers[0].Objects[0].Value.(app.AuthError); !ok || ae.Code != app.AuthErrAuthorizationFailed {
		t.Fatalf("refused authenticated request answered with %s", f)
	}
	if h.calls.Load() != 0 {
		t.Fatal("refused request carried out")
	}
	m.srv.settle()
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || !seen[0].Authenticated || seen[0].User != 1 {
		t.Fatalf("requests seen %+v", seen)
	}
	var auth, decided bool
	for _, e := range events {
		auth = auth || (e.Kind == EventAuthentication && e.Err == nil && e.Request == seen[0].Number)
		decided = decided || (e.Kind == EventDecision && e.Err != nil && e.Request == seen[0].Number)
	}
	if !auth || !decided {
		t.Fatalf("events %+v", events)
	}
}

// TestSecurityEvents_Connections: refused, opened and closed connections
// and refused masters are reported, keyed; a panicking observer changes
// nothing.
func TestSecurityEvents_Connections(t *testing.T) {
	var mu sync.Mutex
	var events []SecurityEvent
	srv, err := New(WithMasters(1), WithMaxConnections(1), WithSecurityEvents(func(e SecurityEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
		panic("observer")
	}))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	c1, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for srv.connections() != 1 {
		time.Sleep(time.Millisecond)
	}
	// A frame of master 5, not among WithMasters.
	ch := channel.New(c1, channel.Config{})
	s := ch.AddSession(channel.SessionConfig{Local: 5, Remote: 10, Master: true})
	ch.Start()
	b, _ := req(1, app.FuncRead, app.AllObjects(app.G60V1)).Encode()
	_ = s.Send(context.Background(), b)
	c2, err := net.Dial("tcp", l.Addr().String()) // beyond WithMaxConnections
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Read(make([]byte, 1))
	_ = c2.Close()
	// The refusal is reported after the connection was closed.
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		mu.Lock()
		n := 0
		for _, e := range events {
			if e.Kind == EventConnectionRefused || e.Kind == EventMasterRefused {
				n++
			}
		}
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
	}
	ch.Close(nil)
	for srv.connections() != 0 {
		time.Sleep(time.Millisecond)
	}
	_ = srv.Close()
	mu.Lock()
	defer mu.Unlock()
	kinds := map[SecurityEventKind]SecurityEvent{}
	for _, e := range events {
		kinds[e.Kind] = e
		if e.Kind.String() == "" {
			t.Fatal("kind without a name")
		}
	}
	opened := kinds[EventConnectionOpened]
	if opened.Connection == 0 || opened.Remote == nil {
		t.Fatalf("opened %+v", opened)
	}
	if e := kinds[EventMasterRefused]; e.Master != 5 || e.Connection != opened.Connection || !errors.Is(e.Err, dnp3.ErrRefused) {
		t.Fatalf("master refused %+v", e)
	}
	if e := kinds[EventConnectionRefused]; e.Connection != 0 || !errors.Is(e.Err, dnp3.ErrRefused) {
		t.Fatalf("connection refused %+v", e)
	}
	if e := kinds[EventConnectionClosed]; e.Connection != opened.Connection {
		t.Fatalf("closed %+v", e)
	}
	if SecurityEventKind(0).String() != "SecurityEventKind(0)" {
		t.Fatal("unknown kind")
	}
}

// TestDispatch_AllocationBudgetUnset pins the allocations of a READ of
// class 0 handled with no authorizer and no observer configured, and with
// both. Measured on go1.27.4 darwin/arm64.
func TestDispatch_AllocationBudgetUnset(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("allocation counts need a build without the race detector")
	}
	measure := func(opts ...Option) float64 {
		srv, err := New(append([]Option{WithMasters(1)}, opts...)...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		_ = srv.Database().AddBinaryInput(0, PointConfig{}, app.Binary{Value: true, Flags: app.FlagOnline})
		a := newAssociation(srv, 1)
		c1, c2 := net.Pipe()
		defer func() { _ = c2.Close() }()
		ch := channel.New(c1, channel.Config{ID: 1})
		defer ch.Close(nil)
		sess := ch.AddSession(channel.SessionConfig{Local: 10, Remote: 1})
		frag, _ := req(1, app.FuncRead, app.AllObjects(app.G60V1)).Encode()
		in := inbound{sess: sess, frag: frag, dest: 10, at: time.Now()}
		r, _ := app.Decode(frag)
		return testing.AllocsPerRun(200, func() {
			in.id = 0
			_ = a.dispatch(r, in, false)
		})
	}
	unset := measure()
	if unset > 9 {
		t.Fatalf("READ with nothing configured: %v allocations, budget 9", unset)
	}
	set := measure(WithAuthorizer(func(context.Context, Request) error { return nil }), WithSecurityEvents(func(SecurityEvent) {}))
	if set <= unset {
		t.Fatalf("authorizer and observer cost %v allocations, nothing configured %v: the measurement does not see them", set, unset)
	}
	t.Logf("allocations per READ: unset %v, authorizer and observer %v", unset, set)
}

// TestTLSCallbackGoexit: a tls.Config callback that ends the goroutine of
// an accepted connection's handshake closes it and gives back its place
// among WithMaxConnections.
func TestTLSCallbackGoexit(t *testing.T) {
	var calls atomic.Int32
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{selfSignedCert(t)},
		VerifyConnection: func(tls.ConnectionState) error {
			if calls.Add(1) == 1 {
				runtime.Goexit()
			}
			return nil
		}}
	var mu sync.Mutex
	var events []SecurityEvent
	srv, err := New(WithMaxConnections(1), WithSecurityEvents(func(e SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(tls.NewListener(l, cfg)) }()
	dial := func() net.Conn {
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err != nil {
			return nil
		}
		return c
	}
	if c := dial(); c != nil {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("connection whose handshake callback ended its goroutine not closed")
		}
		_ = c.Close()
	}
	c := dial()
	if c == nil {
		t.Fatal("second connection refused: the place was not given back")
	}
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(3 * time.Second)
	for srv.connections() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("second connection not served")
		}
		time.Sleep(time.Millisecond)
	}
	// The place is given back before the event is reported: wait for it.
	waitUntil(t, "the event of the failed handshake", func() bool {
		srv.settle()
		mu.Lock()
		defer mu.Unlock()
		return len(events) > 0
	})
	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[0].Kind != EventHandshakeFailed || !errors.Is(events[0].Err, dnp3.ErrCallbackExited) {
		t.Fatalf("events %+v", events)
	}
}

// TestGroupHandshakeGoexit: a handshake of a Group's connection whose
// callback ends the goroutine closes the connection and gives back its
// place.
func TestGroupHandshakeGoexit(t *testing.T) {
	g, _ := groupOf(t, 10, 11)
	if err := g.acquire(noSource); err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.serveAccepted(a, nil, noSource, func(net.Conn) error { runtime.Goexit(); return nil })
	}()
	<-done
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection not closed")
	}
	g.mu.Lock()
	n := g.conns
	g.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d places held, want 0", n)
	}
}

// TestAssociationWithoutConnection: an association without a connection
// reports none.
func TestAssociationWithoutConnection(t *testing.T) {
	srv, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	if a := newAssociation(srv, 1); a.connID() != 0 {
		t.Fatal("connection of an association without one")
	}
}

// eventLog collects security events.
type eventLog struct {
	mu     sync.Mutex
	events []SecurityEvent
}

func (l *eventLog) add(e SecurityEvent) { l.mu.Lock(); l.events = append(l.events, e); l.mu.Unlock() }

// find returns the events of kind k whose error is (ok) or is not (!ok)
// nil.
func (l *eventLog) find(k SecurityEventKind, ok bool) []SecurityEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []SecurityEvent
	for _, e := range l.events {
		if e.Kind == k && (e.Err == nil) == ok {
			out = append(out, e)
		}
	}
	return out
}

// TestSecurityEvents_Authentication: session key changes, challenge
// replies and aggressive mode requests are reported with their verdict,
// keyed by the connection, the master and the request.
func TestSecurityEvents_Authentication(t *testing.T) {
	t.Run("key change and challenge", func(t *testing.T) {
		log := &eventLog{}
		m := newMaster(t, WithHandler(&countingHandler{}), WithSecurityEvents(log.add),
			WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, UpdateKey: specUpdateKey}}))
		m.changeKeysWith(0, specUpdateKey, 0x10)
		chf, _, _ := m.challenge(req(2, app.FuncDirectOperate, specCROB))
		m.badReply(chf)
		m.recvFunc(app.FuncAuthResponse)
		m.changeKeysWith(4, []byte("fedcba9876543210"), 0x20)
		m.srv.settle()
		if e := log.find(EventKeyChange, true); len(e) != 1 || e[0].Master != 1 || e[0].Connection == 0 || e[0].Request == 0 {
			t.Fatalf("key change: %+v", e)
		}
		if e := log.find(EventKeyChange, false); len(e) != 1 || !errors.Is(e[0].Err, dnp3.ErrAuthentication) {
			t.Fatalf("refused key change: %+v", e)
		}
		if e := log.find(EventAuthentication, false); len(e) != 1 || e[0].Function != app.FuncDirectOperate || e[0].Aggressive {
			t.Fatalf("failed challenge reply: %+v", e)
		}
	})
	t.Run("aggressive mode", func(t *testing.T) {
		log := &eventLog{}
		crob := app.Indexed(app.G12V1, app.Object{Index: 0, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
		m := newMaster(t, WithHandler(&countingHandler{}), WithSecurityEvents(log.add),
			WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}}))
		last := challenged(t, m, 1, crob)
		ch, _ := app.Decode(last)
		csq := ch.Headers[0].Objects[0].Value.(app.AuthChallenge).CSQ
		m.send(aggressiveReq(2, csq+1, last, testSessionKey, crob))
		m.recvFunc(app.FuncResponse)
		m.send(aggressiveReq(3, csq+2, last, []byte("another session key, 32 octets."), crob))
		m.recvFunc(app.FuncAuthResponse)
		m.srv.settle()
		if e := log.find(EventAuthentication, true); len(e) != 2 || e[0].Aggressive || !e[1].Aggressive || e[1].Request <= e[0].Request {
			t.Fatalf("verified: %+v", e)
		}
		if e := log.find(EventAuthentication, false); len(e) != 1 || !e[0].Aggressive || !errors.Is(e[0].Err, dnp3.ErrAuthentication) {
			t.Fatalf("refused: %+v", e)
		}
	})
}

// TestSecurityEventKind_String: every kind has its name.
func TestSecurityEventKind_String(t *testing.T) {
	want := map[SecurityEventKind]string{
		EventConnectionRefused: "connection-refused", EventHandshakeFailed: "handshake-failed",
		EventConnectionOpened: "connection-opened", EventConnectionClosed: "connection-closed",
		EventMasterRefused: "master-refused", EventAuthentication: "authentication",
		EventDecision: "decision", EventCallbackExited: "callback-exited", EventKeyChange: "key-change",
		EventRoleDecision: "role-decision", EventUserSet: "user-set", EventUserRemoved: "user-removed",
		EventAssociationReclaimed: "association-reclaimed", EventAssociationReclaimed + 1: "SecurityEventKind(14)",
	}
	for k, s := range want {
		if k.String() != s {
			t.Errorf("%d: %q, want %q", uint8(k), k.String(), s)
		}
	}
}

// TestRefuseControls: a refused control request echoes every control with
// NOT_AUTHORIZED and leaves a pattern mask as it is; a request that is not
// a valid control request, or whose echo does not fit, is answered as
// without the authorizer.
func TestRefuseControls(t *testing.T) {
	srv, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	a := newAssociation(srv, 1)
	pcb := app.Counted(app.G12V2, app.CROB{Op: app.OpLatchOn, Count: 1})
	mask := app.Ranged(app.G12V3, 0, app.Binary{Value: true})
	r := a.refuseControls(req(1, app.FuncSelect, pcb, mask))
	if r.iin != 0 || len(r.plans) != 1 || len(r.plans[0].headers) != 2 {
		t.Fatalf("pattern: %+v", r)
	}
	if got := r.plans[0].headers[1].Objects[0].Value; got != (app.Binary{Value: true}) {
		t.Fatalf("pattern mask changed: %+v", got)
	}
	if r := a.refuseControls(req(1, app.FuncSelect, app.AllObjects(app.G60V1))); r.iin&app.IINObjectUnknown == 0 || r.plans != nil {
		t.Fatalf("not a control request: %+v", r)
	}
	srv.opts.maxTxFragment = 4
	crob := app.Counted(app.G12V1, app.CROB{Op: app.OpLatchOn, Count: 1})
	if r := a.refuseControls(req(1, app.FuncSelect, crob)); r.iin&app.IINParameterError == 0 || r.plans != nil {
		t.Fatalf("echo beyond the fragment size: %+v", r)
	}
}

// TestAuthorize_DescribesTLSAndRefusesUndescribable: the Request carries
// the TLS state of a TLS connection, and a request that cannot be
// described is refused without asking the authorizer.
func TestAuthorize_DescribesTLSAndRefusesUndescribable(t *testing.T) {
	var asked atomic.Int32
	var tlsSeen atomic.Bool
	srv, err := New(WithMasters(1), WithAuthorizer(func(_ context.Context, r Request) error {
		asked.Add(1)
		tlsSeen.Store(r.TLS != nil)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	a := newAssociation(srv, 1)
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	stream := tls.Server(c1, &tls.Config{MinVersion: tls.VersionTLS12})
	ch := channel.New(stream, channel.Config{ID: 7})
	defer ch.Close(nil)
	in := inbound{sess: ch.AddSession(channel.SessionConfig{Local: 10, Remote: 1}), dest: 10, at: time.Now(), id: 1}
	if r := a.authorize(req(1, app.FuncRead, app.AllObjects(app.G60V1)), in, false); r != nil {
		t.Fatalf("allowed request refused: %+v", r)
	}
	if !tlsSeen.Load() {
		t.Fatal("Request without the TLS state of a TLS connection")
	}
	bad := req(2, app.FuncRead, app.Ranged(app.G30V1, 0, app.Binary{Value: true}))
	if _, err := bad.Encode(); err == nil {
		t.Skip("the mismatched header encodes")
	}
	before := asked.Load()
	if r := a.authorize(bad, in, false); r == nil || r.iin&app.IINNoFuncCodeSupport == 0 {
		t.Fatalf("undescribable request: %+v", r)
	}
	if asked.Load() != before {
		t.Fatal("authorizer asked about a request it cannot be shown")
	}
}
