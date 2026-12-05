// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
)

// Users with roles (IEEE 1815-2012 Table 7-12) and application-provisioned
// update keys.

var (
	viewerKey   = []byte("viewer-update-k1")
	operatorKey = []byte("operator-update1")
	engineerKey = bytes.Repeat([]byte{0xE1}, 32) // AES-256
	singleKey   = []byte("singleuser-key-1")
)

const (
	viewerUser   = 7
	operatorUser = 8
	engineerUser = 9
	singleUser   = 10
)

// roleUsers are a user of each kind the tests use.
func roleUsers() []User {
	return []User{
		{Number: viewerUser, Role: secauth.RoleViewer, UpdateKey: viewerKey},
		{Number: operatorUser, Role: secauth.RoleOperator, UpdateKey: operatorKey},
		{Number: engineerUser, Role: secauth.RoleEngineer, UpdateKey: engineerKey},
		{Number: singleUser, Role: secauth.RoleSingleUser, UpdateKey: singleKey},
	}
}

// changeKeysAs runs a session key change for user with update key uk (a
// key status request with sequence seq, the key change with seq+1) and
// returns the new control key and the outstation's answer.
func (m *master) changeKeysAs(seq uint8, user uint16, uk []byte, fill byte) ([]byte, app.Value) {
	m.t.Helper()
	st := m.keyStatus(seq, user)
	st.MACValue = nil
	msg, _ := app.AppendObjectValue(nil, app.G120V5, st)
	n := len(uk)
	control, monitoring := bytes.Repeat([]byte{fill}, n), bytes.Repeat([]byte{fill + 1}, n)
	plain, _ := secauth.KeyChangeData(control, monitoring, msg)
	wrapped, _ := secauth.KeyWrap(uk, plain)
	m.send(req(app.NextSeq(seq), app.FuncAuthRequest,
		app.FreeFormat(app.G120V6, app.AuthSessionKeyChange{KSQ: st.KSQ, User: user, WrappedKeys: wrapped})))
	return control, m.recvFunc(app.FuncAuthResponse).Headers[0].Objects[0].Value
}

// as sends the critical request f, answers its challenge as user with the
// control key, and returns what the outstation answers next: the
// response, or an authentication response with an error.
func (m *master) as(f *app.Fragment, user uint16, key []byte) *app.Fragment {
	m.t.Helper()
	chf, raw, critical := m.challenge(f)
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	mac, _ := secauth.MAC(ch.MAC, key, secauth.AuthData(raw, critical))
	m.send(req(chf.Control.Seq, app.FuncAuthRequest, app.FreeFormat(app.G120V2, app.AuthReply{CSQ: ch.CSQ, User: user, MAC: mac})))
	for {
		if g := m.recv(); g.Function == app.FuncResponse || g.Function == app.FuncAuthResponse {
			return g
		}
	}
}

// authorizationFailed fails unless f is error 7, AUTHORIZATION_FAILED, for
// user.
func authorizationFailed(t *testing.T, f *app.Fragment, user uint16) {
	t.Helper()
	if f.Function != app.FuncAuthResponse {
		t.Fatalf("answered with %s, want AUTHORIZATION_FAILED", f)
	}
	if e := authErr(t, f); e.Code != app.AuthErrAuthorizationFailed || e.User != user {
		t.Fatalf("error %+v, want AUTHORIZATION_FAILED for user %d", e, user)
	}
}

func operateReq(seq uint8) *app.Fragment { return req(seq, app.FuncDirectOperate, specCROB) }

// TestRoles_Controls: "Operate controls" is OPERATOR's and SINGLEUSER's,
// not VIEWER's or ENGINEER's (Table 7-12). A refused control is answered
// with error 7, counted as an authorization failure (Table 7-6), not
// carried out, and reported as EventRoleDecision; the users' session keys
// with one master are separate (7.5.4.2 of the 2011 draft).
func TestRoles_Controls(t *testing.T) {
	h := &countingHandler{}
	log := &eventLog{}
	m := newMaster(t, WithHandler(h), WithSecurityEvents(log.add),
		WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	viewer, _ := m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
	operator, _ := m.changeKeysAs(2, operatorUser, operatorKey, 0x20)
	engineer, _ := m.changeKeysAs(4, engineerUser, engineerKey, 0x30)
	single, _ := m.changeKeysAs(6, singleUser, singleKey, 0x40)

	authorizationFailed(t, m.as(operateReq(8), viewerUser, viewer), viewerUser)
	authorizationFailed(t, m.as(operateReq(9), engineerUser, engineer), engineerUser)
	if h.count() != 0 {
		t.Fatalf("%d controls carried out for VIEWER and ENGINEER", h.count())
	}
	if f := m.as(operateReq(10), operatorUser, operator); f.Function != app.FuncResponse || h.count() != 1 {
		t.Fatalf("OPERATOR: %s", f)
	}
	if f := m.as(operateReq(11), singleUser, single); f.Function != app.FuncResponse || h.count() != 2 {
		t.Fatalf("SINGLEUSER: %s", f)
	}
	if v := m.stat(12, secauth.StatAuthorizationFailures).Value; v != 2 {
		t.Fatalf("authorization failures %d, want 2", v)
	}
	m.srv.lane.Settle()
	refused := log.find(EventRoleDecision, false)
	if len(refused) != 2 || refused[0].User != viewerUser || refused[0].Role != secauth.RoleViewer || !refused[0].HasRole ||
		refused[0].Permissions != secauth.PermOperateControls || !errors.Is(refused[0].Err, ErrRoleRefused) ||
		refused[0].Request == 0 || refused[0].Connection == 0 || refused[0].Master != 1 || refused[0].Function != app.FuncDirectOperate {
		t.Fatalf("refusals %+v", refused)
	}
	allowed := log.find(EventRoleDecision, true)
	if len(allowed) != 2 || allowed[0].User != operatorUser || allowed[1].Role != secauth.RoleSingleUser {
		t.Fatalf("permitted %+v", allowed)
	}
	if e := log.find(EventKeyChange, true); len(e) != 4 || e[0].User != viewerUser {
		t.Fatalf("key changes %+v", e)
	}
	if e := log.find(EventAuthentication, true); len(e) != 4 || e[0].User != viewerUser {
		t.Fatalf("authentications %+v", e)
	}
}

// TestRoles_Classify: a request the outstation does not classify itself is
// refused for every role but SINGLEUSER, unless SecureAuth.Classify
// classifies it; Classify adds to what the outstation requires and cannot
// take it away; a Classify that panics refuses, SINGLEUSER too.
func TestRoles_Classify(t *testing.T) {
	var panics bool
	var seen []Request
	var mu sync.Mutex
	classify := func(r Request) (secauth.Permissions, bool) {
		mu.Lock()
		seen = append(seen, r)
		p := panics
		mu.Unlock()
		if p {
			panic("classify")
		}
		switch r.Function {
		case app.FuncDirectOperate:
			return 0, true // cannot take "Operate controls" away
		case app.FuncColdRestart:
			return secauth.PermChangeConfig, true
		default:
			return 0, false
		}
	}
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{Users: roleUsers(), Classify: classify,
		Thresholds: map[secauth.Statistic]uint16{secauth.StatErrorMessagesSent: 20}}))
	viewer, _ := m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
	operator, _ := m.changeKeysAs(2, operatorUser, operatorKey, 0x20)
	engineer, _ := m.changeKeysAs(4, engineerUser, engineerKey, 0x30)
	single, _ := m.changeKeysAs(6, singleUser, singleKey, 0x40)

	authorizationFailed(t, m.as(operateReq(8), viewerUser, viewer), viewerUser)
	// COLD_RESTART needs "Change config": ENGINEER has it, OPERATOR not.
	authorizationFailed(t, m.as(req(9, app.FuncColdRestart), operatorUser, operator), operatorUser)
	if f := m.as(req(10, app.FuncColdRestart), engineerUser, engineer); f.Function != app.FuncResponse {
		t.Fatalf("ENGINEER's COLD_RESTART: %s", f)
	}
	// STOP_APPLICATION is classified by nobody.
	authorizationFailed(t, m.as(req(11, app.FuncStopApplication), engineerUser, engineer), engineerUser)
	if f := m.as(req(12, app.FuncStopApplication), singleUser, single); f.Function != app.FuncResponse {
		t.Fatalf("SINGLEUSER's unclassified request: %s", f)
	}
	mu.Lock()
	panics = true
	mu.Unlock()
	authorizationFailed(t, m.as(operateReq(13), singleUser, single), singleUser)
	if h.count() != 0 {
		t.Fatalf("%d controls carried out", h.count())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || !seen[0].Authenticated || seen[0].User != viewerUser || !seen[0].HasRole ||
		seen[0].Role != secauth.RoleViewer || seen[0].Outstation != 10 {
		t.Fatalf("classified %+v", seen)
	}
}

// TestRoles_Files: OPEN_FILE needs "Transfer data files" R or W by its
// mode, DELETE_FILE D: SECAUD reads, does not write; ENGINEER deletes.
func TestRoles_Files(t *testing.T) {
	users := append(roleUsers(), User{Number: 11, Role: secauth.RoleSecAud, UpdateKey: viewerKey})
	m := newMaster(t, WithFileServer(&sink{}),
		WithSecureAuthentication(SecureAuth{Users: users}))
	auditor, _ := m.changeKeysAs(0, 11, viewerKey, 0x10)
	engineer, _ := m.changeKeysAs(2, engineerUser, engineerKey, 0x30)
	open := func(seq uint8, mode app.FileMode) *app.Fragment {
		return req(seq, app.FuncOpenFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/a", Mode: mode, MaxBlockSize: 64}))
	}
	if f := m.as(open(4, app.FileModeRead), 11, auditor); f.Function != app.FuncResponse {
		t.Fatalf("SECAUD read: %s", f)
	}
	authorizationFailed(t, m.as(open(5, app.FileModeWrite), 11, auditor), 11)
	authorizationFailed(t, m.as(req(6, app.FuncDeleteFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/a"})), 11, auditor), 11)
	if f := m.as(req(7, app.FuncDeleteFile, app.FreeFormat(app.G70V3, app.FileCommand{Name: "/a"})), engineerUser, engineer); f.Function != app.FuncResponse {
		t.Fatalf("ENGINEER delete: %s", f)
	}
}

// TestFixedPermissions: what the outstation requires by itself.
func TestFixedPermissions(t *testing.T) {
	cmd := func(m app.FileMode) app.Object { return app.Object{Value: app.FileCommand{Name: "/a", Mode: m}} }
	g70 := func(fc app.FunctionCode, objs ...app.Object) *app.Fragment {
		return &app.Fragment{Function: fc, Headers: []app.Header{{GV: app.G70V3, Objects: objs}}}
	}
	transport := app.Header{GV: app.G70V5, Objects: []app.Object{{Value: app.FileTransport{Handle: 1, Block: 0}}}}
	for _, c := range []struct {
		name string
		f    *app.Fragment
		want secauth.Permissions
		ok   bool
	}{
		{"select", req(0, app.FuncSelect, specCROB), secauth.PermOperateControls, true},
		{"operate", req(0, app.FuncOperate, specCROB), secauth.PermOperateControls, true},
		{"direct operate", req(0, app.FuncDirectOperate, specCROB), secauth.PermOperateControls, true},
		{"direct operate nr", req(0, app.FuncDirectOperateNoAck, specCROB), secauth.PermOperateControls, true},
		{"delete", g70(app.FuncDeleteFile, cmd(app.FileModeNull)), secauth.PermFileDelete, true},
		{"open read", g70(app.FuncOpenFile, cmd(app.FileModeRead)), secauth.PermFileRead, true},
		{"open write", g70(app.FuncOpenFile, cmd(app.FileModeWrite)), secauth.PermFileWrite, true},
		{"open append", g70(app.FuncOpenFile, cmd(app.FileModeAppend)), secauth.PermFileWrite, true},
		{"open read and write", g70(app.FuncOpenFile, cmd(app.FileModeRead), cmd(app.FileModeWrite)), secauth.PermFileRead | secauth.PermFileWrite, true},
		{"open null mode", g70(app.FuncOpenFile, cmd(app.FileModeNull)), 0, false},
		{"open other object", g70(app.FuncOpenFile, app.Object{Value: app.FileTransport{}}), 0, false},
		{"open no object", &app.Fragment{Function: app.FuncOpenFile}, 0, false},
		{"write g70v5", &app.Fragment{Function: app.FuncWrite, Headers: []app.Header{transport}}, secauth.PermFileWrite, true},
		{"write g70v5 and time", &app.Fragment{Function: app.FuncWrite, Headers: []app.Header{transport, {GV: app.G50V1}}}, 0, false},
		{"write nothing", &app.Fragment{Function: app.FuncWrite}, 0, false},
		{"read", req(0, app.FuncRead, app.ClassHeaders(0)...), 0, false},
		{"cold restart", req(0, app.FuncColdRestart), 0, false},
	} {
		if got, ok := fixedPermissions(c.f); got != c.want || ok != c.ok {
			t.Errorf("%s: %s %v, want %s %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

// TestRoles_UserWithoutRole: SecureAuth.User has no role: its requests are
// not checked against Table 7-12 and no role decision is reported, unless
// RequireRole refuses them; it is never SINGLEUSER.
func TestRoles_UserWithoutRole(t *testing.T) {
	for _, require := range []bool{false, true} {
		t.Run(fmt.Sprint("require=", require), func(t *testing.T) {
			h := &countingHandler{}
			log := &eventLog{}
			var seen Request
			m := newMaster(t, WithHandler(h), WithSecurityEvents(log.add),
				WithAuthorizer(func(_ context.Context, r Request) error { seen = r; return nil }),
				WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, UpdateKey: specUpdateKey}, RequireRole: require}))
			k := m.changeKeysWith(0, specUpdateKey, 0x10)
			f := m.as(operateReq(2), 1, k.control)
			if require {
				authorizationFailed(t, f, 1)
				m.srv.lane.Settle()
				if e := log.find(EventRoleDecision, false); len(e) != 1 || e[0].HasRole || !errors.Is(e[0].Err, ErrRoleRefused) {
					t.Fatalf("role decisions %+v", e)
				}
				return
			}
			if f.Function != app.FuncResponse || h.count() != 1 {
				t.Fatalf("user without a role: %s", f)
			}
			m.srv.lane.Settle()
			if len(log.find(EventRoleDecision, true))+len(log.find(EventRoleDecision, false)) != 0 {
				t.Fatal("role decision reported for a user without a role")
			}
			if !seen.Authenticated || seen.HasRole || seen.Role != 0 || seen.User != 1 {
				t.Fatalf("request %+v", seen)
			}
		})
	}
}

// TestRoles_AuthorizerIntersects: the Authorizer is asked after the role
// permitted a request, sees the role, and can only refuse further; it is
// not asked for what the role refused.
func TestRoles_AuthorizerIntersects(t *testing.T) {
	h := &countingHandler{}
	var asked []Request
	var mu sync.Mutex
	m := newMaster(t, WithHandler(h),
		WithAuthorizer(func(_ context.Context, r Request) error {
			mu.Lock()
			asked = append(asked, r)
			mu.Unlock()
			if r.Function == app.FuncDirectOperate && r.Headers[0].Objects[0].Index != 0 {
				return errors.New("only point 0")
			}
			return nil
		}),
		WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	viewer, _ := m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
	operator, _ := m.changeKeysAs(2, operatorUser, operatorKey, 0x20)
	authorizationFailed(t, m.as(operateReq(4), viewerUser, viewer), viewerUser)
	point1 := app.Indexed(app.G12V1, app.Object{Index: 1, Value: app.CROB{Op: app.OpLatchOn, Count: 1}})
	authorizationFailed(t, m.as(req(5, app.FuncDirectOperate, point1), operatorUser, operator), operatorUser)
	if f := m.as(operateReq(6), operatorUser, operator); f.Function != app.FuncResponse || h.count() != 1 {
		t.Fatalf("OPERATOR point 0: %s", f)
	}
	mu.Lock()
	defer mu.Unlock()
	var operates []Request
	for _, r := range asked {
		if r.Function == app.FuncDirectOperate {
			operates = append(operates, r)
		}
	}
	if len(operates) != 2 || operates[0].Role != secauth.RoleOperator || !operates[0].HasRole || operates[0].Outstation != 10 {
		t.Fatalf("asked %+v", operates)
	}
}
