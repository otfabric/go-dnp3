// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
)

// aggressiveAs builds an aggressive mode request of user with CSQ csq and
// its MAC over the last challenge last with key.
func aggressiveAs(seq uint8, fc app.FunctionCode, user uint16, csq uint32, last, key []byte) *app.Fragment {
	return withAggressiveMAC(req(seq, fc, app.Counted(app.G120V3, app.AuthAggressiveMode{CSQ: csq, User: user}), specCROB), last, key)
}

// replyAs answers the challenge of critical as user with key.
func (m *master) replyAs(f *app.Fragment, user uint16, key []byte) (app.AuthChallenge, []byte) {
	m.t.Helper()
	chf, raw, critical := m.challenge(f)
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	mac, _ := secauth.MAC(ch.MAC, key, secauth.AuthData(raw, critical))
	m.send(req(chf.Control.Seq, app.FuncAuthRequest, app.FreeFormat(app.G120V2, app.AuthReply{CSQ: ch.CSQ, User: user, MAC: mac})))
	return ch, raw
}

// TestRoles_Aggressive: an aggressive mode request is decided for the user
// it names; refused, a no-ack request or a broadcast is not answered but
// counted as an authorization failure.
func TestRoles_Aggressive(t *testing.T) {
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	a := m.srv.association(1)
	viewer, _ := m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
	operator, _ := m.changeKeysAs(2, operatorUser, operatorKey, 0x20)
	// A valid reply of the viewer: refused by its role, but authentic.
	ch, raw := m.replyAs(operateReq(4), viewerUser, viewer)
	authorizationFailed(t, m.recvFunc(app.FuncAuthResponse), viewerUser)
	m.send(aggressiveAs(5, app.FuncDirectOperate, viewerUser, ch.CSQ+1, raw, viewer))
	authorizationFailed(t, m.recvFunc(app.FuncAuthResponse), viewerUser)
	m.send(aggressiveAs(6, app.FuncDirectOperateNoAck, viewerUser, ch.CSQ+2, raw, viewer))
	waitStat(t, a, secauth.StatAuthorizationFailures, 3)
	m.sendBroadcast(aggressiveAs(7, app.FuncDirectOperateNoAck, viewerUser, ch.CSQ+3, raw, viewer))
	waitStat(t, a, secauth.StatAuthorizationFailures, 4)
	if h.count() != 0 {
		t.Fatalf("%d controls of the viewer carried out", h.count())
	}
	// The operator needs a valid reply of its own since its key change.
	m.send(aggressiveAs(8, app.FuncDirectOperate, operatorUser, ch.CSQ+4, raw, operator))
	if e := authErr(t, m.recvFunc(app.FuncAuthResponse)); e.Code != app.AuthErrAuthenticationFailed {
		t.Fatalf("operator without a valid reply: %+v", e)
	}
	ch, raw = m.replyAs(operateReq(9), operatorUser, operator)
	m.recvFunc(app.FuncResponse)
	m.send(aggressiveAs(10, app.FuncDirectOperate, operatorUser, ch.CSQ+1, raw, operator))
	if f := m.recvFunc(app.FuncResponse); f.Control.Seq != 10 || h.count() != 2 {
		t.Fatalf("operator in aggressive mode: %s, %d", f, h.count())
	}
}

// TestRoles_RefusedOperateEndsSelection: a refused OPERATE uses up the
// selection, as one the Authorizer refuses does.
func TestRoles_RefusedOperateEndsSelection(t *testing.T) {
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	viewer, _ := m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
	operator, _ := m.changeKeysAs(2, operatorUser, operatorKey, 0x20)
	if f := m.as(req(4, app.FuncSelect, specCROB), operatorUser, operator); f.Function != app.FuncResponse {
		t.Fatalf("SELECT: %s", f)
	}
	authorizationFailed(t, m.as(req(5, app.FuncOperate, specCROB), viewerUser, viewer), viewerUser)
	f := m.as(req(6, app.FuncOperate, specCROB), operatorUser, operator)
	if f.Function != app.FuncResponse || h.count() != 0 {
		t.Fatalf("OPERATE after the refused one: %s, %d", f, h.count())
	}
	if st := f.Headers[0].Objects[0].Value.(app.CROB).Status; st != app.StatusNoSelect {
		t.Fatalf("status %s, want NO_SELECT", st)
	}
}

// TestSetUser_ReplaceInvalidatesKeys: replacing a user's update key and
// role invalidates its session keys with the master at once (NOT_INIT); the
// old update key no longer changes them, the new one does, and the new
// role applies. The other users' keys stay.
func TestSetUser_ReplaceInvalidatesKeys(t *testing.T) {
	h := &countingHandler{}
	log := &eventLog{}
	m := newMaster(t, WithHandler(h), WithSecurityEvents(log.add), WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	viewer, _ := m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
	operator, _ := m.changeKeysAs(2, operatorUser, operatorKey, 0x20)
	if f := m.as(operateReq(4), operatorUser, operator); f.Function != app.FuncResponse {
		t.Fatalf("before: %s", f)
	}
	newKey := []byte("new-operator-key")
	if err := m.srv.SetUser(User{Number: operatorUser, Role: secauth.RoleViewer, UpdateKey: newKey}); err != nil {
		t.Fatal(err)
	}
	m.srv.lane.Settle()
	if e := log.find(EventUserSet, true); len(e) != 1 || e[0].User != operatorUser || e[0].Role != secauth.RoleViewer || !e[0].HasRole {
		t.Fatalf("user set %+v", e)
	}
	if st := m.keyStatus(5, operatorUser); st.Status != app.KeyStatusNotInit || st.KeyWrap != app.KeyWrapAES128 {
		t.Fatalf("key status after the replacement: %+v", st)
	}
	// The old session key no longer verifies a reply.
	if f := m.as(operateReq(6), operatorUser, operator); authErr(t, f).Code != app.AuthErrAuthenticationFailed {
		t.Fatalf("old session key: %s", f)
	}
	// The old update key no longer changes the keys.
	if _, v := m.changeKeysAs(7, operatorUser, operatorKey, 0x50); v.(app.AuthError).Code != app.AuthErrAuthenticationFailed {
		t.Fatalf("key change with the old update key: %+v", v)
	}
	k, v := m.changeKeysAs(9, operatorUser, newKey, 0x60)
	if st, ok := v.(app.AuthSessionKeyStatus); !ok || st.Status != app.KeyStatusOK {
		t.Fatalf("key change with the new update key: %+v", v)
	}
	// The new role is VIEWER.
	authorizationFailed(t, m.as(operateReq(11), operatorUser, k), operatorUser)
	// The viewer's keys were not touched.
	if st := m.keyStatus(12, viewerUser); st.Status != app.KeyStatusOK {
		t.Fatalf("viewer's key status: %+v", st)
	}
	authorizationFailed(t, m.as(operateReq(13), viewerUser, viewer), viewerUser)
	if h.count() != 1 {
		t.Fatalf("%d controls carried out", h.count())
	}
}

// TestRemoveUser: a removed user's keys are invalid at once (7.5.5.5 of
// the 2011 draft): its key status is AUTH_FAIL, its replies fail;
// RemoveUser of an unknown user reports false.
func TestRemoveUser(t *testing.T) {
	h := &countingHandler{}
	log := &eventLog{}
	m := newMaster(t, WithHandler(h), WithSecurityEvents(log.add), WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	operator, _ := m.changeKeysAs(0, operatorUser, operatorKey, 0x20)
	if !m.srv.RemoveUser(operatorUser) || m.srv.RemoveUser(operatorUser) || m.srv.RemoveUser(99) {
		t.Fatal("RemoveUser results")
	}
	m.srv.lane.Settle()
	if e := log.find(EventUserRemoved, true); len(e) != 1 || e[0].User != operatorUser || e[0].Role != secauth.RoleOperator || !e[0].HasRole {
		t.Fatalf("removed %+v", e)
	}
	if f := m.as(operateReq(2), operatorUser, operator); authErr(t, f).Code != app.AuthErrAuthenticationFailed || h.count() != 0 {
		t.Fatalf("removed user's reply: %s", f)
	}
	if st := m.keyStatus(3, operatorUser); st.Status != app.KeyStatusAuthFail {
		t.Fatalf("removed user's key status: %+v", st)
	}
	a := m.srv.association(1)
	if n := onAssoc(t, a, func() int { return len(a.keys) }); n != 0 {
		t.Fatalf("%d users' keys kept", n)
	}
	// Removing SecureAuth.User, which has no role, works too.
	srv, err := New(WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, UpdateKey: specUpdateKey}}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if !srv.RemoveUser(1) || srv.user(1) != nil {
		t.Fatal("SecureAuth.User not removed")
	}
}

// TestSetUser_StaleKeysForgotten: an association forgets the session keys
// of a replaced user when it next goes over its users, at a communication
// failure for example.
func TestSetUser_StaleKeysForgotten(t *testing.T) {
	m := newMaster(t, WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	m.changeKeysAs(0, operatorUser, operatorKey, 0x20)
	a := m.srv.association(1)
	if err := m.srv.SetUser(User{Number: operatorUser, Role: secauth.RoleOperator, UpdateKey: operatorKey}); err != nil {
		t.Fatal(err)
	}
	type keys struct {
		state   app.KeyStatus
		control []byte
	}
	got := onAssoc(t, a, func() keys {
		a.commFail()
		k := a.keys[operatorUser]
		return keys{k.state, k.control}
	})
	if got.state != 0 || got.control != nil {
		t.Fatalf("stale keys: %+v", got)
	}
}

// TestSetUser_Validation: user number 0, an update key of another length,
// a reserved or private role are refused; SINGLEUSER only when set. Without
// secure authentication SetUser fails and RemoveUser reports false.
func TestSetUser_Validation(t *testing.T) {
	srv, err := New(WithSecureAuthentication(SecureAuth{Users: roleUsers()[:1]}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	for _, u := range []User{
		{Number: 0, UpdateKey: viewerKey},
		{Number: 3, UpdateKey: viewerKey[:15]},
		{Number: 3},
		{Number: 3, Role: 7, UpdateKey: viewerKey},
		{Number: 3, Role: 32767, UpdateKey: viewerKey},
		{Number: 3, Role: 32769, UpdateKey: viewerKey},
		{Number: 3, Role: 65535, UpdateKey: viewerKey},
	} {
		err := srv.SetUser(u)
		if !errors.Is(err, dnp3.ErrInvalidOption) || (u.Role != 0) != errors.Is(err, secauth.ErrRoleNotSupported) {
			t.Errorf("%v: %v", u, err)
		}
	}
	if srv.user(3) != nil {
		t.Fatal("a refused user was provisioned")
	}
	key := bytes.Clone(singleKey)
	if err := srv.SetUser(User{Number: 3, Role: secauth.RoleSingleUser, UpdateKey: key}); err != nil {
		t.Fatal(err)
	}
	clear(key) // the key was copied
	if u := srv.user(3); u == nil || u.role != secauth.RoleSingleUser || !u.hasRole || !bytes.Equal(u.UpdateKey, singleKey) {
		t.Fatalf("user 3: %+v", u)
	}
	plain, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	if err := plain.SetUser(roleUsers()[0]); err == nil || plain.RemoveUser(7) {
		t.Fatal("users without secure authentication")
	}
}

// TestWithSecureAuthentication_Users: the users of SecureAuth.Users are
// checked and copied; User may then be left without keys.
func TestWithSecureAuthentication_Users(t *testing.T) {
	legacy := secauth.User{Number: 1, UpdateKey: specUpdateKey}
	for _, c := range []struct {
		name string
		sa   SecureAuth
		ok   bool
	}{
		{"users only", SecureAuth{Users: roleUsers()}, true},
		{"user and users", SecureAuth{User: legacy, Users: roleUsers()}, true},
		{"neither", SecureAuth{}, false},
		{"twice", SecureAuth{Users: append(roleUsers(), roleUsers()[0])}, false},
		{"same as User", SecureAuth{User: legacy, Users: []User{{Number: 1, UpdateKey: viewerKey}}}, false},
		{"User 0 is 1", SecureAuth{User: secauth.User{UpdateKey: specUpdateKey}, Users: []User{{Number: 1, UpdateKey: viewerKey}}}, false},
		{"invalid user", SecureAuth{Users: []User{{Number: 2, Role: 7, UpdateKey: viewerKey}}}, false},
		{"invalid User", SecureAuth{User: secauth.User{Number: 1, UpdateKey: []byte("short")}, Users: roleUsers()}, false},
		{"unsupported MAC", SecureAuth{User: secauth.User{MAC: 99}, Users: roleUsers()}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, err := New(WithSecureAuthentication(c.sa))
			if (err == nil) != c.ok {
				t.Fatalf("New: %v", err)
			}
			if err != nil {
				if !errors.Is(err, dnp3.ErrInvalidOption) {
					t.Fatalf("error %v", err)
				}
				return
			}
			t.Cleanup(func() { _ = srv.Close() })
			if hasKeys(c.sa.User) != (srv.user(1) != nil) {
				t.Fatal("SecureAuth.User")
			}
			if u := srv.user(viewerUser); u == nil || !u.hasRole || u.role != secauth.RoleViewer {
				t.Fatalf("viewer %+v", u)
			}
		})
	}
	// Each server has its own copy of the users' keys.
	users := roleUsers()
	users[0].UpdateKey = bytes.Clone(viewerKey)
	srv, err := New(WithSecureAuthentication(SecureAuth{Users: users}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	clear(users[0].UpdateKey)
	if !bytes.Equal(srv.user(viewerUser).UpdateKey, viewerKey) {
		t.Fatal("the caller's key is shared")
	}
}

// TestUser_Redacted: printing or logging a User shows no key.
func TestUser_Redacted(t *testing.T) {
	u := User{Number: 7, Role: secauth.RoleOperator, UpdateKey: viewerKey}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("user", "u", u)
	for _, s := range []string{u.String(), fmt.Sprintf("%v", u), fmt.Sprintf("%#v", u), buf.String()} {
		if strings.Contains(s, string(viewerKey)) || !strings.Contains(s, "OPERATOR") || !strings.Contains(s, "16") {
			t.Errorf("%q", s)
		}
	}
	if !strings.Contains(User{}.String(), "[none]") {
		t.Error(User{}.String())
	}
}

// TestCheckRole_UserGone: a request verified for a user that was removed
// before it is decided is refused.
func TestCheckRole_UserGone(t *testing.T) {
	log := &eventLog{}
	srv, err := New(WithMasters(1), WithSecurityEvents(log.add), WithSecureAuthentication(SecureAuth{Users: roleUsers()}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	a := srv.association(1)
	r := onAssoc(t, a, func() *response {
		return a.checkRole(req(1, app.FuncDirectOperateNoAck, specCROB), inbound{id: 1, auth: &authenticated{user: 42}}, false)
	})
	if r == nil || !r.none {
		t.Fatalf("response %+v", r)
	}
	srv.lane.Settle()
	if e := log.find(EventRoleDecision, false); len(e) != 1 || e[0].User != 42 || e[0].HasRole || !errors.Is(e[0].Err, ErrRoleRefused) {
		t.Fatalf("events %+v", e)
	}
}

// TestRoles_UnknownUserKeyChange: an invalid key change for a user the
// outstation does not have makes SecureAuth.User's keys invalid, as before
// there were other users, and no other user's.
func TestRoles_UnknownUserKeyChange(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		t.Run(fmt.Sprint("legacy=", legacy), func(t *testing.T) {
			sa := SecureAuth{Users: roleUsers()}
			if legacy {
				sa.User = secauth.User{Number: 1, UpdateKey: specUpdateKey}
			}
			m := newMaster(t, WithSecureAuthentication(sa))
			m.changeKeysAs(0, viewerUser, viewerKey, 0x10)
			if legacy {
				m.changeKeysWith(2, specUpdateKey, 0x20)
			}
			m.send(req(4, app.FuncAuthRequest, app.FreeFormat(app.G120V6, app.AuthSessionKeyChange{KSQ: 0, User: 99, WrappedKeys: make([]byte, 40)})))
			if e := authErr(t, m.recvFunc(app.FuncAuthResponse)); e.Code != app.AuthErrAuthenticationFailed || e.User != 99 {
				t.Fatalf("error %+v", e)
			}
			if legacy {
				if st := m.keyStatus(5, 1); st.Status != app.KeyStatusAuthFail {
					t.Fatalf("User's key status %+v", st)
				}
			}
			if st := m.keyStatus(6, viewerUser); st.Status != app.KeyStatusOK {
				t.Fatalf("viewer's key status %+v", st)
			}
			if st := m.keyStatus(7, 99); st.Status != app.KeyStatusAuthFail {
				t.Fatalf("unknown user %+v", st)
			}
		})
	}
}

// TestCheckRole_Defensive: a role the table has no permissions for, which
// SetUser never stores, refuses; a request that cannot be described is
// not shown to Classify and is decided on what the outstation requires.
func TestCheckRole_Defensive(t *testing.T) {
	var classified int
	srv, err := New(WithMasters(1), WithSecureAuthentication(SecureAuth{Users: roleUsers(),
		Classify: func(Request) (secauth.Permissions, bool) { classified++; return 0, true }}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.usersMu.Lock()
	srv.users[3] = &userEntry{User: secauth.User{Number: 3}, role: 7, hasRole: true, gen: 99}
	srv.usersMu.Unlock()
	a := srv.association(1)
	refused := func(user uint16, f *app.Fragment) bool {
		return onAssoc(t, a, func() *response {
			return a.checkRole(f, inbound{id: 1, auth: &authenticated{user: user}}, true)
		}) != nil
	}
	if !refused(3, req(1, app.FuncColdRestart)) {
		t.Fatal("reserved role granted")
	}
	bad := req(2, app.FuncWrite, app.Ranged(app.G30V1, 0, app.Binary{Value: true}))
	if _, err := bad.Encode(); err == nil {
		t.Skip("the mismatched header encodes")
	}
	before := classified
	if !refused(viewerUser, bad) || refused(singleUser, bad) || classified != before {
		t.Fatalf("undescribable request: classified %d times", classified-before)
	}
}
