// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/secauth"
)

// User is a secure authentication user the application provisions on the
// outstation: its user number, its role (IEEE 1815-2012 Table 7-12) and its
// update key. The master that acts for the user is configured with the same
// number and update key (client.WithSecureAuthentication); the session keys
// are negotiated under the update key by the session key change, separately
// for each user and master, and are never the update key itself.
//
// Users are provisioned by the application, through SecureAuth.Users and
// [Server.SetUser], and removed with [Server.RemoveUser]. The remote update
// key change and user status change of IEEE 1815-2012 (g120v8, g120v10 to
// g120v15) are not implemented.
type User struct {
	// Number is the user number, 1..65 535: 1 is the default user, which a
	// master uses for requests it makes for several users (Table 7-11); 0
	// is reserved for an unknown user and refused.
	Number uint16
	// Role is the user's role. The zero Role is VIEWER. A reserved or
	// private role is refused (secauth.ErrRoleNotSupported); SINGLEUSER,
	// which has every permission, is only ever set here explicitly.
	Role secauth.Role
	// UpdateKey is the update key: 16 octets (AES-128 key wrap) or 32
	// octets (AES-256). It is copied.
	UpdateKey []byte
}

// String formats the user without its key.
func (u User) String() string {
	return fmt.Sprintf("{Number:%d Role:%s UpdateKey:%s}", u.Number, u.Role, redactKey(u.UpdateKey))
}

// GoString is String, for %#v.
func (u User) GoString() string { return "server.User" + u.String() }

// LogValue logs the user number, the role and the key's length, for
// log/slog.
func (u User) LogValue() slog.Value {
	return slog.GroupValue(slog.Int("number", int(u.Number)), slog.String("role", u.Role.String()),
		slog.String("update_key", redactKey(u.UpdateKey)))
}

func redactKey(k []byte) string {
	if len(k) == 0 {
		return "[none]"
	}
	return fmt.Sprintf("[REDACTED %d octets]", len(k))
}

// validate checks that u can be provisioned.
func (u User) validate() error {
	if u.Number == 0 {
		return invalidOption("user number 0 is reserved for an unknown user")
	}
	if len(u.UpdateKey) != 16 && len(u.UpdateKey) != 32 {
		return invalidOption("user %d: update key of %d octets, need 16 or 32", u.Number, len(u.UpdateKey))
	}
	if _, err := u.Role.Permissions(); err != nil {
		return fmt.Errorf("%w: user %d: %w", dnp3.ErrInvalidOption, u.Number, err)
	}
	return nil
}

// userEntry is a user of the outstation's table. Entries are not changed
// once in the table: SetUser puts a new one. gen tells the session keys of
// an association which credentials they were negotiated under.
type userEntry struct {
	secauth.User
	role    secauth.Role
	hasRole bool // false for SecureAuth.User, which has no role
	gen     uint64
}

// ErrRoleRefused is the reason of a request secure authentication
// verified that the user's role does not permit (IEEE 1815-2012 7.5.5.7 of
// the 2011 draft): the role lacks a permission the request needs, the
// request is not classified and the role is not SINGLEUSER, the user has no
// role and SecureAuth.RequireRole is set, or the user was removed. The
// master gets authentication error 7, AUTHORIZATION_FAILED.
var ErrRoleRefused = errors.New("server: the user's role does not permit the request")

// errNoSecureAuth is the error of SetUser and RemoveUser without secure
// authentication.
var errNoSecureAuth = errors.New("server: secure authentication is not configured")

// initUsers fills the user table from the options.
func (s *Server) initUsers() {
	sa := s.opts.auth
	if sa == nil {
		return
	}
	s.users = make(map[uint16]*userEntry, len(sa.Users)+1)
	if hasKeys(sa.User) {
		s.userGen++
		s.users[sa.User.Number] = &userEntry{User: sa.User, gen: s.userGen}
	}
	for _, u := range sa.Users {
		s.userGen++
		s.users[u.Number] = &userEntry{User: secauth.User{Number: u.Number, UpdateKey: u.UpdateKey, MAC: sa.User.MAC},
			role: u.Role, hasRole: true, gen: s.userGen}
	}
}

// user returns the user with number n, or nil.
func (s *Server) user(n uint16) *userEntry {
	s.usersMu.RLock()
	defer s.usersMu.RUnlock()
	return s.users[n]
}

// SetUser provisions u on the outstation: it adds the user, or replaces the
// user with the same number, its role and update key. It returns an error
// wrapping dnp3.ErrInvalidOption for a user number 0, an update key that is
// not 16 or 32 octets or a reserved or private role, and an error without
// WithSecureAuthentication.
//
// Replacing a user (SecureAuth.User included, which then gets a role)
// invalidates its session keys with every master: from when SetUser
// returns, no request is verified with the session keys negotiated under
// the previous update key, the key status of the user is NOT_INIT, and the
// master must change the session keys under the new update key. A request
// verified before is decided with the new role. Each association forgets
// the previous keys when it next handles a message of the user. Reported as
// EventUserSet. It may be called at any time, also from a Handler.
func (s *Server) SetUser(u User) error {
	if s.opts.auth == nil {
		return errNoSecureAuth
	}
	if err := u.validate(); err != nil {
		return err
	}
	e := &userEntry{User: secauth.User{Number: u.Number, UpdateKey: bytes.Clone(u.UpdateKey), MAC: s.opts.auth.User.MAC},
		role: u.Role, hasRole: true}
	s.usersMu.Lock()
	_, replaced := s.users[u.Number]
	s.userGen++
	e.gen = s.userGen
	s.users[u.Number] = e
	s.usersMu.Unlock()
	s.log.Info("secure authentication user set", "user", u.Number, "role", u.Role.String(), "replaced", replaced)
	s.observe(SecurityEvent{Kind: EventUserSet, User: u.Number, Role: u.Role, HasRole: true})
	return nil
}

// RemoveUser removes the user with number n, SecureAuth.User included, and
// reports whether there was one. As IEEE 1815-2012 requires when a user is
// deleted (7.5.5.5 of the 2011 draft), its keys become invalid at once:
// from when RemoveUser returns, no request is verified for the user, a
// session key status request for it is answered AUTH_FAIL and a session
// key change for it is refused. Each association forgets the user's session
// keys when it next handles a message of the user. Reported as
// EventUserRemoved. It returns false without WithSecureAuthentication.
func (s *Server) RemoveUser(n uint16) bool {
	if s.opts.auth == nil {
		return false
	}
	s.usersMu.Lock()
	e, ok := s.users[n]
	delete(s.users, n)
	s.usersMu.Unlock()
	if !ok {
		return false
	}
	s.log.Info("secure authentication user removed", "user", n)
	s.observe(SecurityEvent{Kind: EventUserRemoved, User: n, Role: e.role, HasRole: e.hasRole})
	return true
}

// PermissionClassifier returns the permissions of IEEE 1815-2012 Table
// 7-12 a request needs, and false when it does not classify the request.
// See SecureAuth.Classify.
type PermissionClassifier func(req Request) (secauth.Permissions, bool)

// fixedPermissions returns the permissions of Table 7-12 the outstation
// itself requires for req, and whether it requires any: those of the
// requests whose permission the table names without doubt, and which an
// application cannot classify away.
//   - "Operate controls": SELECT, OPERATE, DIRECT_OPERATE and
//     DIRECT_OPERATE_NR.
//   - "Transfer data files" R, W and D: OPEN_FILE by the mode of its file
//     commands (read, or write and append), DELETE_FILE, and a WRITE of
//     file transport objects (g70v5) only.
func fixedPermissions(req *app.Fragment) (secauth.Permissions, bool) {
	switch req.Function {
	case app.FuncSelect, app.FuncOperate, app.FuncDirectOperate, app.FuncDirectOperateNoAck:
		return secauth.PermOperateControls, true
	case app.FuncDeleteFile:
		return secauth.PermFileDelete, true
	case app.FuncOpenFile:
		var need secauth.Permissions
		for _, h := range req.Headers {
			for _, o := range h.Objects {
				c, ok := o.Value.(app.FileCommand)
				switch {
				case !ok:
					return 0, false
				case c.Mode == app.FileModeRead:
					need |= secauth.PermFileRead
				case c.Mode == app.FileModeWrite || c.Mode == app.FileModeAppend:
					need |= secauth.PermFileWrite
				default:
					return 0, false
				}
			}
		}
		return need, need != 0
	case app.FuncWrite:
		if len(req.Headers) == 0 {
			return 0, false
		}
		for _, h := range req.Headers {
			if h.GV != app.G70V5 {
				return 0, false
			}
		}
		return secauth.PermFileWrite, true
	default:
		return 0, false
	}
}

// checkRole applies the role of the user secure authentication verified
// req for (IEEE 1815-2012 Table 7-12), before the Authorizer is asked. It
// returns the response that refuses req, or nil when the role permits it or
// the user has no role. The user is looked up now: a role set since the
// verification applies.
func (a *association) checkRole(req *app.Fragment, in inbound, broadcast bool) *response {
	sa := a.srv.opts.auth
	n := in.auth.user
	u := a.srv.user(n)
	if u != nil && !u.hasRole && !sa.RequireRole {
		// No role: Table 7-12 is not applied, as before roles existed.
		return nil
	}
	ev := SecurityEvent{Kind: EventRoleDecision, Function: req.Function, User: n}
	var err error
	switch {
	case u == nil:
		err = fmt.Errorf("%w: user %d is not provisioned", ErrRoleRefused, n)
	case !u.hasRole:
		err = fmt.Errorf("%w: user %d has no role", ErrRoleRefused, n)
	default:
		ev.Role, ev.HasRole = u.role, true
		var classified bool
		ev.Permissions, classified, err = a.required(req, in, broadcast)
		has, perr := u.role.Permissions()
		switch {
		case err != nil:
		case perr != nil:
			err = fmt.Errorf("%w: %w", ErrRoleRefused, perr)
		case !classified && u.role != secauth.RoleSingleUser:
			err = fmt.Errorf("%w: role %s: the request is not classified", ErrRoleRefused, u.role)
		case !has.Has(ev.Permissions):
			err = fmt.Errorf("%w: role %s lacks %s", ErrRoleRefused, u.role, ev.Permissions&^has)
		}
	}
	ev.Err = err
	a.observeReq(ev, in)
	if err == nil {
		return nil
	}
	a.log.Info("request refused by the user's role", "function", req.Function.String(), "user", n, "error", err)
	if req.Function == app.FuncSelect || req.Function == app.FuncOperate {
		a.selection = nil // a SELECT replaces the selection, an OPERATE uses it up
	}
	// The user is authentic and not authorized (Table 7-6).
	a.count(secauth.StatAuthorizationFailures)
	if broadcast || req.Function.NoAck() {
		return &response{none: true}
	}
	a.authError(in.auth.seq, in.auth.csq, n, app.AuthErrAuthorizationFailed)
	return &response{none: true}
}

// required returns the permissions req needs: those fixedPermissions
// requires and those SecureAuth.Classify returns, and whether either
// classified it. A Classify that panics refuses (err).
func (a *association) required(req *app.Fragment, in inbound, broadcast bool) (secauth.Permissions, bool, error) {
	need, ok := fixedPermissions(req)
	classify := a.srv.opts.auth.Classify
	if classify == nil {
		return need, ok, nil
	}
	r := a.describe(req, in, broadcast)
	if r.Headers == nil && len(req.Headers) > 0 {
		return need, ok, nil // not described: the application cannot classify it
	}
	var more secauth.Permissions
	var classified bool
	var fail error
	err := a.decide(a.srv.classifyHook, func() {
		var m secauth.Permissions
		var c bool
		fail = logx.Run(a.log, "SecureAuth.Classify", func() { m, c = classify(r) })
		more, classified = m, c
	})
	if err == nil {
		err = fail
	}
	if err != nil {
		return need, false, fmt.Errorf("%w: %w", ErrRoleRefused, err)
	}
	if classified {
		need |= more
	}
	return need, ok || classified, nil
}
