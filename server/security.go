// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
)

// Request describes a request the outstation is about to carry out, for
// an [Authorizer]. It is a description: changing it, its headers
// included, changes nothing the outstation does.
type Request struct {
	// Function is the request's function code.
	Function app.FunctionCode
	// Headers are the request's object headers, a copy: the points it
	// names and, for WRITE and the controls, the values it would write. In
	// aggressive mode the g120 objects of secure authentication are not
	// among them.
	Headers []app.Header
	// Seq is the request's application sequence number.
	Seq uint8
	// Broadcast is set for a request sent to a broadcast address: it is
	// not answered.
	Broadcast bool

	// Master is the source link address of the request's frames. It is
	// claimed by the peer, not authenticated: any station that reaches the
	// outstation can send it.
	Master link.Address
	// Remote is the network address of the connection, or nil (a serial
	// line, or a stream of ServeConn without one). It is an address, not
	// an authentication.
	Remote net.Addr
	// TLS is the state of the connection's TLS session, or nil without
	// TLS. The peer's certificate is verified cryptographically when
	// VerifiedChains is not empty, which tls.RequireAndVerifyClientCert
	// ensures; PeerCertificates alone are claimed.
	TLS *tls.ConnectionState
	// Authenticated is set when secure authentication verified this
	// request: a critical request whose challenge the master answered with
	// the right MAC, or an aggressive mode request with a valid MAC. User
	// is then the user number the MAC was verified for. Without it the
	// request was not challenged (a non-critical function code, or no
	// WithSecureAuthentication).
	Authenticated bool
	User          uint16
	// HasRole is set when User has a role on the outstation (SecureAuth.Users,
	// Server.SetUser); Role is then the role, as it is when the request is
	// decided. The role's permissions (IEEE 1815-2012 Table 7-12) were
	// checked before the Authorizer is asked: it can only refuse further.
	// A user without a role (SecureAuth.User) has HasRole false: it is not
	// SINGLEUSER.
	HasRole bool
	Role    secauth.Role
	// Outstation is the link address of the outstation that carries the
	// request out (WithAddress), whatever address the request was sent to.
	Outstation link.Address

	// Connection identifies the connection the request arrived on, as in
	// SecurityEvent; Number is the request's number in its association,
	// from 1.
	Connection uint64
	Number     uint64
}

// Authorizer decides whether the outstation carries out a request. It is
// asked for every request of a function code the outstation serves, after
// the checks of IEEE 1815-2012 (sequence, repetition, secure
// authentication) and before anything of it is carried out, whether the
// Handler, the FileServer or the outstation itself (READ, WRITE of time
// and indications, freezes, class assignment, unsolicited control, delay
// measurement) carries it out. A nil error allows; any other error
// refuses, and nothing of the request is carried out. See
// [WithAuthorizer].
type Authorizer func(ctx context.Context, req Request) error

// RefusalError is an error an [Authorizer] returns to answer a refused
// request with chosen IIN2 request error bits (app.IINNoFuncCodeSupport,
// app.IINObjectUnknown, app.IINParameterError) instead of the default
// answer. Other bits are ignored; none selects the default.
type RefusalError struct {
	IIN app.IIN
	// Err is the reason, for the application's logs and SecurityEvent; it
	// is not sent.
	Err error
}

// Error returns a description of the refusal.
func (e *RefusalError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("server: request refused with %s", e.IIN.String())
	}
	return fmt.Sprintf("server: request refused with %s: %v", e.IIN.String(), e.Err)
}

// Unwrap returns Err.
func (e *RefusalError) Unwrap() error { return e.Err }

// ErrDecisionEnded is the reason of a request whose Authorizer allowed it
// after the server was closed, or after the connection the request
// arrived on ended, or whose decision the server's Close ended: the
// request is not carried out.
var ErrDecisionEnded = errors.New("server: decision returned after the server closed or the connection ended")

// errAuthFailed is the reason of an EventAuthentication that failed.
var errAuthFailed = fmt.Errorf("%w: MAC does not verify", dnp3.ErrAuthentication)

// WithAuthorizer makes the outstation ask f before it carries out a
// request. It is a supplemental decision point: it runs after the checks
// IEEE 1815-2012 mandates, secure authentication among them, and can only
// refuse what they allow.
//
// It is called on a goroutine of its own, which the master's association
// waits for at most WithDecisionTimeout (since v1.24.0; before, it was
// called on the association's goroutine without a bound of the
// library's): while it runs, that master's requests, confirmations and
// unsolicited responses wait, and the other masters go on. Its ctx is
// canceled when the server closes, and its deadline is that bound. A
// call that has not returned by then refuses the request with an error
// matching dnp3.ErrDecisionTimedOut, and the master's further requests
// are refused the same way, without calling f, until it returns; its
// late decision is discarded and counted (Server.DecisionStats).
//
// A decision that does not let the request start: an error; a panic
// (logged as a callback that did not return normally); a call of
// runtime.Goexit (since v1.24.0 refused as a panic is, with
// dnp3.ErrCallbackExited; before, it left the request unanswered); no
// return within WithDecisionTimeout; and a nil error returned after
// Server.Close was called or after the connection the request arrived on
// ended ([ErrDecisionEnded]): these are the events that end a pending
// decision. f may call Server.Close: Close does not wait for the call it
// is made from, and counts it as abandoned. A request f allowed before
// Close is carried out.
//
// The refusal (IEEE 1815-2012 has no answer of its own for a refusal
// without secure authentication):
//   - a request that secure authentication verified is answered with an
//     authentication error, code 7 AUTHORIZATION_FAILED (A.45.7.2.2),
//     counted among the authorization failures (Table 7-6), within Max
//     Error Messages Sent as every error message is;
//   - otherwise SELECT, OPERATE and DIRECT_OPERATE are answered with
//     every control echoed with status NOT_AUTHORIZED (9, Table 11-7);
//   - any other function code with IIN2.0 (NO_FUNC_CODE_SUPPORT) and no
//     objects, or with the bits of a *[RefusalError];
//   - a broadcast and a function code that is not answered (the _NR
//     variants) are not answered.
//
// It is not asked for what the outstation answers to whoever asks:
// confirmations, secure authentication's own messages (g120), the link
// layer, a repeated request answered with the previous response (IEEE
// 1815-2012 Table 6-1), requests that do not decode (answered with IIN2
// bits), and function codes the outstation does not serve (IIN2.0). A
// decision grants one request: a SELECT and its OPERATE are asked each;
// a FREEZE_AT_TIME is asked once, when it is scheduled, not when it
// fires; ENABLE_UNSOLICITED is asked once, and the unsolicited responses
// it enabled are sent until DISABLE_UNSOLICITED or a restart. To end what
// a master was granted, call Server.CloseConnections or Server.Restart.
//
// A nil f leaves the outstation without an authorizer.
func WithAuthorizer(f Authorizer) Option {
	return func(o *options) error {
		o.authorizer = f
		return nil
	}
}

// authorize asks the Authorizer about req, and returns the response that
// refuses it, or nil when it is allowed.
func (a *association) authorize(req *app.Fragment, in inbound, broadcast bool) *response {
	r := a.describe(req, in, broadcast)
	ctx, cancel := a.srv.closeContext()
	defer cancel()
	var err error
	if r.Headers == nil && len(req.Headers) > 0 {
		err = fmt.Errorf("%w: request cannot be described", dnp3.ErrRefused)
	} else {
		ctx, cancelBound := context.WithTimeout(ctx, a.srv.authHook.Bound())
		defer cancelBound()
		var allowed error
		err = a.decide(a.srv.authHook, func() {
			allowed = logx.Do(a.log, "Authorizer", func() error { return a.srv.opts.authorizer(ctx, r) })
		})
		if err == nil {
			err = allowed
		}
	}
	if err == nil && (ctx.Err() != nil || a.srv.isClosed() || in.sess == nil || closing(in.sess.Channel())) {
		err = ErrDecisionEnded
	}
	a.observeReq(SecurityEvent{Kind: EventDecision, Function: req.Function, Err: err}, in)
	if err == nil {
		return nil
	}
	a.log.Info("request refused by the authorizer", "function", req.Function.String(), "error", err)
	if req.Function == app.FuncSelect || req.Function == app.FuncOperate {
		a.selection = nil // a SELECT replaces the selection, an OPERATE uses it up
	}
	switch {
	case errors.Is(err, ErrDecisionEnded) || broadcast || req.Function.NoAck():
		return &response{none: true}
	case in.auth != nil:
		a.count(secauth.StatAuthorizationFailures)
		a.authError(in.auth.seq, in.auth.csq, in.auth.user, app.AuthErrAuthorizationFailed)
		return &response{none: true}
	}
	if e, ok := errors.AsType[*RefusalError](err); ok && e.IIN&app.IINRequestErrors != 0 {
		return &response{iin: e.IIN & app.IINRequestErrors}
	}
	switch req.Function {
	case app.FuncSelect, app.FuncOperate, app.FuncDirectOperate:
		return a.refuseControls(req)
	default:
		return &response{iin: app.IINNoFuncCodeSupport}
	}
}

// describe returns the Request of req. Its Headers are nil when req does
// not encode again.
func (a *association) describe(req *app.Fragment, in inbound, broadcast bool) Request {
	r := Request{Function: req.Function, Seq: req.Control.Seq, Broadcast: broadcast, Master: a.master, Number: in.id,
		Outstation: a.srv.opts.address}
	if data, err := req.Encode(); err == nil {
		if cp, err := app.Decode(data); err == nil {
			r.Headers = cp.Headers
		}
	}
	if in.sess != nil {
		ch := in.sess.Channel()
		r.Remote, r.Connection = ch.Remote(), ch.ID()
		if tc, ok := ch.Stream().(*tls.Conn); ok {
			st := tc.ConnectionState()
			r.TLS = &st
		}
	}
	if in.auth != nil {
		r.Authenticated, r.User = true, in.auth.user
		if u := a.srv.user(in.auth.user); u != nil && u.hasRole {
			r.HasRole, r.Role = true, u.role
		}
	}
	return r
}

// refuseControls answers a refused control request: every control echoed
// with NOT_AUTHORIZED. A request that is not a valid control request is
// answered as it would be without the authorizer.
func (a *association) refuseControls(req *app.Fragment) *response {
	r := &response{iin: controlHeadersValid(req.Headers)}
	if r.iin == 0 && responseHeaderLen+headersLen(req.Headers) > a.srv.opts.maxTxFragment {
		r.iin |= app.IINParameterError
	}
	if r.iin != 0 {
		return r
	}
	echo := make([]app.Header, len(req.Headers))
	for i, hdr := range req.Headers {
		echo[i] = hdr
		echo[i].Objects = append([]app.Object(nil), hdr.Objects...)
		if hdr.GV == app.G12V3 {
			continue
		}
		for j := range echo[i].Objects {
			o := &echo[i].Objects[j]
			o.Value = withStatus(o.Value, app.StatusNotAuthorized)
		}
	}
	r.plans = []fragPlan{{headers: echo}}
	return r
}

// SecurityEventKind is the kind of a [SecurityEvent].
type SecurityEventKind uint8

// The kinds of security events.
const (
	// EventConnectionRefused: an accepted connection, or a stream of
	// ServeConn, was closed before it was served: its address is not among
	// WithMasterIPs, the server holds WithMaxConnections connections, or
	// its source holds its share of them (WithMaxConnectionsPerSource,
	// since v1.25.0). Err says which; Count says how many refusals of
	// that reason the event stands for.
	EventConnectionRefused SecurityEventKind = iota + 1
	// EventHandshakeFailed: the TLS handshake of an accepted connection
	// failed, and the connection was closed.
	EventHandshakeFailed
	// EventConnectionOpened: the server started serving a connection.
	EventConnectionOpened
	// EventConnectionClosed: a connection ended, after its stream was
	// closed; Err is why (nil for a close by the server).
	EventConnectionClosed
	// EventMasterRefused: a frame of a master link address was dropped
	// before an association was made for it: the address is not among
	// WithMasters, the server holds WithMaxAssociations associations and
	// none may give its place, or the frame's source holds its share of
	// them (WithMaxAssociationsPerSource, since v1.25.0). Err says which;
	// Count says how many refusals of that reason the event stands for.
	EventMasterRefused
	// EventAuthentication: secure authentication verified a critical
	// request (Err nil) or refused it (Err wraps dnp3.ErrAuthentication):
	// the reply to a challenge, or an aggressive mode request
	// (Aggressive). It is the MAC's verdict, before the request is
	// carried out.
	EventAuthentication
	// EventDecision: the Authorizer decided a request: Err nil allows,
	// any other refuses (ErrDecisionEnded for a decision returned too
	// late, an error that describes the panic for one that panicked). Reported after
	// the decision and before the request is carried out or refused: it
	// is not the answer, which is decided and written later.
	EventDecision
	// EventCallbackExited: application code called on the association's
	// goroutine ended it (runtime.Goexit); the request in hand (Request)
	// is not answered, and the association goes on. Err is
	// dnp3.ErrCallbackExited. Also reported as EventHandshakeFailed for
	// a tls.Config callback.
	EventCallbackExited
	// EventKeyChange: secure authentication's session key change of the
	// master succeeded (Err nil) or was refused (Err wraps
	// dnp3.ErrAuthentication); Request is the key change message, User
	// the user it names.
	EventKeyChange
	// EventRoleDecision: the role of the user secure authentication
	// verified a request for permitted it (Err nil) or not (Err wraps
	// ErrRoleRefused), IEEE 1815-2012 Table 7-12. User, Role, HasRole and
	// Permissions (what the request needs) say what was decided. Reported
	// after the decision and before the request is carried out, refused
	// or handed to the Authorizer; not reported for a user without a role
	// unless SecureAuth.RequireRole is set.
	EventRoleDecision
	// EventUserSet: Server.SetUser added or replaced a user (User, Role);
	// the session keys of a replaced user are invalid from then on.
	// Connection and Master are 0: it is reported on the caller's
	// goroutine.
	EventUserSet
	// EventUserRemoved: Server.RemoveUser removed a user (User, and its
	// Role when it had one); its keys are invalid from then on.
	// Connection and Master are 0.
	EventUserRemoved
	// EventAssociationReclaimed: the association of Master, which a
	// master's frame made, ended to give its place to a new master: every
	// place was taken, or the new master's source held its share and this
	// association was its own, and it had had no live connection of its
	// source for WithAssociationIdleAge. Its buffered events were dropped
	// (DroppedEvents) and its FREEZE_AT_TIME schedules ended. Connection
	// is 0. Since v1.25.0.
	EventAssociationReclaimed
)

// String returns the kind's name, for example "decision".
func (k SecurityEventKind) String() string {
	switch k {
	case EventConnectionRefused:
		return "connection-refused"
	case EventHandshakeFailed:
		return "handshake-failed"
	case EventConnectionOpened:
		return "connection-opened"
	case EventConnectionClosed:
		return "connection-closed"
	case EventMasterRefused:
		return "master-refused"
	case EventAuthentication:
		return "authentication"
	case EventDecision:
		return "decision"
	case EventCallbackExited:
		return "callback-exited"
	case EventKeyChange:
		return "key-change"
	case EventRoleDecision:
		return "role-decision"
	case EventUserSet:
		return "user-set"
	case EventUserRemoved:
		return "user-removed"
	case EventAssociationReclaimed:
		return "association-reclaimed"
	default:
		return fmt.Sprintf("SecurityEventKind(%d)", uint8(k))
	}
}

// SecurityEvent is a security-relevant fact the outstation detected. It
// names what happened at the stage the kind documents, no later one: a
// decision is not an answer sent, and an authentication is not a request
// carried out.
type SecurityEvent struct {
	Kind SecurityEventKind
	// Connection identifies the connection, from 1, unique within the
	// process for its lifetime; 0 before a connection is served (refused,
	// handshake) and when the association has none. It is a key to join
	// events, not a metric label.
	Connection uint64
	// Remote is the network address of the connection, or nil.
	Remote net.Addr
	// Master is the master's link address, claimed by the peer; 0 when
	// the event is not about a master.
	Master link.Address
	// Request is the number of the request in its association (from 1,
	// as Request.Number), 0 when the event is not about a request. Master
	// and Request together identify a request for the life of the server.
	Request uint64
	// Function is the request's function code, when Request is set.
	Function app.FunctionCode
	// Aggressive is set for an EventAuthentication of an aggressive mode
	// request.
	Aggressive bool
	// User is the secure authentication user number of an
	// EventAuthentication (the one the reply or aggressive mode request
	// names), EventKeyChange, EventRoleDecision, EventUserSet and
	// EventUserRemoved; 0 otherwise. Role and HasRole are the user's role
	// for EventRoleDecision, EventUserSet and EventUserRemoved, and
	// Permissions those of IEEE 1815-2012 Table 7-12 the request needs
	// for EventRoleDecision.
	User        uint16
	Role        secauth.Role
	HasRole     bool
	Permissions secauth.Permissions
	// Err is the reason of a refusal or failure, nil otherwise.
	Err error
	// Count is the number of refusals an EventConnectionRefused or
	// EventMasterRefused stands for, at least 1: while one waits to be
	// delivered, the next refusals of the same kind and reason are counted
	// into it, and it carries the latest one's Connection, Remote and
	// Master. 0 for the other kinds. Since v1.25.0.
	Count uint64
	// DroppedEvents is the number of buffered events an
	// EventAssociationReclaimed dropped; 0 for the other kinds. Since
	// v1.25.0.
	DroppedEvents uint64
}

// WithSecurityEvents makes the outstation report the security events of
// [SecurityEventKind] to f. They are delivered on a goroutine of the
// Server, one at a time and in the order they happened, save that a
// refusal counted into one that waits takes its place: never on a
// goroutine of the protocol (a channel's reader, an association, an accept
// loop, a timer), so f delays the events after it, not a master. Since
// v1.25.0 that goroutine is their own, not the one of the log entries and
// metrics calls, with a bound of its own: a logger or metrics that does
// not keep up neither delays the events nor has them dropped. At most a
// fixed number of events wait; one beyond is dropped and counted
// (Server.Observations, SecurityDropped). Refusals of the same kind and
// reason are counted into the one that waits (SecurityEvent.Count). Close
// waits for those that wait for at most WithCloseTimeout; those left are
// discarded and counted. A panic in f is logged and changes nothing the
// outstation does; the event is a copy.
func WithSecurityEvents(f func(SecurityEvent)) Option {
	return func(o *options) error {
		o.securityEvents = f
		return nil
	}
}

// observe reports e to WithSecurityEvents, on the lane of its own (sec).
func (s *Server) observe(e SecurityEvent) {
	f := s.opts.securityEvents
	if f == nil {
		return
	}
	if e.Kind == EventConnectionRefused || e.Kind == EventMasterRefused {
		s.observeBatched(f, e)
		return
	}
	s.sec.Add(func() { _ = logx.Run(s.log, "WithSecurityEvents", func() { f(e) }) })
}

// batchKey is the kind and reason of a refusal event.
type batchKey struct {
	kind   SecurityEventKind
	reason string
}

// batchedEvent is a refusal event that waits in the lane, with the number
// of refusals counted into it.
type batchedEvent struct {
	e     SecurityEvent
	count uint64
}

// observeBatched reports the refusal e: while an event of the same kind
// and reason waits in the lane, e is counted into it, so that refusals,
// however many, take one place of the lane per reason. A refusal the lane
// drops is counted as dropped there (Observations.SecurityDropped).
func (s *Server) observeBatched(f func(SecurityEvent), e SecurityEvent) {
	k := batchKey{kind: e.Kind}
	if e.Err != nil {
		k.reason = e.Err.Error()
	}
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	if b := s.batched[k]; b != nil {
		b.e = e
		b.count++
		return
	}
	b := &batchedEvent{e: e, count: 1}
	if s.sec.TryAdd(func() {
		s.batchMu.Lock()
		ev := b.e
		ev.Count = b.count
		delete(s.batched, k)
		s.batchMu.Unlock()
		_ = logx.Run(s.log, "WithSecurityEvents", func() { f(ev) })
	}) {
		s.batched[k] = b
	}
}

// discardBatched counts, once sec is closed, the refusals counted into
// the batched events it discarded: the lane counted one discard for each
// event, and the others are added. The batches are forgotten, so that a
// later refusal is not counted into one but discarded and counted by the
// lane.
func (s *Server) discardBatched() {
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	for k, b := range s.batched {
		s.sec.Discard(b.count - 1)
		delete(s.batched, k)
	}
}

// observe reports e with the association's master and current connection.
func (a *association) observe(e SecurityEvent) {
	if a.srv.opts.securityEvents == nil {
		return
	}
	e.Master = a.master
	if e.Connection == 0 {
		e.Connection, e.Remote = a.connID(), a.remote()
	}
	a.srv.observe(e)
}

// observeReq reports e about the request of in, on its connection.
func (a *association) observeReq(e SecurityEvent, in inbound) {
	if a.srv.opts.securityEvents == nil {
		return
	}
	e.Request = in.id
	if in.sess != nil {
		e.Connection, e.Remote = in.sess.Channel().ID(), in.sess.Channel().Remote()
	}
	a.observe(e)
}
