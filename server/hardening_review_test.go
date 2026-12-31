// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
)

// wrongKey is a session key the outstation does not have: a MAC computed
// with it does not authenticate.
var wrongKey = []byte("another session key, 32 octets!")

// TestHardeningNoAggressiveModeInvalidInWaitForReply: IEEE 1815-2012 Table
// 7-8 row 23, p. 220, columns E and F: with aggressive mode disabled, an
// aggressive mode request that does not authenticate, received in Wait for
// Reply, is discarded without an error message and the outstation stays
// in Wait for Reply; only a valid one takes row 21. The reply to the
// challenge that comes after it executes the challenged request.
func TestHardeningNoAggressiveModeInvalidInWaitForReply(t *testing.T) {
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}, NoAggressiveMode: true}))
	chf, raw, critical := m.challenge(req(1, app.FuncDirectOperate, specCROB))
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	m.send(aggressiveReq(2, ch.CSQ+1, raw, wrongKey, specCROB))
	m.none(100 * time.Millisecond)
	m.reply(chf, raw, critical, testSessionKey)
	if f := m.recvFunc(app.FuncResponse); f.Control.Seq != 1 || h.count() != 1 {
		t.Fatalf("challenged request after an invalid aggressive mode request: %v, %d executed", f, h.count())
	}
}

// TestHardeningAggressiveRefusedInIdleKeepsSelection: IEEE 1815-2012 Table
// 7-8 row 22, p. 220, column A: in Security Idle an aggressive mode
// request that does not authenticate is discarded, answered with error
// <1>. Discarded, it is not the next request of Table 4-9 (p. 50): the
// selection of the SELECT before it stays, and its OPERATE executes.
func TestHardeningAggressiveRefusedInIdleKeepsSelection(t *testing.T) {
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}}))
	chf, raw, critical := m.challenge(req(1, app.FuncSelect, specCROB))
	m.reply(chf, raw, critical, testSessionKey)
	if f := m.recvFunc(app.FuncResponse); f.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusSuccess {
		t.Fatalf("SELECT: %v", f)
	}
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	m.send(aggressiveReq(3, ch.CSQ+1, raw, wrongKey, specCROB))
	if e := authErr(t, m.recvFunc(app.FuncAuthResponse)); e.Code != app.AuthErrAuthenticationFailed {
		t.Fatalf("invalid aggressive mode request in Security Idle: %+v", e)
	}
	chf, raw, critical = m.challenge(req(2, app.FuncOperate, specCROB))
	m.reply(chf, raw, critical, testSessionKey)
	f := m.recvFunc(app.FuncResponse)
	if f.Control.Seq != 2 || f.Headers[0].Objects[0].Value.(app.CROB).Status != app.StatusSuccess || h.count() != 1 {
		t.Fatalf("OPERATE after a refused aggressive mode request: %v, %d executed", f, h.count())
	}
}

// TestHardeningMaxAuthFailuresInWaitForReply: IEEE 1815-2012 Table 7-8
// row 12, p. 218, columns E and F: past Max Authentication Failures in
// Wait for Reply the outstation discards the pending critical ASDU and
// returns to Security Idle; the reply that comes after it executes
// nothing.
func TestHardeningMaxAuthFailuresInWaitForReply(t *testing.T) {
	h := &countingHandler{}
	m := newMaster(t, WithHandler(h), WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey},
		Thresholds: map[secauth.Statistic]uint16{secauth.StatAuthenticationFailures: 1}}))
	chf, raw, critical := m.challenge(req(1, app.FuncDirectOperate, specCROB))
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	m.send(aggressiveReq(2, ch.CSQ+1, raw, wrongKey, specCROB))
	m.send(aggressiveReq(3, ch.CSQ+1, raw, wrongKey, specCROB)) // 2 > 1
	m.none(100 * time.Millisecond)
	a := m.srv.association(1)
	if waiting := onAssoc(t, a, func() bool { return a.pendingAuth != nil }); waiting {
		t.Fatal("still in Wait for Reply past Max Authentication Failures")
	}
	m.reply(chf, raw, critical, testSessionKey)
	m.send(readIIN(4))
	if f := m.recv(); f.Function != app.FuncResponse || f.Control.Seq != 4 || h.count() != 0 {
		t.Fatalf("after the late reply: %v, %d executed", f, h.count())
	}
}

// TestHardeningFreezeCancelsAndSchedulesCharged: a FREEZE_AT_TIME is
// charged per schedule, each run freezing its own points, and its freezes
// at once together; cancellations freeze nothing and are not charged.
func TestHardeningFreezeCancelsAndSchedulesCharged(t *testing.T) {
	m := newMaster(t)
	// 4+9+10 points: a budget of 4*23+1024 = 1116 points, 10 counters.
	freezeDB(t, m.srv, 10)
	all, first := app.AllObjects(app.G20V0), app.IndexRange(app.G20V0, 0, 9)
	schedules := func() int {
		m.srv.mu.Lock()
		defer m.srv.mu.Unlock()
		return len(m.srv.freezes)
	}
	two := func(seq uint8, at app.AbsoluteTime, n int) *app.Fragment {
		g := app.Counted(app.G50V2, at)
		hs := append([]app.Header{g}, repeatHdr(all, n)...)
		hs = append(hs, g)
		hs = append(hs, repeatHdr(first, n)...)
		return req(seq, app.FuncFreezeAtTime, hs...)
	}
	later := app.AbsoluteTime{Time: app.TimestampOf(time.Now().Add(time.Hour)), Interval: 1000}
	m.send(two(1, later, 60)) // 600 points each
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) || schedules() != 2 {
		t.Fatalf("two schedules of 600 points: %v, %d schedules", f.IIN, schedules())
	}
	m.send(two(2, app.AbsoluteTime{Time: app.MaxTimestamp}, 60))
	if f := m.recvFunc(app.FuncResponse); f.IIN.Has(app.IINParameterError) || schedules() != 0 {
		t.Fatalf("cancelling them: %v, %d schedules", f.IIN, schedules())
	}
	m.send(req(3, app.FuncFreezeAtTime, append([]app.Header{app.Counted(app.G50V2, later)}, repeatHdr(all, 112)...)...))
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) || schedules() != 0 {
		t.Fatalf("a schedule of 1120 points: %v, %d schedules", f.IIN, schedules())
	}
	m.send(two(4, app.AbsoluteTime{}, 60)) // at once, 1200 points together
	if f := m.recvFunc(app.FuncResponse); !f.IIN.Has(app.IINParameterError) {
		t.Fatalf("freezes at once of 1200 points: %v", f.IIN)
	}
}

// TestHardeningAuthRequestIsNotAggressiveMode: an AUTHENTICATE_REQ whose
// first object is g120v3 is an authentication request, not an aggressive
// mode request: aggressive mode carries critical ASDUs (IEEE 1815-2012
// 7.5.3.3). It is answered as the authentication request it is, and counts
// no authentication failure.
func TestHardeningAuthRequestIsNotAggressiveMode(t *testing.T) {
	m := newMaster(t, WithSecureAuthentication(SecureAuth{User: secauth.User{Number: 1, Key: testSessionKey}}))
	chf, raw, critical := m.challenge(req(1, app.FuncSelect, specCROB))
	m.reply(chf, raw, critical, testSessionKey)
	m.recvFunc(app.FuncResponse)
	ch := chf.Headers[0].Objects[0].Value.(app.AuthChallenge)
	f := withAggressiveMAC(req(2, app.FuncAuthRequest,
		app.Counted(app.G120V3, app.AuthAggressiveMode{CSQ: ch.CSQ + 1, User: 1}),
		app.Counted(app.G120V4, app.AuthSessionKeyStatusRequest{User: 1})), raw, wrongKey)
	m.send(f)
	r := m.recvFunc(app.FuncAuthResponse)
	if _, ok := r.Headers[0].Objects[0].Value.(app.AuthSessionKeyStatus); !ok {
		t.Fatalf("AUTHENTICATE_REQ starting with g120v3: %v, want the session key status", r)
	}
}
