// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
	"github.com/otfabric/go-dnp3/server"
)

// IEEE 1815-2012 clause 5.1.1.1.2 Rule 2 step 1 (p. 102): with secure
// authentication the master sets the session keys before it clears
// IIN1.7. These tests place a restart report where the restart procedure
// would otherwise see IIN1.7 without the session key change it calls for.

// TestSpec5_1_1_1_2_Rule2_RestartDuringProcedure: a restart reported
// while a restart procedure runs, after its session key step and before
// its clear step, has its session key change before the WRITE that clears
// IIN1.7. The procedure began without a key change due; the report (IIN1.7
// newly set, clause 7.5.4.2) calls for one.
func TestSpec5_1_1_1_2_Rule2_RestartDuringProcedure(t *testing.T) {
	srv, addr := outstation(t, server.WithSecureAuthentication(server.SecureAuth{User: secauth.User{Number: 1, UpdateKey: testUpdateKey}}))
	sent := &sentRecorder{}
	c, err := New(addr, WithAutoIntegrity(false), WithStartup(Startup{}), WithTimeSync(TimeSyncNone),
		WithKeyChangeInterval(time.Hour), WithMetrics(sent),
		WithSecureAuthentication(secauth.User{Number: 1, UpdateKey: testUpdateKey}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var armed atomic.Bool
	c.proc.beforeClear = func() {
		if !armed.CompareAndSwap(true, false) {
			return
		}
		srv.Restart()
		// The response reports the restart: IIN1.7 newly set.
		res, err := c.Read(testCtx(t), app.AllObjects(app.G80V1))
		if err != nil || !res.IIN.Has(app.IINDeviceRestart) {
			t.Errorf("READ after the restart: %v %v", res, err)
		}
	}
	if err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	// The restart of the connection's start is answered first.
	eventually(t, "restart cleared", func() bool {
		res, err := c.Read(testCtx(t), app.AllObjects(app.G80V1))
		return err == nil && !res.IIN.Has(app.IINDeviceRestart)
	})
	c.settle()
	n := len(sent.fragments())
	armed.Store(true)
	c.enqueue(context.Background(), task{name: "restart", run: c.restartProcedure})
	eventually(t, "restart cleared after the second restart", func() bool {
		if armed.Load() {
			return false
		}
		res, err := c.Read(testCtx(t), app.AllObjects(app.G80V1))
		return err == nil && !res.IIN.Has(app.IINDeviceRestart)
	})
	c.settle()
	after := sent.fragments()[n:]
	status, change, write := -1, -1, -1
	for i, f := range after {
		switch {
		case f.Function == app.FuncWrite && write < 0:
			write = i
		case f.Function == app.FuncAuthRequest && len(f.Headers) > 0 && f.Headers[0].GV == app.G120V4 && status < 0:
			status = i
		case f.Function == app.FuncAuthRequest && len(f.Headers) > 0 && f.Headers[0].GV == app.G120V6 && change < 0:
			change = i
		}
	}
	if len(after) == 0 || after[0].Function != app.FuncRead || status < 0 || change < status || write < change {
		t.Fatalf("requests after the second restart %s: want READ, then g120v4 and g120v6 before the WRITE", fragList(after))
	}
}

// TestRestartReportedWithKeyChange: the report of a restart is recorded
// with the session key change it calls for, at once: while the key change
// is being decided, no reader sees IIN1.7 of the report without it.
func TestRestartReportedWithKeyChange(t *testing.T) {
	var c *Client
	var decided atomic.Bool
	log := infoFunc(func(msg string) {
		if !strings.Contains(msg, "changing the session keys") {
			return
		}
		decided.Store(true)
		c.proc.mu.Lock()
		iin, rekey := c.proc.iin, c.proc.rekey
		c.proc.mu.Unlock()
		if iin.Has(app.IINDeviceRestart) && !rekey {
			t.Error("IIN1.7 recorded before the session key change it calls for")
		}
	})
	c = authClient(t, secauth.User{Number: 1, UpdateKey: testUpdateKey}, WithLogger(log))
	// IIN1.7 newly set: after a response without it (the restart that the
	// channel's first responses report is the one the keys were changed
	// for at connect).
	c.onIIN(context.Background(), 0, c.rx.Add(1))
	c.onIIN(context.Background(), app.IINDeviceRestart, c.rx.Add(1))
	c.settle()
	if !decided.Load() {
		t.Fatal("no session key change decided for IIN1.7 newly set")
	}
	if restart, rekey, _ := c.proc.restartToClear(); !restart || !rekey {
		t.Fatalf("restart %t, key change %t: want both", restart, rekey)
	}
	if restart, rekey, _ := c.proc.restartToClear(); !restart || rekey {
		t.Fatalf("restart %t, key change %t taken twice", restart, rekey)
	}
}

// infoFunc is a dnp3.Logger that passes its Info lines to f.
type infoFunc func(msg string)

func (infoFunc) Debugf(string, ...any)              {}
func (f infoFunc) Infof(format string, args ...any) { f(fmt.Sprintf(format, args...)) }
func (infoFunc) Warnf(string, ...any)               {}
func (infoFunc) Errorf(string, ...any)              {}

var _ dnp3.Logger = infoFunc(nil)

// fragments returns the fragments sent so far.
func (r *sentRecorder) fragments() []*app.Fragment {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.frags)
}

// fragList names the function and first object of each fragment.
func fragList(fs []*app.Fragment) string {
	var b strings.Builder
	for i, f := range fs {
		if i > 0 {
			b.WriteString(" ")
		}
		b.WriteString(f.Function.String())
		if len(f.Headers) > 0 {
			b.WriteString("/" + f.Headers[0].GV.String())
		}
	}
	return b.String()
}

// TestClearRestartStepKeyChangeFails: when the session key change due
// before the clear step fails, the step ends with its error (the same as
// TestRestartProcedureKeyChangeFails for the procedure's first step).
func TestClearRestartStepKeyChangeFails(t *testing.T) {
	c := authClient(t, secauth.User{Number: 1, UpdateKey: testUpdateKey})
	c.proc.report(app.IINDeviceRestart, c.rx.Add(1), true, true, c.currentKey())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.clearRestartStep(ctx, "restart"); err == nil {
		t.Fatal("clear step without a connection succeeded")
	}
	if restart, rekey, _ := c.proc.restartToClear(); !restart || rekey {
		t.Fatalf("restart %t, key change %t: the key change is taken once", restart, rekey)
	}
}

// TestRestartKeyChangeKeysChangedSince: the session keys a restart calls
// for are not changed again when they were changed since it was reported:
// without a connection, a key change would fail.
func TestRestartKeyChangeKeysChangedSince(t *testing.T) {
	c := authClient(t, secauth.User{Number: 1, UpdateKey: testUpdateKey})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.restartKeyChange(ctx, []byte("the key of before")); err != nil {
		t.Fatalf("keys changed since the restart changed again: %v", err)
	}
	if err := c.restartKeyChange(ctx, c.currentKey()); err == nil {
		t.Fatal("key change without a connection succeeded")
	}
}
