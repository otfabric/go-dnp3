// SPDX-License-Identifier: MIT

package e2e

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/secauth"
	"github.com/otfabric/go-dnp3/server"
)

// Users with roles (IEEE 1815-2012 Table 7-12) between go-dnp3's master,
// acting for one user each, and its outstation.

var (
	viewerUpdateKey   = []byte("viewer-update-k1")
	operatorUpdateKey = []byte("operator-update1")
	engineerUpdateKey = bytes.Repeat([]byte{0xE1}, 32)
)

// roleServer starts an outstation with a viewer (7), an operator (8) and an
// engineer (9), and returns it with its address and its security events.
func roleServer(t *testing.T, r *relay, fs *memFS) (*server.Server, string, func() []server.SecurityEvent) {
	t.Helper()
	var mu sync.Mutex
	var events []server.SecurityEvent
	// Every master connects from the loopback address: one source.
	srv, err := server.New(server.WithMasters(7, 8, 9, 18), server.WithHandler(r), server.WithFileServer(fs), server.WithMaxConnectionsPerSource(15),
		server.WithSecurityEvents(func(e server.SecurityEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }),
		server.WithSecureAuthentication(server.SecureAuth{
			Users: []server.User{
				{Number: 7, Role: secauth.RoleViewer, UpdateKey: viewerUpdateKey},
				{Number: 8, Role: secauth.RoleOperator, UpdateKey: operatorUpdateKey},
				{Number: 9, Role: secauth.RoleEngineer, UpdateKey: engineerUpdateKey},
			},
			Thresholds: map[secauth.Statistic]uint16{secauth.StatErrorMessagesSent: 50},
			// The application's interpretation (Table 7-12 does not name
			// it): closing a file needs no permission beyond the one its
			// open needed.
			Classify: func(r server.Request) (secauth.Permissions, bool) {
				return 0, r.Function == app.FuncCloseFile
			},
		}))
	if err != nil {
		t.Fatal(err)
	}
	fullDatabase(srv.Database())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, l.Addr().String(), func() []server.SecurityEvent {
		mu.Lock()
		defer mu.Unlock()
		return append([]server.SecurityEvent(nil), events...)
	}
}

// dialAs connects a master acting for user with update key uk, from link
// address master: each master its own association. It does
// not clear IIN1.7 by itself: that WRITE is critical, and none of the
// users' roles is classified for it.
func dialAs(t *testing.T, addr string, master link.Address, user uint16, uk []byte) *client.Client {
	t.Helper()
	c, err := client.Dial(ctx(t), addr, client.WithAddresses(master, 10), client.WithResponseTimeout(2*time.Second),
		client.WithAutoIntegrity(false), client.WithStartup(client.Startup{}), client.WithAutoClearRestart(false),
		client.WithSecureAuthentication(secauth.User{Number: user, UpdateKey: uk}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func authorizationFailed(t *testing.T, err error) {
	t.Helper()
	var ae *dnp3.AuthError
	if !errors.As(err, &ae) || ae.Code != app.AuthErrAuthorizationFailed {
		t.Fatalf("error %v, want AUTHORIZATION_FAILED", err)
	}
}

func TestRoles(t *testing.T) {
	r := &relay{}
	fs := newMemFS()
	fs.files["/data"] = []byte("recorded")
	srv, addr, events := roleServer(t, r, fs)

	viewer := dialAs(t, addr, 7, 7, viewerUpdateKey)
	_, err := viewer.Operate(ctx(t), client.DirectOperate, client.CROB(2, app.OpLatchOn, 0, 0))
	authorizationFailed(t, err)
	if _, err := viewer.IntegrityPoll(ctx(t)); err != nil {
		t.Fatalf("viewer's poll (not critical): %v", err)
	}
	_, err = viewer.ReadFile(ctx(t), "/data", io.Discard, client.FileOptions{})
	authorizationFailed(t, err)

	operator := dialAs(t, addr, 8, 8, operatorUpdateKey)
	if st, err := operator.Operate(ctx(t), client.SelectBeforeOperate, client.CROB(2, app.OpLatchOn, 0, 0)); err != nil || st[0] != app.StatusSuccess {
		t.Fatalf("operator: %v %v", st, err)
	}
	engineer := dialAs(t, addr, 9, 9, engineerUpdateKey)
	var buf bytes.Buffer
	if _, err := engineer.ReadFile(ctx(t), "/data", &buf, client.FileOptions{}); err != nil || buf.String() != "recorded" {
		t.Fatalf("engineer's file read: %q %v", buf.String(), err)
	}
	_, err = engineer.Operate(ctx(t), client.DirectOperate, client.CROB(2, app.OpLatchOff, 0, 0))
	authorizationFailed(t, err)
	if _, op, _ := r.snapshot(); len(op) != 1 {
		t.Fatalf("%d operates executed, want 1", len(op))
	}

	// Replacing the operator's update key and role: the master that still
	// has the old update key can no longer change the session keys.
	newKey := []byte("new-operator-key")
	if err := srv.SetUser(server.User{Number: 8, Role: secauth.RoleViewer, UpdateKey: newKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := operator.Operate(ctx(t), client.DirectOperate, client.CROB(2, app.OpLatchOn, 0, 0)); !errors.Is(err, dnp3.ErrAuthentication) {
		t.Fatalf("operator with the replaced update key: %v", err)
	}
	replaced := dialAs(t, addr, 18, 8, newKey)
	_, err = replaced.Operate(ctx(t), client.DirectOperate, client.CROB(2, app.OpLatchOn, 0, 0))
	authorizationFailed(t, err) // now a viewer

	// Removing the viewer: its master is refused.
	if !srv.RemoveUser(7) {
		t.Fatal("RemoveUser")
	}
	if _, err := viewer.Operate(ctx(t), client.DirectOperate, client.CROB(2, app.OpLatchOn, 0, 0)); !errors.Is(err, dnp3.ErrAuthentication) {
		t.Fatalf("removed viewer: %v", err)
	}
	if _, op, _ := r.snapshot(); len(op) != 1 {
		t.Fatalf("%d operates executed, want 1", len(op))
	}

	var refused, permitted, set, removed int
	count := func() {
		refused, permitted, set, removed = 0, 0, 0, 0
		for _, e := range events() {
			switch {
			case e.Kind == server.EventRoleDecision && e.Err != nil:
				refused++
			case e.Kind == server.EventRoleDecision:
				permitted++
			case e.Kind == server.EventUserSet:
				set++
			case e.Kind == server.EventUserRemoved:
				removed++
			}
		}
	}
	// The events are delivered off the outstation's goroutines: wait for
	// those of the requests above.
	waitUntil(t, "the role events", func() bool {
		count()
		return refused >= 4 && permitted >= 2 && set >= 1 && removed >= 1
	})
	count()
	if refused < 4 || permitted < 2 || set != 1 || removed != 1 {
		t.Fatalf("events: %d refused, %d permitted, %d set, %d removed", refused, permitted, set, removed)
	}
}
