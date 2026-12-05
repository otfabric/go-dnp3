// SPDX-License-Identifier: MIT

package server

import (
	"log/slog"
	"strconv"
	"strings"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
)

// TestUnencodableResponseLogsNoSecret: a response that does not encode is
// logged as an error with its description only: the password and key of
// the file objects it holds are not in the entry.
func TestUnencodableResponseLogsNoSecret(t *testing.T) {
	const password, key = "pw-sentinel-91b2c3d4", uint32(0x91B2C3D4)
	var logs syncBuffer
	srv, err := New(WithLogger(dnp3.NewSlogLogger(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	a := newAssociation(srv, 1)
	f := &app.Fragment{Control: app.Control{FIR: true, FIN: true}, Function: app.FuncResponse, Headers: []app.Header{
		app.FreeFormat(app.G70V2, app.FileAuthentication{UserName: "operator", Password: password, AuthKey: key}),
		{GV: app.G70V3, Qualifier: app.Qualifier(0x99), Objects: []app.Object{{Value: app.FileCommand{Name: "/f", AuthKey: key}}}},
	}}
	if data := a.send(f); data != nil {
		t.Fatal("an unencodable response was sent")
	}
	srv.lane.Settle()
	out := logs.String()
	if !strings.Contains(out, "response does not encode") || !strings.Contains(out, "RESPONSE FIR FIN seq=0 headers=2") {
		t.Fatalf("entry:\n%s", out)
	}
	for _, s := range []string{password, strconv.FormatUint(uint64(key), 10), strconv.FormatUint(uint64(key), 16)} {
		if strings.Contains(strings.ToLower(out), s) {
			t.Errorf("entry holds %q:\n%s", s, out)
		}
	}
}
