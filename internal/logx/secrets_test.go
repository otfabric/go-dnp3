// SPDX-License-Identifier: MIT

package logx

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// The secret sentinels: a password and a key that must never be logged.
const (
	sentinelPassword = "pw-sentinel-5ec2e7a1"
	sentinelKey      = uint32(0x5EC2E7A1)
)

// sentinelForms returns every form in which a sentinel could show in a log
// line: the password as text, hex and base64; the key in decimal, hex and
// as the hex of its wire octets (little endian) and of big endian.
func sentinelForms() []string {
	var le, be [4]byte
	binary.LittleEndian.PutUint32(le[:], sentinelKey)
	binary.BigEndian.PutUint32(be[:], sentinelKey)
	forms := []string{
		sentinelPassword,
		hex.EncodeToString([]byte(sentinelPassword)),
		base64.StdEncoding.EncodeToString([]byte(sentinelPassword)),
		strconv.FormatUint(uint64(sentinelKey), 10),
		strconv.FormatUint(uint64(sentinelKey), 16),
		hex.EncodeToString(le[:]),
		hex.EncodeToString(be[:]),
		fmt.Sprintf("%v", le[:]),
	}
	for _, f := range forms[1:] {
		forms = append(forms, strings.ToUpper(f))
	}
	return forms
}

// leaked returns the form of a sentinel that out holds, or "".
func leaked(out string) string {
	for _, f := range sentinelForms() {
		if strings.Contains(strings.ToLower(out), strings.ToLower(f)) {
			return f
		}
	}
	return ""
}

// assertNoSentinel fails when out holds a sentinel in any form.
func assertNoSentinel(t *testing.T, where, out string) {
	t.Helper()
	if f := leaked(out); f != "" {
		t.Errorf("%s: log holds a secret (%q):\n%s", where, f, out)
	}
}

// TestSentinelForms: every form of the sentinels is found.
func TestSentinelForms(t *testing.T) {
	var le [4]byte
	binary.LittleEndian.PutUint32(le[:], sentinelKey)
	for _, s := range []string{
		"x " + sentinelPassword, fmt.Sprintf("%x", sentinelPassword), fmt.Sprintf("%X", []byte(sentinelPassword)),
		base64.StdEncoding.EncodeToString([]byte(sentinelPassword)),
		fmt.Sprint(sentinelKey), fmt.Sprintf("%x", sentinelKey), fmt.Sprintf("%#X", sentinelKey),
		fmt.Sprintf("% x", le[:]) + " " + hex.EncodeToString(le[:]), fmt.Sprintf("%d", le[:]),
	} {
		if leaked(s) == "" {
			t.Errorf("not found: %q", s)
		}
	}
	if leaked("RESPONSE FIR FIN seq=0 headers=1") != "" {
		t.Error("found in a description")
	}
}

// secretFragments returns fragments that carry the sentinels: an
// AUTHENTICATE_FILE request and its answer, and an OPEN_FILE request with
// the key; and the link frames that carry their encodings.
func secretFragments(t *testing.T) ([]*app.Fragment, []*link.Frame) {
	t.Helper()
	ctl := app.Control{FIR: true, FIN: true}
	frags := []*app.Fragment{
		{Control: ctl, Function: app.FuncAuthenticateFile, Headers: []app.Header{app.FreeFormat(app.G70V2,
			app.FileAuthentication{UserName: "operator", Password: sentinelPassword})}},
		{Control: ctl, Function: app.FuncResponse, IIN: app.IINDeviceRestart, Headers: []app.Header{app.FreeFormat(app.G70V2,
			app.FileAuthentication{AuthKey: sentinelKey})}},
		{Control: ctl, Function: app.FuncOpenFile, Headers: []app.Header{app.FreeFormat(app.G70V3,
			app.FileCommand{Name: "/f.bin", AuthKey: sentinelKey, Mode: app.FileModeWrite})}},
	}
	var frames []*link.Frame
	for _, f := range frags {
		b, err := f.Encode()
		if err != nil {
			t.Fatal(err)
		}
		// The transport header and the fragment, as a session sends them.
		data := append([]byte{0xC0}, b...)
		frames = append(frames, &link.Frame{Dir: true, Function: link.PrimaryUnconfirmedUserData, Dest: 1, Src: 1024, Data: data})
		d, err := app.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		frags = append(frags, d)
	}
	return frags, frames
}

// formatted is a logger with the formatted methods only.
type formatted struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (f *formatted) put(format string, a ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fmt.Fprintf(&f.buf, format+"\n", a...)
}
func (f *formatted) Debugf(format string, a ...any) { f.put(format, a...) }
func (f *formatted) Infof(format string, a ...any)  { f.put(format, a...) }
func (f *formatted) Warnf(format string, a ...any)  { f.put(format, a...) }
func (f *formatted) Errorf(format string, a ...any) { f.put(format, a...) }
func (f *formatted) String() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.buf.String()
}

// fieldOnly is a FieldLogger that is no ContextLogger.
type fieldOnly struct{ dnp3.FieldLogger }

// lockedBuffer is a bytes.Buffer for a slog handler written from the
// lane's goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestNoSecretInLogs: what the library logs of a fragment or a frame
// (Fragment, Frame) holds none of the secrets they carry, at every level
// and through DebugContext and WarnContext, through the structured (FieldLogger,
// ContextLogger), the slog formatted and the formatted path, at once and
// through a lane. The description is the same as the value's String.
func TestNoSecretInLogs(t *testing.T) {
	frags, frames := secretFragments(t)
	var kv []any
	for i, f := range frags {
		if got := Fragment(f); got != f.String() {
			t.Errorf("Fragment %q, String %q", got, f.String())
		}
		kv = append(kv, fmt.Sprintf("fragment%d", i), Fragment(f))
	}
	for i, f := range frames {
		if got := Frame(f); got != f.String() {
			t.Errorf("Frame %q, String %q", got, f.String())
		}
		kv = append(kv, fmt.Sprintf("frame%d", i), Frame(f))
	}
	if Fragment(nil) != "<nil>" || Frame(nil) != "<nil>" {
		t.Error("nil description")
	}
	secondary := &link.Frame{Function: link.SecondaryAck, DFC: true, Dest: 1024, Src: 1}
	if got := Frame(secondary); got != secondary.String() {
		t.Errorf("Frame %q, String %q", got, secondary.String())
	}

	type kind struct {
		name string
		base dnp3.Logger
		out  func() string
	}
	kinds := func() []kind {
		f := &formatted{}
		var s, fo, sf lockedBuffer
		opts := &slog.HandlerOptions{Level: slog.LevelDebug}
		return []kind{
			{"formatted", f, f.String},
			{"slog", dnp3.NewSlogLogger(slog.NewTextHandler(&s, opts)), s.String},
			{"field logger without context", fieldOnly{dnp3.NewSlogFieldLogger(slog.NewJSONHandler(&fo, opts))}, fo.String},
			{"slog formatted", struct{ dnp3.Logger }{dnp3.NewSlogLogger(slog.NewTextHandler(&sf, opts))}, sf.String},
		}
	}
	ctx := context.Background()
	for _, lane := range []bool{false, true} {
		for _, k := range kinds() {
			t.Run(fmt.Sprintf("%s/lane=%t", k.name, lane), func(t *testing.T) {
				l := New(k.base, "test").With("remote", "127.0.0.1:20000")
				var q *Lane
				if lane {
					q = NewLane()
					l = l.On(q)
				}
				l.Debug("debug", kv...)
				l.Info("info", kv...)
				l.Warn("warn", kv...)
				l.Error("error", kv...)
				l.DebugContext(ctx, "debug context", kv...)
				l.WarnContext(ctx, "warn context", kv...)
				q.Settle()
				out := k.out()
				for _, msg := range []string{"debug", "info", "warn", "error", "debug context", "warn context"} {
					if !strings.Contains(out, msg) {
						t.Errorf("entry %q not logged:\n%s", msg, out)
					}
				}
				if !strings.Contains(out, "AUTHENTICATE_FILE") || !strings.Contains(out, "len=") {
					t.Errorf("descriptions not logged:\n%s", out)
				}
				assertNoSentinel(t, k.name, out)
			})
		}
	}
}
