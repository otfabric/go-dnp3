// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/server"
)

const (
	secretPassword = "pw-sentinel-0c7d19e4"
	secretKey      = uint32(0x0C7D19E4)
)

// keyedFiles is a file server whose AUTHENTICATE_FILE takes
// secretPassword and returns secretKey.
type keyedFiles struct{ files }

func (s *keyedFiles) Authenticate(_ context.Context, user, password string) (uint32, bool) {
	return secretKey, user == "operator" && password == secretPassword
}

// Open takes a write with secretKey.
func (s *keyedFiles) Open(ctx context.Context, req server.FileRequest) (server.File, app.FileStatus) {
	if req.AuthKey != secretKey {
		return nil, app.FilePermissionDenied
	}
	req.AuthKey = 0
	return s.files.Open(ctx, req)
}

// secretForms are the forms in which the secrets could show in a log.
func secretForms() []string {
	var le, be [4]byte
	binary.LittleEndian.PutUint32(le[:], secretKey)
	binary.BigEndian.PutUint32(be[:], secretKey)
	return []string{
		secretPassword, hex.EncodeToString([]byte(secretPassword)), base64.StdEncoding.EncodeToString([]byte(secretPassword)),
		strconv.FormatUint(uint64(secretKey), 10), strconv.FormatUint(uint64(secretKey), 16),
		hex.EncodeToString(le[:]), hex.EncodeToString(be[:]), fmt.Sprintf("%d", le[:]),
	}
}

// printf is a logger with the formatted methods only.
type printf struct{ w *syncBuffer }

func (p printf) put(format string, a ...any)    { _, _ = fmt.Fprintf(p.w, format+"\n", a...) }
func (p printf) Debugf(format string, a ...any) { p.put(format, a...) }
func (p printf) Infof(format string, a ...any)  { p.put(format, a...) }
func (p printf) Warnf(format string, a ...any)  { p.put(format, a...) }
func (p printf) Errorf(format string, a ...any) { p.put(format, a...) }
func (p printf) DebugEnabled() bool             { return true }

// TestFileSecretsNotLogged: with debug logging on both ends, the entries
// of a file authentication (the request with the password, the answer
// with the key), of a write and a delete with the key, and of their frames
// hold neither secret in any form, through a structured and a formatted
// logger.
func TestFileSecretsNotLogged(t *testing.T) {
	for _, structured := range []bool{true, false} {
		t.Run(fmt.Sprintf("structured=%t", structured), func(t *testing.T) {
			var out syncBuffer
			logger := func() dnp3.Logger {
				if structured {
					return dnp3.NewSlogLogger(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
				}
				return printf{&out}
			}
			fs := &keyedFiles{files{m: map[string][]byte{}}}
			srv, addr := outstation(t, server.WithFileServer(fs), server.WithLogger(logger()))
			c, err := Dial(testCtx(t), addr, WithAutoIntegrity(false), WithLogger(logger()))
			if err != nil {
				t.Fatal(err)
			}
			ctx := testCtx(t)
			key, err := c.AuthenticateFile(ctx, "operator", secretPassword)
			if err != nil || key != secretKey {
				t.Fatalf("authenticate: %d %v", key, err)
			}
			if _, err := c.WriteFile(ctx, "/f.bin", strings.NewReader("data"), 4, FileOptions{AuthKey: key}); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := c.DeleteFile(ctx, "/f.bin", FileOptions{AuthKey: key}); err != nil {
				t.Fatalf("delete: %v", err)
			}
			_ = c.Close()
			_ = srv.Close()
			log := out.String()
			for _, want := range []string{"request sent", "fragment received", "request received", "response sent", "frame sent", "frame received", "AUTHENTICATE_FILE"} {
				if !strings.Contains(log, want) {
					t.Errorf("no %q entry:\n%s", want, log)
				}
			}
			lower := strings.ToLower(log)
			for _, f := range secretForms() {
				if strings.Contains(lower, strings.ToLower(f)) {
					t.Errorf("log holds a secret (%q):\n%s", f, log)
				}
			}
		})
	}
}
