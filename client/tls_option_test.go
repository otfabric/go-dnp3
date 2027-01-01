// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/server"
)

// TestWithTLSDocumented pins what the documentation of WithTLS says: the
// handshake runs over the connection of the Dialer, the client uses a
// clone of the configuration, whose empty ServerName becomes the host of
// the address given to New, and a handshake that fails fails Connect with
// dnp3.ErrConnectFailed.
func TestWithTLSDocumented(t *testing.T) {
	cert := selfSigned(t)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	srv, err := server.New(server.WithTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.Database().AddBinaryInput(0, server.PointConfig{}, app.Binary{Value: true})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	go func() { _ = srv.Serve(l) }()
	defer func() { _ = srv.Close() }()

	// The address names the host of the certificate, "localhost"; the
	// dialer connects to the listener whatever it is given.
	var dials atomic.Int32
	dial := dialerFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, l.Addr().String())
	})
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	c, err := Dial(testCtx(t), "localhost:1", WithTLS(cfg), WithDialer(dial), WithAutoIntegrity(false))
	if err != nil {
		t.Fatalf("TLS with the ServerName of the address: %v", err)
	}
	defer func() { _ = c.Close() }()
	readOne(t, c)
	if n := dials.Load(); n != 1 {
		t.Fatalf("the Dialer was called %d times, want 1", n)
	}
	if cfg.ServerName != "" {
		t.Fatalf("the application's configuration was changed: ServerName %q", cfg.ServerName)
	}

	// A host the certificate does not name fails the handshake.
	if _, err := Dial(testCtx(t), "otherhost:1", WithTLS(cfg), WithDialer(dial)); !errors.Is(err, dnp3.ErrConnectFailed) {
		t.Fatalf("a certificate for another host: %v", err)
	}
}
