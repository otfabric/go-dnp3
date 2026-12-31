// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/server"
)

// TestHardeningDualEndpointHandshakeFirst: a TCP connection on a TLS dual
// end point that never starts its TLS handshake does not hold the end
// point: the outstation's own TLS connection, arriving after it, is taken
// within the handshake timeout of the first.
func TestHardeningDualEndpointHandshakeFirst(t *testing.T) {
	cert := selfSigned(t)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	l := listenTCP(t)
	tl := tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	c, err := New(deadAddr(t), WithDualEndpoint(tl, nil), WithAutoIntegrity(false))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.Connect(testCtx(t)) // fails: starts the end point

	silent, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	time.Sleep(100 * time.Millisecond) // accepted, its handshake pending

	start := time.Now()
	dualServer(t, l, server.WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	waitFor(t, "the outstation's TLS connection", func() bool { return c.State() == dnp3.StateConnected })
	if d := time.Since(start); d >= handshakeTimeout {
		t.Fatalf("connected after %v, the handshake timeout of the silent connection", d)
	}
	readOne(t, c)
}

// TestHardeningAcceptHandshakeFirst: Accept over a TLS listener returns a
// connection only once its TLS handshake completed, within the handshake
// timeout: a TCP connection that never starts it is closed, and the
// outstation's TLS connection after it is taken.
func TestHardeningAcceptHandshakeFirst(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 300 * time.Millisecond
	cert := selfSigned(t)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	l := listenTCP(t)
	tl := tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})

	silent, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	dualServer(t, l, server.WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))

	c, err := Dial(testCtx(t), "outstation", WithStream(Accept(tl)), WithAutoIntegrity(false),
		WithReconnect(Reconnect{MinDelay: 10 * time.Millisecond}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	readOne(t, c)
	expectEOF(t, silent)
}

// TestHardeningAcceptCloseDuringHandshake: Close ends the TLS handshake of
// a connection that Accept holds: the connection is closed at once, not
// after the handshake timeout, and never becomes the client's.
func TestHardeningAcceptCloseDuringHandshake(t *testing.T) {
	cert := selfSigned(t)
	l := listenTCP(t)
	tl := tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	c, err := New("outstation", WithStream(Accept(tl)), WithAutoIntegrity(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	connected := make(chan error, 1)
	go func() { connected <- c.Connect(ctx) }()
	silent, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	time.Sleep(100 * time.Millisecond) // accepted, its handshake pending
	start := time.Now()
	_ = c.Close()
	expectEOF(t, silent)
	if d := time.Since(start); d >= handshakeTimeout {
		t.Fatalf("connection closed after %v", d)
	}
	cancel() // Close does not end a Connect waiting in the opener
	if err := <-connected; err == nil {
		t.Fatal("Connect succeeded over a connection without a TLS handshake")
	}
}
