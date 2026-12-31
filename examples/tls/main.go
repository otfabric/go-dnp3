// SPDX-License-Identifier: MIT

// Command tls runs DNP3 over TLS with mutual authentication (IEEE
// 1815-2012 Annex B, IEC 62351-3): the outstation and the master each
// present a certificate of a test CA and require one from the other. A
// master without a certificate is refused. The certificates are made in
// memory; in production they come from your PKI.
//
//	go run ./examples/tls
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/server"
)

func main() {
	ca, caKey := newCA()
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	// The outstation: its certificate, and the CA its masters' come from.
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{leaf(ca, caKey, "outstation", x509.ExtKeyUsageServerAuth)},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	}
	// server.WithTLS(srvCfg) with srv.ListenAndServe(":19999") does the
	// same; here the listener is made by hand to take a free port.
	srv, err := server.New()
	if err != nil {
		log.Fatal(err)
	}
	_ = srv.Database().AddAnalogInput(0, server.PointConfig{StaticVariation: 5}, app.Analog{Value: 230.5, Flags: app.FlagOnline})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, srvCfg)) }()
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The master: its certificate, and the CA of the outstation's.
	masterCfg := &tls.Config{
		Certificates: []tls.Certificate{leaf(ca, caKey, "master", x509.ExtKeyUsageClientAuth)},
		RootCAs:      pool,
		ServerName:   "outstation",
		MinVersion:   tls.VersionTLS12,
	}
	c, err := client.Dial(ctx, ln.Addr().String(), client.WithTLS(masterCfg))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	res, err := c.Read(ctx, app.AllObjects(app.G30V0))
	if err != nil {
		log.Fatal(err)
	}
	ms := res.Measurements()
	if len(ms) != 1 || ms[0].Value.(app.Analog).Value != 230.5 {
		log.Fatalf("read over TLS: %v", ms)
	}
	fmt.Printf("master with a certificate: analog input 0 = %v\n", ms[0].Value.(app.Analog).Value)

	// A master without a certificate: the outstation ends the handshake.
	noCert := &tls.Config{RootCAs: pool, ServerName: "outstation", MinVersion: tls.VersionTLS12}
	if _, err := client.Dial(ctx, ln.Addr().String(), client.WithAddresses(2, 10), client.WithTLS(noCert)); err == nil {
		log.Fatal("a master without a certificate was served")
	}
	fmt.Println("master without a certificate: refused")
}

// newCA returns a self-signed CA certificate and its key.
func newCA() (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		log.Fatal(err)
	}
	return ca, key
}

// leaf returns a certificate for name signed by the CA.
func leaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string, usage x509.ExtKeyUsage) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
