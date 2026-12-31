// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"testing"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/secauth"
	"github.com/otfabric/go-dnp3/server"
)

// TestHardeningKeyStatusMACFollowsChallengeMACs: IEEE 1815-2012 clause
// 7.6.1.1.1 requires a means to disable HMAC-SHA-1 by configuration. With
// WithChallengeMACs the MAC of the outstation's key status and of its
// confirmation of a session key change is accepted only with a listed
// algorithm or that of secauth.User: an outstation that uses HMAC-SHA-1/10
// is refused by a master that lists HMAC-SHA-256/16 only.
func TestHardeningKeyStatusMACFollowsChallengeMACs(t *testing.T) {
	_, addr := outstation(t, server.WithSecureAuthentication(server.SecureAuth{
		User: secauth.User{Number: 1, UpdateKey: testUpdateKey, MAC: app.MACHMACSHA1Trunc10}}))
	user := secauth.User{Number: 1, UpdateKey: testUpdateKey} // HMAC-SHA-256/16
	c, err := Dial(testCtx(t), addr, append([]Option{WithSecureAuthentication(user), WithChallengeMACs(app.MACHMACSHA256Trunc16)}, specQuiet...)...)
	if err == nil {
		_ = c.Close()
	}
	if !errors.Is(err, dnp3.ErrAuthentication) {
		t.Fatalf("session key change confirmed with HMAC-SHA-1/10 outside WithChallengeMACs: %v", err)
	}
}

// TestHardeningKeyStatusMACUserAlgorithm: the algorithm of secauth.User
// need not be among WithChallengeMACs for the key status and the key
// change confirmation.
func TestHardeningKeyStatusMACUserAlgorithm(t *testing.T) {
	_, addr := outstation(t, server.WithSecureAuthentication(server.SecureAuth{
		User: secauth.User{Number: 1, UpdateKey: testUpdateKey, MAC: app.MACHMACSHA1Trunc10}}))
	user := secauth.User{Number: 1, UpdateKey: testUpdateKey, MAC: app.MACHMACSHA1Trunc10}
	c, err := Dial(testCtx(t), addr, append([]Option{WithSecureAuthentication(user), WithChallengeMACs(app.MACHMACSHA256Trunc16)}, specQuiet...)...)
	if err != nil {
		t.Fatalf("session key change with the user's HMAC-SHA-1/10: %v", err)
	}
	_ = c.Close()
}

// TestHardeningAcceptsKeyStatusMAC: the algorithms of a key status MAC,
// by default and with WithChallengeMACs.
func TestHardeningAcceptsKeyStatusMAC(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
		want map[app.MACAlgorithm]bool
	}{
		{"default", []Option{WithSecureAuthentication(secauth.User{Number: 1, UpdateKey: testUpdateKey})}, map[app.MACAlgorithm]bool{
			app.MACHMACSHA1Trunc4: false, app.MACHMACSHA1Trunc8: false, app.MACHMACSHA1Trunc10: true,
			app.MACHMACSHA256Trunc8: false, app.MACHMACSHA256Trunc16: true,
		}},
		{"SHA-256/16 only", []Option{WithSecureAuthentication(secauth.User{Number: 1, UpdateKey: testUpdateKey}),
			WithChallengeMACs(app.MACHMACSHA256Trunc16)}, map[app.MACAlgorithm]bool{
			app.MACHMACSHA1Trunc4: false, app.MACHMACSHA1Trunc8: false, app.MACHMACSHA1Trunc10: false,
			app.MACHMACSHA256Trunc8: false, app.MACHMACSHA256Trunc16: true,
		}},
		{"SHA-256/16 listed, the user's SHA-1/10", []Option{
			WithSecureAuthentication(secauth.User{Number: 1, UpdateKey: testUpdateKey, MAC: app.MACHMACSHA1Trunc10}),
			WithChallengeMACs(app.MACHMACSHA256Trunc16)}, map[app.MACAlgorithm]bool{
			app.MACHMACSHA1Trunc4: false, app.MACHMACSHA1Trunc8: false, app.MACHMACSHA1Trunc10: true,
			app.MACHMACSHA256Trunc8: false, app.MACHMACSHA256Trunc16: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New("127.0.0.1", tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			for alg, want := range tc.want {
				if got := c.acceptsKeyStatusMAC(alg); got != want {
					t.Errorf("acceptsKeyStatusMAC(%s) = %v, want %v", alg, got, want)
				}
			}
		})
	}
}
