// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
)

// TestDualEndpointDecisionShareCounts: one IPv4 address holds at most
// maxDecisionsPerSource decisions; the addresses of one IPv6 /64 share
// that budget, another /64 has its own; 7 sources fill the places not
// kept, and the last place is the outstation's, which is decided beyond
// its source's share.
func TestDualEndpointDecisionShareCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stall := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5",
			"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:3::1", "2001:db8:1:4::1", "192.0.2.1"}
		r := newSourceRig(t, "192.0.2.1:20000", stall...)
		for _, step := range []struct {
			ip       string
			deciding int
		}{
			{"203.0.113.1", 1},
			{"203.0.113.1", 1}, // its share is held
			{"203.0.113.2", 2}, // IPv4: the exact address
			{"2001:db8:1:2::1", 3},
			{"2001:db8:1:2::2", 3}, // the same /64
			{"2001:db8:1:3::1", 4}, // another /64
			{"203.0.113.3", 5},
			{"203.0.113.4", 6},
			{"203.0.113.5", 7}, // 7 sources fill the places not kept
			{"2001:db8:1:4::1", 7},
			{"192.0.2.1", 8}, // the last place is the outstation's
			{"192.0.2.1", 8}, // every place is held
		} {
			r.connect(step.ip)
			if n := r.c.dual.decisions(); n != step.deciding {
				t.Fatalf("after %s: %d decisions, want %d", step.ip, n, step.deciding)
			}
		}
		r.close()
		if n := len(r.c.dual.decidingBy); n != 0 {
			t.Fatalf("%d sources still counted", n)
		}
	})
}

// TestDualEndpointOutstationBeyondItsShare: the outstation's own address
// is decided beyond its source's share while places are free.
func TestDualEndpointOutstationBeyondItsShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSourceRig(t, "[2001:db8::10]:20000", "2001:db8::10")
		for range 3 {
			r.connect("2001:db8::10")
		}
		if n := r.c.dual.decisions(); n != 3 {
			t.Fatalf("%d decisions for the outstation's address, want 3", n)
		}
		r.close()
	})
}

// TestSourceOf: the sources and addresses of remote addresses.
func TestSourceOf(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want string // empty: no source
	}{
		{nil, ""},
		{(*net.TCPAddr)(nil), ""},
		{&net.TCPAddr{Port: 1}, ""},
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}, "192.0.2.1/32"},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 1}, "192.0.2.1/32"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2:3:4:5:6"), Port: 1}, "2001:db8:1:2::/64"},
		{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 1, Zone: "eth0"}, "fe80::/64"},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8::9"), Port: 1}, "2001:db8::/64"},
		{&net.UnixAddr{Name: "/run/outstation", Net: "unix"}, ""},
	} {
		src, ok := sourceOf(tc.addr)
		if got := map[bool]string{true: src.String()}[ok]; got != tc.want {
			t.Errorf("sourceOf(%v) = %q, want %q", tc.addr, got, tc.want)
		}
	}
	for addr, want := range map[string]string{
		"192.0.2.1:20000":          "192.0.2.1",
		"[::ffff:192.0.2.1]:20000": "192.0.2.1",
		"[fe80::1%eth0]:20000":     "fe80::1",
		"outstation.example:20000": "invalid IP",
		"[2001:db8::10]:20000":     "2001:db8::10",
	} {
		if got := expectedIP(addr).String(); got != want {
			t.Errorf("expectedIP(%q) = %q, want %q", addr, got, want)
		}
	}
}

// pipeDialer dials a pipe whose remote address is remote.
type pipeDialer struct {
	remote net.Addr
	peers  []net.Conn
}

func (d *pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	conn, peer := net.Pipe()
	d.peers = append(d.peers, peer)
	return sourcedConn{Conn: conn, remote: d.remote}, nil
}

// TestDualEndpointLearnsTheOutstationsAddress: with a host name given to
// New, the place kept for the outstation follows the address of the
// connection the client dialled.
func TestDualEndpointLearnsTheOutstationsAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &pipeDialer{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.50"), Port: 20000}}
		l := newScriptedListener()
		c, err := New("outstation.example:20000", quiet(WithDialer(d), WithDualEndpoint(l, func(net.Addr) bool { return false }))...)
		if err != nil {
			t.Fatal(err)
		}
		if c.dual.expected.IsValid() {
			t.Fatalf("expected %v before a dial", c.dual.expected)
		}
		stream, _, err := c.dual.open(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.Close()
		if got := c.dual.expected.String(); got != "192.0.2.50" {
			t.Fatalf("expected %s, want the dialled address", got)
		}
		_ = c.Close()
		for _, p := range d.peers {
			_ = p.Close()
		}
	})
}
