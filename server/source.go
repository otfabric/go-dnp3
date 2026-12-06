// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"net/netip"
)

// sourceBitsIPv6 is the prefix length by which IPv6 addresses are grouped
// into one source: a /64 is the smallest prefix commonly assigned to one
// host or one link, and a host may pick any address within it. The client
// groups the addresses of its dual end point the same way.
const sourceBitsIPv6 = 64

// source is what a connection or an association is counted against for a
// per-source share: an IPv4 address (an IPv4 address mapped into IPv6
// included) as a /32 of its own, an IPv6 address by its /64 prefix. Every
// remote address that is not an IP address and port, and a nil one, is the
// one source noSource: such streams share one share.
type source = netip.Prefix

// noSource is the source of every remote address without an IP address.
var noSource source

// sourceOf returns the source of the remote address a.
func sourceOf(a net.Addr) source {
	var ap netip.AddrPort
	switch a := a.(type) {
	case nil:
		return noSource
	case *net.TCPAddr:
		if a == nil {
			return noSource
		}
		ap = a.AddrPort()
	case *net.UDPAddr:
		if a == nil {
			return noSource
		}
		ap = a.AddrPort()
	default:
		var err error
		if ap, err = netip.ParseAddrPort(a.String()); err != nil {
			return noSource
		}
	}
	ip := ap.Addr().Unmap().WithZone("")
	if !ip.IsValid() {
		return noSource
	}
	bits := ip.BitLen()
	if ip.Is6() {
		bits = sourceBitsIPv6
	}
	// Prefix fails only for a length beyond the address's, which bits is
	// not.
	src, _ := ip.Prefix(bits)
	return src
}

// shareOf returns the default per-source share of a pool of total places:
// an eighth of it, at least 1, and below the total when the total is above
// 1.
func shareOf(total int) int {
	return max(1, total/8)
}

// checkShare validates a share of a pool of total places that an option
// gave (0: none, the default; else positive) and returns the share in
// force.
func checkShare(what string, share, total int) (int, error) {
	switch {
	case share == 0:
		return shareOf(total), nil
	case total == 1 && share == 1:
		return 1, nil
	case share >= total:
		return 0, invalidOption("%s per source %d not below the total %d", what, share, total)
	}
	return share, nil
}

// sourceCounts counts the places each source holds. The caller guards it.
type sourceCounts map[source]int

// take counts a place of src in unless src holds share places already.
func (c sourceCounts) take(src source, share int) bool {
	if c[src] >= share {
		return false
	}
	c[src]++
	return true
}

// give counts a place of src out.
func (c sourceCounts) give(src source) {
	if c[src] <= 1 {
		delete(c, src)
		return
	}
	c[src]--
}
