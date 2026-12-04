// SPDX-License-Identifier: MIT

package client

import (
	"net"
	"net/netip"
)

// sourceBitsIPv6 is the prefix length by which IPv6 addresses are grouped
// into one source: a /64 is the smallest prefix commonly assigned to one
// host or one link, and a host may pick any address within it.
const sourceBitsIPv6 = 64

// ipOf is the IP address of a remote address, an IPv4 address mapped into
// IPv6 as IPv4, without an IPv6 zone. An address that is not an IP address
// and port has none: ok is false.
func ipOf(a net.Addr) (ip netip.Addr, ok bool) {
	var ap netip.AddrPort
	switch a := a.(type) {
	case nil:
		return netip.Addr{}, false
	case *net.TCPAddr:
		ap = a.AddrPort()
	default:
		var err error
		if ap, err = netip.ParseAddrPort(a.String()); err != nil {
			return netip.Addr{}, false
		}
	}
	ip = ap.Addr().Unmap().WithZone("")
	return ip, ip.IsValid()
}

// sourceOf is the source a remote address is counted against for a
// per-address share: an IPv4 address as a /32 of its own, and an IPv6
// address by its /64 prefix. An address that is not an IP address and
// port has none: ok is false.
func sourceOf(a net.Addr) (src netip.Prefix, ok bool) {
	ip, ok := ipOf(a)
	if !ok {
		return netip.Prefix{}, false
	}
	bits := ip.BitLen()
	if ip.Is6() {
		bits = sourceBitsIPv6
	}
	// Prefix fails only for a length beyond the address's, which bits is
	// not.
	src, _ = ip.Prefix(bits)
	return src, true
}

// expectedIP is the IP address of the outstation the client dials, when
// addr ("host:port") names one by its address rather than a host name.
func expectedIP(addr string) netip.Addr {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}
