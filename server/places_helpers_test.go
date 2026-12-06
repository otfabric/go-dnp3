// SPDX-License-Identifier: MIT

package server

import (
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
)

// association returns the association of master m, and makes it when there
// is none as a frame of m would: on a stream that stays open, from a
// source of its own (masterSource), so that only WithMaxAssociations
// limits it. It returns nil once the server is closed, and when no place
// is left.
func (s *Server) association(m link.Address) *association {
	s.mu.Lock()
	a, ok := s.assocs[m]
	s.mu.Unlock()
	if ok {
		return a
	}
	a, _ = s.associate(m, channel.New(nopStream{}, channel.Config{}), sourceOf(masterSource(m)))
	return a
}

// masterSource is an address of a source of master m's own: an IPv6
// address in a /64 that names m.
func masterSource(m link.Address) net.Addr {
	var b [16]byte
	b[0], b[1], b[6], b[7] = 0x20, 0x01, byte(m>>8), byte(m)
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16(b), 20000))
}

// nopStream is a stream that is never read: a channel over it is never
// started.
type nopStream struct{}

func (nopStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopStream) Write(b []byte) (int, error) { return len(b), nil }
func (nopStream) Close() error                { return nil }

// settle waits until no observation waits or is being delivered, on both
// lanes.
func (s *Server) settle() {
	s.lane.Settle()
	s.sec.Settle()
	s.lane.Settle()
}

// sourcedMasters are masters each on a pipe of its own, served with
// ServeConn from a source of its own (masterSource).
type sourcedMasters struct {
	t     *testing.T
	srv   *Server
	pipes map[link.Address]*pipeMasters
}

func newSourcedMasters(t *testing.T, srv *Server) *sourcedMasters {
	return &sourcedMasters{t: t, srv: srv, pipes: map[link.Address]*pipeMasters{}}
}

func (m *sourcedMasters) pipe(a link.Address) *pipeMasters {
	p := m.pipes[a]
	if p == nil {
		p = newPipeMastersFrom(m.t, m.srv, masterSource(a))
		m.pipes[a] = p
	}
	return p
}

// read sends a READ of class 0 from master a and returns the response.
func (m *sourcedMasters) read(a link.Address, seq uint8) *app.Fragment {
	m.t.Helper()
	return m.pipe(a).read(a, seq)
}

// send sends a READ of class 0 from master a.
func (m *sourcedMasters) send(a link.Address, seq uint8) {
	m.t.Helper()
	m.pipe(a).send(a, seq)
}
