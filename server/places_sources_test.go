// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-dnp3/link"
)

// chargedTo returns the number of associations charged to the source of
// remote.
func (s *Server) chargedTo(remote string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assocSources[sourceOf(tcpFrom(remote, 1))]
}

// TestAssociationsNotKeptLiveByAnotherSource: once every place is taken,
// one connection of another source that names every master keeps live only
// the associations it is charged with, its share; the others give their
// place to a new master at the idle age.
func TestAssociationsNotKeptLiveByAnotherSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4)) // a share of 1
		for i := range 4 {
			connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), link.Address(1+i)).hangUp()
		}
		pin := newPlacePeer(t, srv.ServeConn, tcpFrom("203.0.113.66", 1))
		synctest.Wait()
		for m := range link.Address(4) {
			pin.request(1+m, 1)
			synctest.Wait()
		}
		if n := srv.chargedTo("203.0.113.66"); n != 0 {
			t.Fatalf("binding moved %d charges to the naming connection's source, want 0", n)
		}
		time.Sleep(srv.idleAge)
		for i := range 3 {
			p := connect(t, srv, tcpFrom(fmt.Sprintf("198.51.100.%d", 1+i), 1), link.Address(10+i))
			if p.answered(link.Address(10+i)) == 0 {
				t.Fatalf("new master %d refused while one connection of another source names every master", 10+i)
			}
		}
		if st := srv.LimitStats(); st.AssociationsReclaimed != 3 || st.AssociationsRefused != 0 {
			t.Fatalf("LimitStats %+v, want 3 reclaimed", st)
		}
		// Once idle by their own sources, one of them followed the naming
		// connection, which has room for one: its share.
		if n := srv.chargedTo("203.0.113.66"); n != 1 {
			t.Fatalf("the naming connection's source is charged %d associations, want its share 1", n)
		}
		// The association the naming connection is charged with stays: it
		// has a live connection of its source.
		if p := connect(t, srv, tcpFrom("198.51.100.9", 1), 20); p.answered(20) != 0 {
			t.Fatal("the association kept live by its own source's connection gave its place")
		}
	})
}

// TestAssociationChargeFollowsMasterToNewSource: a master that comes back
// from another address keeps its association. The charge stays with the
// old source while the association may not give its place; once it is
// idle by that source for the idle age, it is charged to the new source,
// which has room, instead of giving its place. A source at its share is
// bound but charged nothing, and keeps no place live.
func TestAssociationChargeFollowsMasterToNewSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4))
		connect(t, srv, tcpFrom("192.0.2.1", 1), 1).hangUp()
		first := srv.association(1)
		back := connect(t, srv, tcpFrom("192.0.2.200", 1), 1)
		if back.answered(1) == 0 {
			t.Fatal("the master was not served from its new address")
		}
		if srv.association(1) != first {
			t.Fatal("the master's association was replaced")
		}
		if a, b := srv.chargedTo("192.0.2.1"), srv.chargedTo("192.0.2.200"); a != 1 || b != 0 {
			t.Fatalf("on binding: charged to the old source %d and the new %d, want 1 and 0", a, b)
		}
		// While the new connection lasts, the association never gives its
		// place.
		for i := range 3 {
			connect(t, srv, tcpFrom(fmt.Sprintf("198.51.100.%d", 1+i), 1), link.Address(10+i)).hangUp()
		}
		time.Sleep(2 * srv.idleAge)
		if p := connect(t, srv, tcpFrom("203.0.113.1", 1), 20); p.answered(20) == 0 {
			t.Fatal("no place given")
		}
		for _, m := range reclaimedMasters(srv, r) {
			if m == 1 {
				t.Fatal("the association of the master with a live connection gave its place")
			}
		}
		if a, b := srv.chargedTo("192.0.2.1"), srv.chargedTo("192.0.2.200"); a != 0 || b != 1 {
			t.Fatalf("after the idle age: charged to the old source %d and the new %d, want 0 and 1", a, b)
		}
		// A connection of a source at its share is bound to master 10's
		// association but charged nothing.
		atShare := newPlacePeer(t, srv.ServeConn, tcpFrom("203.0.113.1", 2))
		synctest.Wait()
		atShare.request(11, 2)
		synctest.Wait()
		if n := srv.chargedTo("203.0.113.1"); n != 1 {
			t.Fatalf("the source at its share is charged %d, want 1", n)
		}
	})
}

// TestSourceAtShareGivesItsOwnIdlePlace: a source that holds its share in
// associations without a live connection gets a new master once one of
// them has been idle for the idle age: its own least recently live one
// gives its place; before then the new master is refused.
func TestSourceAtShareGivesItsOwnIdlePlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r) // 16 places, a share of 2
		connect(t, srv, tcpFrom("192.0.2.1", 1), 1).hangUp()
		time.Sleep(10 * time.Second)
		connect(t, srv, tcpFrom("192.0.2.1", 2), 2).hangUp()
		if p := connect(t, srv, tcpFrom("192.0.2.1", 3), 3); p.answered(3) != 0 {
			t.Fatal("a master beyond the source's share served before the idle age")
		}
		time.Sleep(srv.idleAge)
		if p := connect(t, srv, tcpFrom("192.0.2.1", 4), 3); p.answered(3) == 0 {
			t.Fatal("the source's own idle association gave no place to its new master")
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 1 {
			t.Fatalf("reclaimed %v, want master 1", got)
		}
		if n := srv.chargedTo("192.0.2.1"); n != 2 {
			t.Fatalf("source charged %d, want 2", n)
		}
	})
}

// TestDatagramAssociationsNotKeptLiveByAnotherSender: on a datagram
// channel only frames of the association's source keep it live: a sender
// of another source that names every master keeps none of them, and a
// new master gets a place at the idle age.
func TestDatagramAssociationsNotKeptLiveByAnotherSender(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(3))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		for i := range 3 {
			if !datagramPoll(t, pc, udpAt(fmt.Sprintf("192.0.2.%d", 1+i), 40000), link.Address(1+i), 1) {
				t.Fatalf("master %d not served", 1+i)
			}
		}
		other := udpAt("203.0.113.66", 40000)
		start := time.Now()
		for time.Since(start) < srv.idleAge+time.Minute {
			for m := range link.Address(3) {
				datagramPoll(t, pc, other, 1+m, 2)
			}
			time.Sleep(30 * time.Second)
		}
		if !datagramPoll(t, pc, udpAt("198.51.100.7", 40000), 9, 1) {
			t.Fatal("a new master was refused while another sender kept naming every master")
		}
		if st := srv.LimitStats(); st.AssociationsReclaimed != 1 {
			t.Fatalf("LimitStats %+v, want 1 reclaimed", st)
		}
	})
}
