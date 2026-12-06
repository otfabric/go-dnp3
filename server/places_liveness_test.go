// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// TestDatagramMasterHeardKeepsPlaceWhateverOtherSendersSend: a master that
// polls over UDP keeps its association however often a sender of another
// source names it: only the frames of its own source keep it live, and the
// other sender's frames do not hide them.
func TestDatagramMasterHeardKeepsPlaceWhateverOtherSendersSend(t *testing.T) {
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
				datagramPoll(t, pc, udpAt(fmt.Sprintf("192.0.2.%d", 1+m), 40000), 1+m, 2)
			}
			// The other sender names master 1 right after its poll.
			datagramPoll(t, pc, other, 1, 3)
			time.Sleep(5 * time.Second)
		}
		if datagramPoll(t, pc, udpAt("198.51.100.7", 40000), 9, 1) {
			t.Fatalf("a new master took the place of a master heard within 5 s; reclaimed %v", reclaimedMasters(srv, r))
		}
		if got := reclaimedMasters(srv, r); len(got) != 0 {
			t.Fatalf("reclaimed %v, want none", got)
		}
	})
}

// TestDatagramChargeNotMovedByAnotherSource: one frame of another source
// for a master that polls over UDP moves no charge: the master, still
// heard, keeps its association past the idle age.
func TestDatagramChargeNotMovedByAnotherSource(t *testing.T) {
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
		connect(t, srv, tcpFrom("203.0.113.66", 1), 1).hangUp()
		if n := srv.chargedTo("203.0.113.66"); n != 0 {
			t.Fatalf("one frame moved %d charges to another source", n)
		}
		start := time.Now()
		for time.Since(start) < srv.idleAge+time.Minute {
			for m := range link.Address(3) {
				datagramPoll(t, pc, udpAt(fmt.Sprintf("192.0.2.%d", 1+m), 40000), 1+m, 2)
			}
			time.Sleep(5 * time.Second)
		}
		if datagramPoll(t, pc, udpAt("198.51.100.7", 40000), 9, 1) {
			t.Fatalf("a new master took the place of a master heard within 5 s; reclaimed %v", reclaimedMasters(srv, r))
		}
	})
}

// TestReclaimedAssociationLeavesNoSession: when an association gives its
// place, its sessions on the connections still bound to it are removed: the
// master's next frame there is handled anew (here refused, its source
// holding its share, and reported), not dropped by the ended association.
func TestReclaimedAssociationLeavesNoSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(2)) // a share of 1
		b := newPlacePeer(t, srv.ServeConn, tcpFrom("198.51.100.1", 1))
		synctest.Wait()
		b.request(5, 1)
		synctest.Wait()
		connect(t, srv, tcpFrom("192.0.2.1", 1), 1).hangUp()
		b.request(1, 3)
		synctest.Wait()
		if b.answered(1) == 0 {
			t.Fatal("master 1 not served on the connection of a source at its share")
		}
		time.Sleep(srv.idleAge)
		if p := connect(t, srv, tcpFrom("203.0.113.9", 1), 7); p.answered(7) == 0 {
			t.Fatalf("no place given; reclaimed %v", reclaimedMasters(srv, r))
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 1 {
			t.Fatalf("reclaimed %v, want master 1", got)
		}
		before := r.count(errSourceAssociations)
		b.request(1, 4)
		synctest.Wait()
		srv.settle()
		if r.count(errSourceAssociations) != before+1 {
			t.Fatalf("master 1's next frame on the bound connection neither served nor refused: %d refusals", r.count(errSourceAssociations)-before)
		}
	})
}

// TestDefaultIdleAgeBounded: the default idle age, twice the keep-alive
// interval, is at most MaxAssociationIdleAge whatever the interval.
func TestDefaultIdleAgeBounded(t *testing.T) {
	for _, ka := range []time.Duration{90 * time.Second, 30 * 24 * time.Hour, 100 * 365 * 24 * time.Hour, 1 << 62} {
		srv, err := New(WithLink(Link{KeepAlive: ka}))
		if err != nil {
			t.Fatal(err)
		}
		want := min(MaxAssociationIdleAge, 2*min(ka, MaxAssociationIdleAge))
		if srv.idleAge != want {
			t.Errorf("KeepAlive %v: idle age %v, want %v", ka, srv.idleAge, want)
		}
		_ = srv.Close()
	}
}

// TestFreezeNotOwnedByEndedAssociation: a FREEZE_AT_TIME request that an
// association handles after it ended (it gave its place) is refused and
// leaves no schedule.
func TestFreezeNotOwnedByEndedAssociation(t *testing.T) {
	s := newServer(t)
	db := s.Database()
	_ = db.AddCounter(1, PointConfig{}, app.Counter{Value: 4, Flags: app.FlagOnline})
	_ = db.AddFrozenCounter(1, PointConfig{}, app.Counter{Flags: app.FlagOnline})
	ended := newAssociation(s, 99) // not among the server's associations
	later := app.TimestampOf(s.Now().Add(time.Hour))
	iin := s.freezeAtTime(ended, []app.Header{app.Counted(app.G50V2, app.AbsoluteTime{Time: later}), app.IndexRange(app.G20V0, 1, 1)})
	if iin != app.IINParameterError {
		t.Fatalf("IIN %s, want PARAMETER_ERROR", iin)
	}
	if got := schedules(s); len(got) != 0 {
		t.Fatalf("schedules %v, want none", got)
	}
}

// TestGroupConnectionsCountInServerShare: a server's share of one source
// counts the connections of its own accept paths and of its groups
// together.
func TestGroupConnectionsCountInServerShare(t *testing.T) {
	for _, groupFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("groupFirst=%v", groupFirst), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newSyncServer(t, WithMaxConnections(8)) // a share of 1
				g, err := NewGroup(srv)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = g.Close() })
				first, second := srv.ServeConn, g.ServeConn
				if groupFirst {
					first, second = g.ServeConn, srv.ServeConn
				}
				a := newPlacePeer(t, first, tcpFrom("192.0.2.1", 1))
				synctest.Wait()
				if a.closed() {
					t.Fatal("the source's first connection refused")
				}
				b := newPlacePeer(t, second, tcpFrom("192.0.2.1", 2))
				synctest.Wait()
				if !b.closed() {
					t.Fatal("the source's second connection served beyond the server's share of 1")
				}
				if err := <-b.served; !errors.Is(err, dnp3.ErrRefused) {
					t.Fatalf("ServeConn: %v, want ErrRefused", err)
				}
				_ = a.conn.Close()
				synctest.Wait()
				c := newPlacePeer(t, second, tcpFrom("192.0.2.1", 3))
				synctest.Wait()
				if c.closed() {
					t.Fatal("the source's place not given back when its connection ended")
				}
			})
		})
	}
}
