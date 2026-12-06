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
	"github.com/otfabric/go-dnp3/internal/channel"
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

// TestFollowKeepsSourceWithinShare: when a place is needed and an idle
// association's charge follows its master to the source of the new master,
// that source is at its share: the new master is refused, and the source
// holds no more than its share.
func TestFollowKeepsSourceWithinShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4)) // a share of 1
		for i := range 4 {
			connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), link.Address(1+i)).hangUp()
		}
		p := newPlacePeer(t, srv.ServeConn, tcpFrom("203.0.113.1", 1))
		synctest.Wait()
		p.request(1, 1)
		synctest.Wait()
		time.Sleep(srv.idleAge + time.Second)
		p.request(50, 1)
		synctest.Wait()
		srv.settle()
		if n := srv.chargedTo("203.0.113.1"); n > srv.assocShare {
			t.Fatalf("source charged %d associations, its share is %d", n, srv.assocShare)
		}
		if p.answered(50) != 0 || r.count(errSourceAssociations) != 1 {
			t.Fatalf("new master answered %d, %d refusals per source; want refused once", p.answered(50), r.count(errSourceAssociations))
		}
		if got := reclaimedMasters(srv, r); len(got) != 0 {
			t.Fatalf("reclaimed %v for a master that was refused", got)
		}
	})
}

// TestDatagramChargeFollowsMasterBackDespiteSourceAtShare: an association
// whose charge followed its master to another source follows it back when
// the master polls again over UDP, however often a source at its share
// names the master after each poll: it is not reclaimed while the master
// polls.
func TestDatagramChargeFollowsMasterBackDespiteSourceAtShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4)) // a share of 1
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m1, m3 := udpAt("192.0.2.1", 40000), udpAt("192.0.2.3", 40000)
		x, y := udpAt("203.0.113.1", 40000), udpAt("203.0.113.2", 40000)
		n, n2 := udpAt("198.51.100.7", 40000), udpAt("198.51.100.8", 40000)
		datagramPoll(t, pc, m1, 1, 1)
		datagramPoll(t, pc, udpAt("192.0.2.2", 40000), 2, 1)
		datagramPoll(t, pc, m3, 3, 1)
		datagramPoll(t, pc, y, 30, 1) // y holds its share
		// Master 1 is away for the idle age.
		start := time.Now()
		for time.Since(start) < srv.idleAge+time.Second {
			datagramPoll(t, pc, m3, 3, 2)
			datagramPoll(t, pc, y, 30, 2)
			time.Sleep(5 * time.Second)
		}
		datagramPoll(t, pc, x, 1, 5) // the charge follows to x
		if !datagramPoll(t, pc, n, 7, 1) {
			t.Fatal("new master not served")
		}
		// Master 1 is back and polls every 5 s; y names it after each poll.
		start = time.Now()
		for time.Since(start) < srv.idleAge+time.Second {
			datagramPoll(t, pc, m1, 1, 6)
			datagramPoll(t, pc, y, 1, 6)
			datagramPoll(t, pc, m3, 3, 2)
			datagramPoll(t, pc, y, 30, 2)
			datagramPoll(t, pc, n, 7, 2)
			time.Sleep(5 * time.Second)
		}
		datagramPoll(t, pc, m1, 1, 7)
		datagramPoll(t, pc, y, 1, 7)
		datagramPoll(t, pc, n2, 8, 1)
		for _, m := range reclaimedMasters(srv, r) {
			if m == 1 {
				t.Fatal("master 1 gave its place while it polled every 5 s")
			}
		}
	})
}

// TestDatagramHistoryKeptWhenChannelEnds: when the UDP channel of an
// association ends (CloseConnections), the time its master was last heard
// on it is kept: a new master does not take its place within the idle age.
func TestDatagramHistoryKeptWhenChannelEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(3))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m1 := udpAt("192.0.2.1", 40000)
		connect(t, srv, tcpFrom("192.0.2.2", 1), 2)
		connect(t, srv, tcpFrom("192.0.2.3", 1), 3)
		start := time.Now()
		for time.Since(start) < 10*time.Minute {
			if !datagramPoll(t, pc, m1, 1, 1) {
				t.Fatal("master 1 not served over UDP")
			}
			time.Sleep(5 * time.Second)
		}
		srv.mu.Lock()
		udp := false
		for ch := range srv.bound {
			udp = udp || ch.Datagram()
		}
		srv.mu.Unlock()
		if !udp {
			t.Fatal("no UDP channel bound")
		}
		srv.CloseConnections()
		synctest.Wait()
		time.Sleep(time.Second)
		if p := connect(t, srv, tcpFrom("198.51.100.9", 1), 9); p.answered(9) != 0 {
			t.Fatalf("a new master took a place within the idle age of master 1's last poll; reclaimed %v", reclaimedMasters(srv, r))
		}
	})
}

// TestSourceGivenRoomByFollowKeepsItsOther: when one idle association of
// a source at its share follows its master to another source, the source
// has room: its other idle association does not give its place too.
func TestSourceGivenRoomByFollowKeepsItsOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r) // 16 places, a share of 2
		connect(t, srv, tcpFrom("192.0.2.1", 1), 1).hangUp()
		connect(t, srv, tcpFrom("192.0.2.1", 2), 2).hangUp()
		connect(t, srv, tcpFrom("198.51.100.1", 1), 1) // master 1 back from another source
		time.Sleep(srv.idleAge + time.Second)
		if p := connect(t, srv, tcpFrom("192.0.2.1", 3), 3); p.answered(3) == 0 {
			t.Fatal("the source's new master not served")
		}
		if got := reclaimedMasters(srv, r); len(got) != 0 {
			t.Fatalf("reclaimed %v; the follow gave the source room", got)
		}
	})
}

// TestRefusedMasterCostBounded: the frame of a new master from a source
// at its share whose associations are all live visits only that source's
// associations, a bounded number of times, and the next such frame none;
// one refused because every place is taken and none may be given visits
// every association once, and the next such frame none, until a change may
// make one idle.
func TestRefusedMasterCostBounded(t *testing.T) {
	srv, err := New(WithMaxAssociations(4096))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	from := func(i int) source {
		return sourceOf(tcpFrom(fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff), 1))
	}
	m := link.Address(0)
	var last int
	for src := 0; len(srv.assocs) < 4096; src++ {
		for k := 0; k < srv.assocShare && len(srv.assocs) < 4096; k++ {
			if _, err := srv.associate(m, channel.New(nopStream{}, channel.Config{}), from(src)); err != nil {
				t.Fatal(err)
			}
			m++
			last = src
		}
	}
	visits := func(f func()) int {
		srv.mu.Lock()
		srv.placeVisits = 0
		srv.mu.Unlock()
		f()
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.placeVisits
	}
	if n := visits(func() {
		if _, err := srv.associate(m+1, channel.New(nopStream{}, channel.Config{}), from(0)); !errors.Is(err, errSourceAssociations) {
			t.Fatalf("associate: %v, want refused per source", err)
		}
	}); n > maxPlacePasses*srv.assocShare {
		t.Fatalf("a master refused per source visited %d associations, want at most %d", n, maxPlacePasses*srv.assocShare)
	}
	if n := visits(func() {
		if _, err := srv.associate(m+4, channel.New(nopStream{}, channel.Config{}), from(0)); !errors.Is(err, errSourceAssociations) {
			t.Fatalf("associate: %v, want refused per source", err)
		}
	}); n != 0 {
		t.Fatalf("the next master refused per source visited %d associations, want none", n)
	}
	other := from(last + 1)
	if n := visits(func() {
		if _, err := srv.associate(m+2, channel.New(nopStream{}, channel.Config{}), other); !errors.Is(err, errTooManyAssociations) {
			t.Fatalf("associate: %v, want refused", err)
		}
	}); n > 4096 {
		t.Fatalf("the first master refused for the total visited %d associations, want at most 4096", n)
	}
	if n := visits(func() {
		if _, err := srv.associate(m+3, channel.New(nopStream{}, channel.Config{}), other); !errors.Is(err, errTooManyAssociations) {
			t.Fatalf("associate: %v, want refused", err)
		}
	}); n != 0 {
		t.Fatalf("the next master refused for the total visited %d associations, want none", n)
	}
}

// TestDatagramFollowsSourceThatGainedRoom: a source that held its share
// when the master was heard from it is remembered: once it has room, the
// association follows the master there instead of giving its place.
func TestDatagramFollowsSourceThatGainedRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(3)) // a share of 1
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		connect(t, srv, tcpFrom("198.51.100.1", 1), 30).hangUp() // y holds its share
		connect(t, srv, tcpFrom("192.0.2.31", 1), 31)            // stays live
		time.Sleep(time.Second)
		c, y := udpAt("192.0.2.1", 40000), udpAt("198.51.100.1", 40000)
		if !datagramPoll(t, pc, c, 1, 1) {
			t.Fatal("master 1 not served")
		}
		start := time.Now()
		seq := uint8(2)
		for time.Since(start) < srv.idleAge+time.Second {
			time.Sleep(10 * time.Second)
			datagramPoll(t, pc, y, 1, seq) // master 1 polls from y, at its share
			seq++
		}
		// Master 30, live least recently, gives its place: y has room.
		connect(t, srv, tcpFrom("203.0.113.40", 1), 40)
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 30 {
			t.Fatalf("reclaimed %v, want master 30", got)
		}
		connect(t, srv, tcpFrom("203.0.113.41", 1), 41)
		for _, m := range reclaimedMasters(srv, r) {
			if m == 1 {
				t.Fatal("master 1 gave its place although it polls from a source with room")
			}
		}
		if n := srv.chargedTo("198.51.100.1"); n != 1 {
			t.Fatalf("y charged %d, want master 1's association", n)
		}
	})
}

// TestDatagramFollowsAnyRecentSourceWithRoom: over UDP, a sender that names
// a master after each of its polls does not keep its charge from following
// the master to the source it polls from: every recent source with room is
// tried, not only the last one heard.
func TestDatagramFollowsAnyRecentSourceWithRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(4), WithMaxAssociationsPerSource(2))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		c, y := udpAt("192.0.2.1", 40000), udpAt("198.51.100.1", 40000)
		z, w := udpAt("203.0.113.1", 40000), udpAt("203.0.113.200", 40000)
		if !datagramPoll(t, pc, c, 1, 1) {
			t.Fatal("master 1 not served")
		}
		start := time.Now()
		seq := uint8(2)
		for time.Since(start) < srv.idleAge-10*time.Second {
			time.Sleep(10 * time.Second)
			if !datagramPoll(t, pc, y, 1, seq) {
				t.Fatal("master 1 not served from its new address")
			}
			datagramPoll(t, pc, z, 1, seq) // z names master 1 after each poll
			seq++
		}
		time.Sleep(5 * time.Second)
		datagramPoll(t, pc, z, 50, 1) // z fills its share
		datagramPoll(t, pc, z, 51, 1)
		time.Sleep(5 * time.Second) // idle by c for the idle age; polled from y 10 s ago
		datagramPoll(t, pc, w, 52, 1)
		datagramPoll(t, pc, w, 53, 1)
		for _, m := range reclaimedMasters(srv, r) {
			if m == 1 {
				t.Fatal("master 1 gave its place 10 s after it polled from a source with room")
			}
		}
	})
}

// TestReclaimCacheClearedWhenConnectionEnds: once a new master was refused
// because every place was taken by a live connection, the end of one of
// them lets the next new master have its place after the idle age.
func TestReclaimCacheClearedWhenConnectionEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r, WithMaxAssociations(3))
		var peers []*placePeer
		for i := range 3 {
			peers = append(peers, connect(t, srv, tcpFrom(fmt.Sprintf("192.0.2.%d", 1+i), 1), link.Address(1+i)))
		}
		if p := connect(t, srv, tcpFrom("198.51.100.1", 1), 9); p.answered(9) != 0 {
			t.Fatal("a master served beyond every place while all are live")
		}
		peers[1].hangUp()
		time.Sleep(srv.idleAge + time.Second)
		if p := connect(t, srv, tcpFrom("198.51.100.2", 1), 10); p.answered(10) == 0 {
			t.Fatalf("no place given after a connection ended and the idle age passed; reclaimed %v", reclaimedMasters(srv, r))
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 2 {
			t.Fatalf("reclaimed %v, want master 2", got)
		}
	})
}

// TestSourceReclaimCacheClearedWhenConnectionEnds: the same for a source
// at its share: once one of its new masters was refused, the end of one of
// its connections lets its next new master have that place after the idle
// age.
func TestSourceReclaimCacheClearedWhenConnectionEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRefusals()
		srv := assocServer(t, r) // 16 places, a share of 2
		a := connect(t, srv, tcpFrom("192.0.2.1", 1), 1)
		b := connect(t, srv, tcpFrom("192.0.2.1", 2), 2)
		b.request(3, 1) // on a live connection: the source's connection share is taken
		synctest.Wait()
		if b.answered(3) != 0 || r.count(errSourceAssociations) != 1 {
			t.Fatal("a master served beyond the source's share while its associations are live")
		}
		a.hangUp()
		time.Sleep(srv.idleAge + time.Second)
		if p := connect(t, srv, tcpFrom("192.0.2.1", 4), 4); p.answered(4) == 0 {
			t.Fatalf("the source's new master refused after its connection ended and the idle age passed; reclaimed %v", reclaimedMasters(srv, r))
		}
		if got := reclaimedMasters(srv, r); len(got) != 1 || got[0] != 1 {
			t.Fatalf("reclaimed %v, want master 1", got)
		}
	})
}
