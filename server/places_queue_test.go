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

// endStream does what the server does when a stream channel bound to
// associations ends.
func endStream(srv *Server, ch *channel.Channel) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.unbindLocked(ch, time.Now())
}

// placeVisitsOf returns how many associations f made reclaimable take from
// the front of an idle queue.
func placeVisitsOf(srv *Server, f func()) int {
	srv.mu.Lock()
	srv.placeVisits = 0
	srv.mu.Unlock()
	f()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.placeVisits
}

func sourceNo(i int) source {
	return sourceOf(tcpFrom(fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&0xff, i&0xff), 1))
}

// TestReclaimAfterEachConnectionEndVisitsFew: when the connections of a
// full server end one after another, each new master that then takes the
// place of the one idle for the idle age looks at that association only,
// not at every association.
func TestReclaimAfterEachConnectionEndVisitsFew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const total, ended = 4096, 32
		srv, err := New(WithMaxAssociations(total))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		var chs []*channel.Channel
		m, src := link.Address(0), 0
		for ; len(srv.assocs) < total; src++ {
			for k := 0; k < srv.assocShare && len(srv.assocs) < total; k++ {
				ch := channel.New(nopStream{}, channel.Config{})
				if _, err := srv.associate(m, ch, sourceNo(src)); err != nil {
					t.Fatal(err)
				}
				chs = append(chs, ch)
				m++
			}
		}
		for i := range ended {
			endStream(srv, chs[i])
			time.Sleep(time.Second)
		}
		time.Sleep(srv.idleAge - ended*time.Second)
		for i := range ended {
			// The association of master i is idle for the idle age now,
			// the next one in a second.
			src++
			if n := placeVisitsOf(srv, func() {
				if _, err := srv.associate(m+1+link.Address(i), channel.New(nopStream{}, channel.Config{}), sourceNo(src)); err != nil {
					t.Fatalf("new master %d: %v", i, err)
				}
			}); n > 2 {
				t.Fatalf("new master %d visited %d associations, want at most 2", i, n)
			}
			srv.mu.Lock()
			_, kept := srv.assocs[link.Address(i)]
			srv.mu.Unlock()
			if kept {
				t.Fatalf("master %d kept its place, idle for the idle age", i)
			}
			time.Sleep(time.Second)
		}
	})
}

// TestChargeDoesNotFollowBeyondSourceFreezeShare: an idle association
// whose master is heard from another source with room for one more
// association, but not for its FREEZE_AT_TIME schedules, gives its place
// instead of following its master there.
func TestChargeDoesNotFollowBeyondSourceFreezeShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New(WithMaxAssociations(4), WithMaxAssociationsPerSource(2))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		db := srv.Database()
		for i := uint32(1); i <= 3; i++ {
			_ = db.AddCounter(i, PointConfig{}, app.Counter{Flags: app.FlagOnline})
			_ = db.AddFrozenCounter(i, PointConfig{}, app.Counter{Flags: app.FlagOnline})
		}
		c, y, z := sourceNo(1), sourceNo(2), sourceNo(3)
		chA := channel.New(nopStream{}, channel.Config{})
		a, err := srv.associate(1, chA, c)
		if err != nil {
			t.Fatal(err)
		}
		b, err := srv.associate(2, channel.New(nopStream{}, channel.Config{}), y)
		if err != nil {
			t.Fatal(err)
		}
		for m := link.Address(3); m <= 4; m++ {
			if _, err := srv.associate(m, channel.New(nopStream{}, channel.Config{}), z); err != nil {
				t.Fatal(err)
			}
		}
		later := app.TimestampOf(srv.Now().Add(time.Hour))
		freeze := func(owner *association, i uint32) {
			t.Helper()
			if iin := srv.freezeAtTime(owner, []app.Header{app.Counted(app.G50V2, app.AbsoluteTime{Time: later}), app.IndexRange(app.G20V0, i, i)}); iin != 0 {
				t.Fatalf("FREEZE_AT_TIME of point %d: IIN %s", i, iin)
			}
		}
		freeze(a, 1)
		freeze(a, 2)
		freeze(b, 3) // y: one association place and one schedule left
		endStream(srv, chA)
		time.Sleep(srv.idleAge + time.Second)
		srv.heardOther(a, y)
		if _, err := srv.associate(5, channel.New(nopStream{}, channel.Config{}), sourceNo(4)); err != nil {
			t.Fatalf("new master: %v", err)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if srv.assocs[1] == a {
			t.Fatalf("master 1 kept its place, charged to the source of its master's frames (y: %v)", a.place.src == y)
		}
		ofY := 0
		for _, f := range srv.freezes {
			if f.owner != nil && f.owner.place.charged && f.owner.place.src == y {
				ofY++
			}
		}
		if ofY > srv.freezeShare {
			t.Fatalf("y holds %d schedules, its share is %d", ofY, srv.freezeShare)
		}
	})
}

// TestDatagramChargeMovesWhenHeardWhileIdle: an association idle by its
// own source for the idle age is charged at once to another source with
// room that its master is heard from: its own source has room for a new
// master without waiting for one to need a place. Idle by the new source
// for the idle age, it gives its place there.
func TestDatagramChargeMovesWhenHeardWhileIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New(WithMaxAssociations(4), WithMaxAssociationsPerSource(1))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		c, y := sourceNo(1), sourceNo(2)
		ch := channel.New(nopStream{}, channel.Config{})
		a, err := srv.associate(1, ch, c)
		if err != nil {
			t.Fatal(err)
		}
		endStream(srv, ch)
		time.Sleep(srv.idleAge + time.Second)
		srv.heardOther(a, y)
		srv.mu.Lock()
		moved, cs, ys := a.place.src == y, srv.assocSources[c], srv.assocSources[y]
		srv.mu.Unlock()
		if !moved || cs != 0 || ys != 1 {
			t.Fatalf("charged to y %v; c holds %d, y %d; want the charge on y", moved, cs, ys)
		}
		if _, err := srv.associate(2, channel.New(nopStream{}, channel.Config{}), c); err != nil {
			t.Fatalf("c's new master: %v", err)
		}
		srv.mu.Lock()
		kept := srv.assocs[1] == a
		srv.mu.Unlock()
		if !kept {
			t.Fatal("master 1 gave its place; its charge moved to y")
		}
		// Idle by y for the idle age, it gives its place to y's new master.
		time.Sleep(srv.idleAge + time.Second)
		if _, err := srv.associate(3, channel.New(nopStream{}, channel.Config{}), y); err != nil {
			t.Fatalf("y's new master: %v", err)
		}
		srv.mu.Lock()
		kept = srv.assocs[1] == a
		srv.mu.Unlock()
		if kept {
			t.Fatal("master 1 kept its place at y, idle by y for the idle age")
		}
	})
}

// TestStreamLiveAssociationsNotVisited: an association that a stream
// connection of its source keeps live again, after its master reconnected
// or its charge followed its master to that connection's source, is
// visited by at most one refused new master, and then by none until the
// connection ends.
func TestStreamLiveAssociationsNotVisited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New(WithMaxAssociations(3), WithMaxAssociationsPerSource(1))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		c, y, w := sourceNo(1), sourceNo(2), sourceNo(3)
		// Master 1 reconnects from its source.
		first := channel.New(nopStream{}, channel.Config{})
		if _, err := srv.associate(1, first, c); err != nil {
			t.Fatal(err)
		}
		endStream(srv, first)
		if _, err := srv.associate(1, channel.New(nopStream{}, channel.Config{}), c); err != nil {
			t.Fatal(err)
		}
		// Master 2, of source w, connects from y too, then its connection
		// from w ends: once idle by w, its charge follows it to y.
		fromW := channel.New(nopStream{}, channel.Config{})
		if _, err := srv.associate(2, fromW, w); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.associate(2, channel.New(nopStream{}, channel.Config{}), y); err != nil {
			t.Fatal(err)
		}
		endStream(srv, fromW)
		if _, err := srv.associate(3, channel.New(nopStream{}, channel.Config{}), sourceNo(4)); err != nil {
			t.Fatal(err)
		}
		refused := func(m link.Address) int {
			return placeVisitsOf(srv, func() {
				if _, err := srv.associate(m, channel.New(nopStream{}, channel.Config{}), sourceNo(int(m))); err == nil {
					t.Fatalf("master %d served beyond every place", m)
				}
			})
		}
		time.Sleep(srv.idleAge + time.Second)
		if n := refused(10); n != 1 {
			t.Fatalf("the first refused master visited %d associations, want 1 (master 2, charged to y)", n)
		}
		srv.mu.Lock()
		followed := srv.assocs[2] != nil && srv.assocs[2].place.src == y
		srv.mu.Unlock()
		if !followed {
			t.Fatal("master 2's charge did not follow it to y")
		}
		for m := link.Address(11); m <= 13; m++ {
			time.Sleep(srv.idleAge + time.Second)
			n := refused(m)
			if (m == 11 && n > 1) || (m > 11 && n != 0) {
				t.Fatalf("refused master %d visited %d associations", m, n)
			}
		}
	})
}

// TestNewMasterRefusedAfterPlacePasses: charges that follow their masters
// into and out of the source of a new master at each pass give it room and
// take it again; after maxPlacePasses it is refused, no association ends,
// and every source stays within its share.
func TestNewMasterRefusedAfterPlacePasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New(WithMaxAssociations(9), WithMaxAssociationsPerSource(3))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		x, q, s, u := sourceNo(1), sourceNo(2), sourceNo(3), sourceNo(4)
		assoc := func(m link.Address, src source) (*association, *channel.Channel) {
			t.Helper()
			ch := channel.New(nopStream{}, channel.Config{})
			a, err := srv.associate(m, ch, src)
			if err != nil {
				t.Fatal(err)
			}
			return a, ch
		}
		y1, y1ch := assoc(1, q)
		assoc(2, q)
		assoc(3, q)
		y2, y2ch := assoc(4, s)
		assoc(5, s)
		assoc(6, s)
		_, zch := assoc(7, u)
		x2, x2ch := assoc(8, x)
		x3, x3ch := assoc(9, x)
		// Idle from these times, the first first.
		for _, ch := range []*channel.Channel{y1ch, y2ch, zch, x2ch, x3ch} {
			endStream(srv, ch)
			time.Sleep(time.Second)
		}
		time.Sleep(srv.idleAge + time.Second)
		srv.mu.Lock()
		now := time.Now()
		for a, from := range map[*association]source{y1: x, y2: x, x2: q, x3: s} {
			a.place.heard = map[source]time.Time{from: now}
		}
		srv.mu.Unlock()
		if _, err := srv.associate(100, channel.New(nopStream{}, channel.Config{}), x); !errors.Is(err, errTooManyAssociations) {
			t.Fatalf("new master of x: %v, want refused", err)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.assocs) != 9 || srv.limits.reclaimed.Load() != 0 {
			t.Fatalf("%d associations, %d reclaimed; want 9, none", len(srv.assocs), srv.limits.reclaimed.Load())
		}
		want := map[*association]source{y1: x, y2: x, x2: q, x3: s}
		for a, src := range want {
			if a.place.src != src {
				t.Fatalf("master %d charged to %v, want %v", a.master, a.place.src, src)
			}
		}
		for src, n := range srv.assocSources {
			if n > srv.assocShare {
				t.Fatalf("source %v holds %d associations, its share is %d", src, n, srv.assocShare)
			}
		}
	})
}

// TestHeardSourcesIgnoredAndBounded: a frame of its own source, or for an
// association that ended, is not remembered as another source; at most
// maxHeardSources other sources are, the least recently heard forgotten
// first.
func TestHeardSourcesIgnoredAndBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		c := sourceNo(1)
		a, err := srv.associate(1, channel.New(nopStream{}, channel.Config{}), c)
		if err != nil {
			t.Fatal(err)
		}
		srv.heardOther(a, c)
		ended := newAssociation(srv, 2) // not among the server's
		ended.place.charged = true
		srv.heardOther(ended, sourceNo(2))
		srv.mu.Lock()
		if len(a.place.heard) != 0 || len(ended.place.heard) != 0 || srv.assocSources[sourceNo(2)] != 0 {
			srv.mu.Unlock()
			t.Fatalf("heard %v and %v, charged to the other source %d; want none", a.place.heard, ended.place.heard, srv.assocSources[sourceNo(2)])
		}
		srv.mu.Unlock()
		for i := range maxHeardSources + 1 {
			srv.heardOther(a, sourceNo(10+i))
			time.Sleep(time.Second)
		}
		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(a.place.heard) != maxHeardSources {
			t.Fatalf("%d sources remembered, want %d", len(a.place.heard), maxHeardSources)
		}
		if _, ok := a.place.heard[sourceNo(10)]; ok {
			t.Fatal("the source heard first still remembered")
		}
		if _, ok := a.place.heard[sourceNo(10+maxHeardSources)]; !ok {
			t.Fatal("the source heard last not remembered")
		}
	})
}

// TestSessionAttachedAfterReclaim: a session made for an association that
// ended in the meantime is removed and leaves nothing bound to its
// channel; the master's next frame makes a new association.
func TestSessionAttachedAfterReclaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Close() }()
		ch := channel.New(nopStream{}, channel.Config{})
		a, err := srv.associate(1, ch, sourceNo(1))
		if err != nil {
			t.Fatal(err)
		}
		sess := ch.AddSession(channel.SessionConfig{Local: srv.opts.address, Remote: 1})
		srv.mu.Lock()
		r := srv.reclaim(a)
		_, bound := srv.bound[ch]
		srv.mu.Unlock()
		r.report(srv)
		if bound {
			t.Fatal("the channel stays bound to the association that ended")
		}
		if srv.attachSession(a, sess) != nil {
			t.Fatal("a session attached to an association that ended")
		}
		srv.mu.Lock()
		_, bound = srv.bound[ch]
		srv.mu.Unlock()
		if bound || ch.Session(srv.opts.address, 1) != nil {
			t.Fatal("the session of the association that ended was kept")
		}
		b, err := srv.associate(1, ch, sourceNo(1))
		if err != nil || b == a {
			t.Fatalf("the master's next frame: %v, same association %v", err, b == a)
		}
	})
}

// TestSessionAttachedAfterChannelEnded: a session made for an association
// on a channel that ended in the meantime is attached but not recorded:
// the association keeps no session of a channel that ended.
func TestSessionAttachedAfterChannelEnded(t *testing.T) {
	srv, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	ch := channel.New(nopStream{}, channel.Config{})
	a, err := srv.associate(1, ch, sourceNo(1))
	if err != nil {
		t.Fatal(err)
	}
	ch.Start() // its stream ends at once
	<-ch.Done()
	sess := ch.AddSession(channel.SessionConfig{Local: srv.opts.address, Remote: 1})
	if srv.attachSession(a, sess) != sess {
		t.Fatal("the session not attached")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if _, ok := a.place.sessions[ch]; ok {
		t.Fatal("the session of a channel that ended recorded")
	}
}

// TestGroupConnectionRefusedByLaterServerGivesPlacesBack: a group
// connection that one of its servers refuses, its source holding that
// server's share, gives back the places the servers before it took, and
// the error names that server's share.
func TestGroupConnectionRefusedByLaterServerGivesPlacesBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := newSyncServer(t, WithMaxConnections(8), WithAddress(10)) // shares of 1
		second := newSyncServer(t, WithMaxConnections(8), WithAddress(11))
		g, err := NewGroup(first, second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.Close() })
		held := newPlacePeer(t, second.ServeConn, tcpFrom("192.0.2.1", 1))
		synctest.Wait()
		if held.closed() {
			t.Fatal("the source's first connection to the second server refused")
		}
		refused := newPlacePeer(t, g.ServeConn, tcpFrom("192.0.2.1", 2))
		synctest.Wait()
		if !refused.closed() {
			t.Fatal("a group connection served beyond the second server's share")
		}
		err = <-refused.served
		if !errors.Is(err, dnp3.ErrRefused) || err.Error() != errSourceConnections.Error() {
			t.Fatalf("ServeConn: %v, want the refusal per source", err)
		}
		src := sourceOf(tcpFrom("192.0.2.1", 2))
		first.mu.Lock()
		n := first.connSources[src]
		first.mu.Unlock()
		if n != 0 {
			t.Fatalf("the first server counts %d connections of the source, want none", n)
		}
		served := newPlacePeer(t, first.ServeConn, tcpFrom("192.0.2.1", 3))
		synctest.Wait()
		if served.closed() {
			t.Fatal("the first server's place of the source not given back")
		}
	})
}
