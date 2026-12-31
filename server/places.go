// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/link"
)

// The errors a frame of a new master gets when no association is made for
// it.
var (
	// errTooManyAssociations: the server holds WithMaxAssociations
	// associations, and none may give its place (WithAssociationIdleAge).
	errTooManyAssociations = errors.New("server: frame of a new master dropped: the outstation holds as many associations as WithMaxAssociations allows")
	// errSourceAssociations: the source of the frame holds its share
	// (WithMaxAssociationsPerSource).
	errSourceAssociations = fmt.Errorf("%w: frame of a new master dropped: its source holds as many associations as WithMaxAssociationsPerSource allows", dnp3.ErrRefused)
)

// errReclaimed is the reason of an EventAssociationReclaimed.
var errReclaimed = errors.New("server: association ended to give its place to a new master: no live connection for WithAssociationIdleAge")

// placeState is what the server knows of an association's places, guarded
// by Server.mu.
type placeState struct {
	// charged: a master's frame made the association, which is charged to
	// src (WithMaxAssociationsPerSource) and may be reclaimed. The
	// associations of WithMasters are not.
	charged bool
	src     source
	// owner matches the datagram senders of src: only their frames keep
	// a charged association live on a datagram channel (OwnerHeard).
	owner *channel.Owner
	// heard are the other sources that its master was heard from on a
	// datagram channel, with when (those within the idle age count):
	// where its charge may follow once it is idle by src (follow). At most
	// maxHeardSources, the least recently heard forgotten first. A move of
	// its charge keeps them: those heard before it are past the idle age
	// by the time it is idle again.
	heard map[source]time.Time
	// streams are the stream channels bound to it that have not ended,
	// with the source of each; sessions its sessions on the channels bound
	// to it, stream and datagram, once added (attachSession). Only the
	// connections of the source it is charged to keep a charged
	// association live.
	streams  map[*channel.Channel]source
	sessions map[*channel.Channel]*channel.Session
	// live is when it was last known to have a live connection of its
	// source: when it was made or its charge moved, its source's last stream
	// connection ended, or a datagram channel of its source was bound to it.
	// A datagram session's OwnerHeard is later when its master was heard
	// since from its source.
	live time.Time
	// seq numbers the associations in the order they were made: the older
	// gives its place first among those live at the same time.
	seq uint64
	// idleAt is the earliest it may be idle by its source for the idle
	// age, its key in the idle queues of the server, and qi and sqi its
	// positions in the queue of all associations and in its source's
	// (idleQueue). A charged association is in both unless a stream
	// connection of its source keeps it live: the end of the last one puts
	// it back (unbindLocked). One whose charge followed its master to the
	// source of a stream bound to it is put in them, and taken out when it
	// reaches their front (reclaimable).
	idleAt  time.Time
	qi, sqi int
}

// limitCounts counts what the limits of the outstation refused or
// reclaimed since New.
type limitCounts struct {
	connections, connectionsPerSource   atomic.Uint64
	associations, associationsPerSource atomic.Uint64
	reclaimed, reclaimedEvents          atomic.Uint64
}

// LimitStats counts what the outstation's limits refused, and the
// associations that gave their place to a new master, since New. Since
// v1.25.0.
type LimitStats struct {
	// ConnectionsRefused counts the connections closed at once because the
	// server held WithMaxConnections connections; ConnectionsRefusedPerSource
	// those closed because their source held its share
	// (WithMaxConnectionsPerSource).
	ConnectionsRefused, ConnectionsRefusedPerSource uint64
	// AssociationsRefused counts the frames of new masters dropped because
	// every association place was taken and none could be given
	// (WithMaxAssociations, WithAssociationIdleAge);
	// AssociationsRefusedPerSource those dropped because their source held
	// its share (WithMaxAssociationsPerSource).
	AssociationsRefused, AssociationsRefusedPerSource uint64
	// AssociationsReclaimed counts the associations that ended to give
	// their place to a new master, and EventsDropped the buffered events
	// they had (EventAssociationReclaimed).
	AssociationsReclaimed, EventsDropped uint64
}

func (c *limitCounts) stats() LimitStats {
	return LimitStats{
		ConnectionsRefused:           c.connections.Load(),
		ConnectionsRefusedPerSource:  c.connectionsPerSource.Load(),
		AssociationsRefused:          c.associations.Load(),
		AssociationsRefusedPerSource: c.associationsPerSource.Load(),
		AssociationsReclaimed:        c.reclaimed.Load(),
		EventsDropped:                c.reclaimedEvents.Load(),
	}
}

// LimitStats returns what the server's limits refused, and the
// associations that gave their place, since New. Since v1.25.0.
func (s *Server) LimitStats() LimitStats { return s.limits.stats() }

// frameRemote is the address the frame ch is reading came from: the
// datagram's sender on a datagram channel, else the remote of the stream.
func frameRemote(ch *channel.Channel) net.Addr {
	if ch.Datagram() {
		return ch.Peer()
	}
	return ch.Remote()
}

// configure makes the association of master m of WithMasters, which exists
// from New until Close: it is charged to no source and never reclaimed.
func (s *Server) configure(m link.Address) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.assocs[m]; !ok {
		s.start(newAssociation(s, m), time.Now())
	}
}

// start adds a to the associations and starts it. The caller holds s.mu.
func (s *Server) start(a *association, now time.Time) {
	s.placeSeq++
	a.place.seq = s.placeSeq
	a.place.live = now
	s.assocs[a.master] = a
	s.wg.Add(1)
	go a.run()
}

// associate returns the association of master m, bound to ch (bindLocked),
// and makes it when there is none, charged to src: the source of the
// frame on ch that names m. It returns nil once the server is closed.
//
// A new master beyond the share of src gets errSourceAssociations. When
// every place is taken, the association that may give its place
// (reclaimable) and was live least recently ends for it (reclaim); when
// none may, the master gets errTooManyAssociations. Either way the frame is
// dropped before an association, or anything else, is made for it, and
// counted.
func (s *Server) associate(m link.Address, ch *channel.Channel, src source) (*association, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil
	}
	now := time.Now()
	a, ok := s.assocs[m]
	var gone *reclaimed
	if !ok {
		// reclaimable may charge an idle association to the source its
		// master is live from (follow), src among them: the share and the
		// total are checked again when a follow changed them, at most
		// maxPlacePasses times; then the master is refused.
		for pass := 0; ; pass++ {
			if pass >= s.placePasses {
				s.mu.Unlock()
				s.limits.associations.Add(1)
				return nil, errTooManyAssociations
			}
			if s.assocSources[src] >= s.assocShare {
				// The source holds its share: one of its own associations
				// that may give its place gives it to its new master. One
				// whose master is live from another source with room is
				// charged to that source instead, which gives src room.
				v := s.reclaimable(now, &src)
				if s.assocSources[src] < s.assocShare {
					// A charge of src followed its master to another
					// source: src has room, and none of its own ends.
					continue
				}
				if v == nil {
					s.mu.Unlock()
					s.limits.associationsPerSource.Add(1)
					return nil, errSourceAssociations
				}
				gone = s.reclaim(v)
				break
			}
			if len(s.assocs) < s.maxAssocs {
				break
			}
			v := s.reclaimable(now, nil)
			if s.assocSources[src] >= s.assocShare {
				// A charge followed its master to src: src's share again.
				continue
			}
			if v == nil {
				s.mu.Unlock()
				s.limits.associations.Add(1)
				return nil, errTooManyAssociations
			}
			gone = s.reclaim(v)
			break
		}
		a = newAssociation(s, m)
		a.place.charged, a.place.src, a.place.owner = true, src, s.ownerOf(a, src)
		s.assocSources[src]++
		s.start(a, now)
		if ch.Datagram() {
			s.track(a, now)
		}
	}
	s.bindLocked(a, ch, src, now)
	s.mu.Unlock()
	gone.report(s)
	return a, nil
}

// bindLocked records that ch, from src, is bound to a. Only connections
// of the source a is charged to keep it live: a stream channel until it
// ends, a datagram channel from now and then while its master is heard on
// it from that source. A connection of another source is bound, and
// served, but keeps no place and moves no charge while a is live: no
// source holds more places live than its share, and none decides when
// another's association may give its place. Once a has been idle for the
// idle age, its charge may follow its master to that source (follow). The
// caller holds s.mu.
func (s *Server) bindLocked(a *association, ch *channel.Channel, src source, now time.Time) {
	// A channel's reader binds each master once (the frames of a bound
	// master go to its session), so ch is not among a's yet.
	p := &a.place
	if ch.Datagram() {
		// Live from now: its session is added next (attachSession).
		if !p.charged || src == p.src {
			p.live = now
		}
	} else {
		if p.streams == nil {
			p.streams = map[*channel.Channel]source{}
		}
		p.streams[ch] = src
		if p.charged && src == p.src {
			s.untrack(a) // live until a stream of its source ends
		}
	}
	s.bound[ch] = append(s.bound[ch], a)
}

// liveStream reports whether a stream connection that keeps the
// association live is bound to it: any, when it is charged to no source,
// else one of its source. The caller holds s.mu.
func (p *placeState) liveStream() bool {
	for _, src := range p.streams {
		if !p.charged || src == p.src {
			return true
		}
	}
	return false
}

// maxPlacePasses bounds the passes of associate for one new master: the
// times a follow may give it room before it is refused.
const maxPlacePasses = 4

// maxHeardSources bounds the other sources an association remembers its
// master was heard from over datagrams (LIMITATIONS.md).
const maxHeardSources = 16

// track puts a, charged to a source, in the idle queues for when it may
// be idle at the earliest: the idle age after at, when it was last live.
// untrack takes it out. The caller holds s.mu.
func (s *Server) track(a *association, at time.Time) {
	a.place.idleAt = at.Add(s.idleAge)
	s.idleQ.set(a)
	q := s.srcIdleQ[a.place.src]
	if q == nil {
		q = &idleQueue{}
		s.srcIdleQ[a.place.src] = q
	}
	q.set(a)
}

func (s *Server) untrack(a *association) {
	s.idleQ.remove(a)
	if q := s.srcIdleQ[a.place.src]; q != nil {
		q.remove(a)
		if q.Len() == 0 {
			delete(s.srcIdleQ, a.place.src)
		}
	}
}

// ownerOf returns the owner of the datagram sessions of a, charged to
// src: the senders of src keep a live; a frame of another sender is
// heardOther.
func (s *Server) ownerOf(a *association, src source) *channel.Owner {
	return &channel.Owner{
		Match: func(from net.Addr) bool { return sourceOf(from) == src },
		Other: func(from net.Addr) { s.heardOther(a, sourceOf(from)) },
	}
}

// heardOther records that a's master was heard on a datagram channel from
// src, not the source a is charged to: a's charge follows it there once a
// is idle by its own source for the idle age, now if it is, else when a
// place is needed (follow), when src then has room (moveCharge). The
// maxHeardSources sources heard most recently are remembered. It runs on
// the channel's reader.
func (s *Server) heardOther(a *association, src source) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &a.place
	if s.closed || s.assocs[a.master] != a || !p.charged || src == p.src {
		return
	}
	now := time.Now()
	if live, isLive := a.lastLive(); !isLive && now.Sub(live) >= s.idleAge && s.moveCharge(a, src, now) {
		return
	}
	if p.heard == nil {
		p.heard = map[source]time.Time{}
	}
	if _, ok := p.heard[src]; !ok && len(p.heard) >= maxHeardSources {
		var oldest source
		var at time.Time
		for k, t := range p.heard {
			if at.IsZero() || t.Before(at) {
				oldest, at = k, t
			}
		}
		delete(p.heard, oldest)
	}
	p.heard[src] = now
}

// follow charges a, which has been idle by its own source for the idle
// age, to the source of a connection that is live on it now, when that
// source has room (moveCharge): a master that came back from another
// address keeps its association. A stream connection bound to a is live
// until it ends; over datagrams, each source its master was heard from
// (heardOther) within the idle age, the most recent first. With room, a
// source at its share is given room when its association that may be
// idle first follows its own master elsewhere (makeRoom). It reports
// whether it did. The caller holds s.mu.
func (s *Server) follow(a *association, now time.Time, room bool) bool {
	p := &a.place
	var buf [maxHeardSources + 4]source
	targets := buf[:0]
	for _, src := range p.streams {
		if src != p.src && !slices.Contains(targets, src) {
			targets = append(targets, src)
		}
	}
	type heardAt struct {
		src source
		at  time.Time
	}
	var hbuf [maxHeardSources]heardAt
	recent := hbuf[:0]
	for src, at := range p.heard {
		if src != p.src && now.Sub(at) < s.idleAge && !slices.Contains(targets, src) {
			recent = append(recent, heardAt{src, at})
		}
	}
	slices.SortFunc(recent, func(x, y heardAt) int { return y.at.Compare(x.at) })
	for _, h := range recent {
		targets = append(targets, h.src)
	}
	for _, src := range targets {
		if s.moveCharge(a, src, now) {
			return true
		}
	}
	if !room {
		return false
	}
	for _, src := range targets {
		if s.assocSources[src] >= s.assocShare && s.makeRoom(src, now) && s.moveCharge(a, src, now) {
			return true
		}
	}
	return false
}

// makeRoom gives src room for one more association when its association
// that may be idle first is idle and its charge follows its own master
// elsewhere (follow, without making room in turn). The caller holds s.mu.
func (s *Server) makeRoom(src source, now time.Time) bool {
	q := s.srcIdleQ[src]
	for {
		b := q.front()
		if b == nil || b.place.idleAt.After(now) {
			return false
		}
		s.placeVisits++
		live, isLive := b.lastLive()
		switch {
		case isLive:
			s.untrack(b)
		case !live.Add(s.idleAge).Equal(b.place.idleAt):
			s.track(b, live)
		default:
			return s.follow(b, now, false)
		}
	}
}

// moveCharge charges a to src, live from now, when src has room for it: an
// association place within WithMaxAssociationsPerSource and a's
// FREEZE_AT_TIME schedules within the source's share of them. Its datagram
// sessions count the frames of src from now. It reports whether it did.
// The caller holds s.mu.
func (s *Server) moveCharge(a *association, src source, now time.Time) bool {
	if s.assocSources[src] >= s.assocShare {
		return false
	}
	mine, theirs := 0, 0
	for _, f := range s.freezes {
		switch {
		case f.owner == a:
			mine++
		case f.owner != nil && f.owner.place.charged && f.owner.place.src == src:
			theirs++
		}
	}
	if mine+theirs > s.freezeShare {
		return false
	}
	s.assocSources.give(a.place.src)
	s.untrack(a)
	a.place.src, a.place.owner = src, s.ownerOf(a, src)
	s.assocSources[src]++
	a.place.live = now
	s.track(a, now)
	for ch, sess := range a.place.sessions {
		if ch.Datagram() {
			sess.SetOwner(a.place.owner)
		}
	}
	return true
}

// attachSession records sess, a's session on its channel, and attaches it
// to a: on a datagram channel the frames of a's source keep a live
// (Session.OwnerHeard), and a reclaimed association removes its sessions,
// so that the next frame of its master on each channel makes a new one,
// or is refused. It returns sess, or nil, and removes sess, when a ended
// after it was bound (reclaim): the frame in hand is dropped and the
// master's next frame binds again.
func (s *Server) attachSession(a *association, sess *channel.Session) *channel.Session {
	ch := sess.Channel()
	s.mu.Lock()
	if !s.closed && s.assocs[a.master] != a {
		s.bound[ch] = slices.DeleteFunc(s.bound[ch], func(x *association) bool { return x == a })
		if len(s.bound[ch]) == 0 {
			delete(s.bound, ch)
		}
		s.mu.Unlock()
		sess.Remove()
		return nil
	}
	select {
	case <-ch.Done():
		// Ended: unbindLocked forgets its bindings, or has; the session
		// is not recorded.
	default:
		p := &a.place
		if p.sessions == nil {
			p.sessions = map[*channel.Channel]*channel.Session{}
		}
		p.sessions[ch] = sess
		if p.charged && ch.Datagram() {
			sess.SetOwner(p.owner)
		}
	}
	s.mu.Unlock()
	a.attach(sess)
	return sess
}

// unbindLocked forgets ch, which ended, in the associations bound to it:
// an association whose last stream connection of its source it was is
// live until now, and one on a datagram channel keeps when its master was
// last heard on it from its source. The caller holds s.mu.
func (s *Server) unbindLocked(ch *channel.Channel, now time.Time) {
	for _, a := range s.bound[ch] {
		p := &a.place
		if src, ok := p.streams[ch]; ok {
			delete(p.streams, ch)
			if (!p.charged || src == p.src) && !p.liveStream() {
				p.live = now
			}
		}
		if sess, ok := p.sessions[ch]; ok && p.charged {
			if h := sess.OwnerHeard(); h.After(p.live) {
				p.live = h
			}
		}
		delete(p.sessions, ch)
	}
	for _, a := range s.bound[ch] {
		if a.place.charged && !a.place.liveStream() {
			s.track(a, a.place.live)
		}
	}
	delete(s.bound, ch)
}

// lastLive returns when a, charged to a source, was last known to have a
// live connection of its source, and whether it has one now: a stream
// channel of its source bound to it that has not ended. Its master's frames
// from its source on a datagram channel count (Session.OwnerHeard). The
// caller holds s.mu.
func (a *association) lastLive() (time.Time, bool) {
	p := &a.place
	if p.liveStream() {
		return time.Time{}, true
	}
	live := p.live
	for _, sess := range p.sessions {
		if h := sess.OwnerHeard(); h.After(live) {
			live = h
		}
	}
	return live, false
}

// reclaimable returns the association that gives its place to a new master
// at now, or nil: of those a frame made (charged to *of, when of is not
// nil) that have had no live connection of their source for
// WithAssociationIdleAge, and whose master is not live now from another
// source with room for it (follow, which charges it there), the one live
// least recently, the older first. It takes them from the front of the
// idle queue (all associations, or of's): one whose key was early is put
// back for when it may be idle, one a stream connection of its source
// keeps live (its charge followed its master to that stream's source) is
// taken out until that connection ends. One that is in the application's
// code (a handler or a decision hook that has not returned, abandoned or
// not), or that has an open file, counts as live now: it is put back for
// WithAssociationIdleAge from now, so that its goroutines stay charged to
// its place and its master keeps its account of abandoned decisions
// (CONC-R02 requirements 3 and 4). The caller holds s.mu.
func (s *Server) reclaimable(now time.Time, of *source) *association {
	q := &s.idleQ
	if of != nil {
		q = s.srcIdleQ[*of]
	}
	for {
		a := q.front()
		if a == nil || a.place.idleAt.After(now) {
			return nil
		}
		s.placeVisits++
		live, isLive := a.lastLive()
		switch {
		case isLive:
			s.untrack(a)
		case a.inApp.Load() > 0 || a.openFiles.Load() > 0:
			s.track(a, now)
		case !live.Add(s.idleAge).Equal(a.place.idleAt):
			s.track(a, live)
		case !s.follow(a, now, true):
			return a
		}
	}
}

// reclaimed is what reclaim ended, to be reported after s.mu.
type reclaimed struct {
	a        *association
	events   int
	sessions []*channel.Session
}

// reclaim ends a to give its place to a new master: it leaves the
// associations, its source's charge and its FREEZE_AT_TIME schedules are
// given back, and its buffered events are dropped and counted. The caller
// holds s.mu; report reports it, and removes its sessions on every channel
// bound to it, after s.mu: the next frame of its master on a channel makes
// a new association or is refused. A frame in flight as it ends is lost.
func (s *Server) reclaim(a *association) *reclaimed {
	delete(s.assocs, a.master)
	s.assocSources.give(a.place.src)
	s.untrack(a)
	for key, f := range s.freezes {
		if f.owner == a {
			s.cancelFreeze(key)
		}
	}
	r := &reclaimed{a: a, events: a.events.len()}
	unbound := func(ch *channel.Channel) {
		s.bound[ch] = slices.DeleteFunc(s.bound[ch], func(x *association) bool { return x == a })
		if len(s.bound[ch]) == 0 {
			delete(s.bound, ch)
		}
	}
	for ch := range a.place.streams {
		unbound(ch)
	}
	for ch, sess := range a.place.sessions {
		unbound(ch)
		r.sessions = append(r.sessions, sess)
	}
	a.place.streams, a.place.sessions = nil, nil
	s.limits.reclaimed.Add(1)
	s.limits.reclaimedEvents.Add(uint64(max(r.events, 0)))
	a.close()
	return r
}

// report reports what reclaim ended; a nil r reports nothing.
func (r *reclaimed) report(s *Server) {
	if r == nil {
		return
	}
	for _, sess := range r.sessions {
		sess.Remove()
	}
	s.log.Info("association ended to give its place to a new master", "master", r.a.master, "events_dropped", r.events, "idle_age", s.idleAge)
	s.observe(SecurityEvent{Kind: EventAssociationReclaimed, Master: r.a.master, DroppedEvents: uint64(max(r.events, 0)), Err: errReclaimed})
}
