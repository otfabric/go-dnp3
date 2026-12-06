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
	// maxHeardSources, the least recently heard forgotten first.
	heard map[source]time.Time
	// streams are the stream channels bound to it that have not ended,
	// with the source of each; sessions its sessions on the channels bound
	// to it, stream and datagram, once added (sessionBound). Only the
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
		// maxPlacePasses times (each pass scans the associations once);
		// then the master is refused.
		for pass := 0; ; pass++ {
			if pass >= maxPlacePasses {
				s.mu.Unlock()
				s.limits.associations.Add(1)
				return nil, errTooManyAssociations
			}
			if s.assocSources[src] >= s.assocShare {
				// The source holds its share: one of its own associations
				// that may give its place gives it to its new master. One
				// whose master is live from another source with room is
				// charged to that source instead, which gives src room.
				var v *association
				if at, ok := s.sourceReclaimAfter[src]; !ok || !now.Before(at) {
					v = s.reclaimable(now, &src)
				}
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
				if s.follow(v, now) {
					// Room made by a later follow of the same scan.
					continue
				}
				gone = s.reclaim(v)
				break
			}
			if len(s.assocs) < s.maxAssocs {
				break
			}
			var v *association
			if s.reclaimAfter.IsZero() || !now.Before(s.reclaimAfter) {
				v = s.reclaimable(now, nil)
			}
			if s.assocSources[src] >= s.assocShare {
				// A charge followed its master to src: src's share again.
				continue
			}
			if v == nil {
				s.mu.Unlock()
				s.limits.associations.Add(1)
				return nil, errTooManyAssociations
			}
			if s.follow(v, now) {
				continue
			}
			gone = s.reclaim(v)
			break
		}
		a = newAssociation(s, m)
		a.place.charged, a.place.src, a.place.owner = true, src, s.ownerOf(a, src)
		s.assocSources[src]++
		s.chargeTo(a, src)
		s.start(a, now)
		s.mayIdleAt(src, now)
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
		// Live from now: its session is added next (sessionBound).
		if !p.charged || src == p.src {
			p.live = now
		}
	} else {
		if p.streams == nil {
			p.streams = map[*channel.Channel]source{}
		}
		p.streams[ch] = src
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

// maxPlacePasses bounds the passes of associate over the associations for
// one new master.
const maxPlacePasses = 4

// maxHeardSources bounds the other sources an association remembers its
// master was heard from over datagrams (LIMITATIONS.md).
const maxHeardSources = 16

// chargeTo and unchargeFrom keep chargedBy: a is charged to src. The
// caller holds s.mu.
func (s *Server) chargeTo(a *association, src source) {
	set := s.chargedBy[src]
	if set == nil {
		set = map[*association]struct{}{}
		s.chargedBy[src] = set
	}
	set[a] = struct{}{}
}

func (s *Server) unchargeFrom(a *association, src source) {
	if set := s.chargedBy[src]; set != nil {
		delete(set, a)
		if len(set) == 0 {
			delete(s.chargedBy, src)
			delete(s.sourceReclaimAfter, src)
		}
	}
}

// mayIdleAt records that an association charged to src was live at t, and
// may be idle for the idle age from t + idle age: reclaimAfter, and src's,
// are lowered to it. The caller holds s.mu.
func (s *Server) mayIdleAt(src source, t time.Time) {
	at := t.Add(s.idleAge)
	if !s.reclaimAfter.IsZero() && at.Before(s.reclaimAfter) {
		s.reclaimAfter = at
	}
	if cur, ok := s.sourceReclaimAfter[src]; ok && at.Before(cur) {
		s.sourceReclaimAfter[src] = at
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
// (heardOther) within the idle age, the most recent first. It reports
// whether it did. The caller holds s.mu.
func (s *Server) follow(a *association, now time.Time) bool {
	p := &a.place
	for _, src := range p.streams {
		if src != p.src && s.moveCharge(a, src, now) {
			return true
		}
	}
	type heardAt struct {
		src source
		at  time.Time
	}
	var buf [maxHeardSources]heardAt
	recent := buf[:0]
	for src, at := range p.heard {
		if src != p.src && now.Sub(at) < s.idleAge {
			recent = append(recent, heardAt{src, at})
		}
	}
	slices.SortFunc(recent, func(x, y heardAt) int { return y.at.Compare(x.at) })
	for _, h := range recent {
		if s.moveCharge(a, h.src, now) {
			return true
		}
	}
	return false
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
	old := a.place.src
	s.assocSources.give(old)
	s.unchargeFrom(a, old)
	delete(s.sourceReclaimAfter, old) // it has room now
	a.place.src, a.place.owner = src, s.ownerOf(a, src)
	a.place.heard = nil
	s.assocSources[src]++
	s.chargeTo(a, src)
	a.place.live = now
	s.mayIdleAt(src, now)
	for ch, sess := range a.place.sessions {
		if ch.Datagram() {
			sess.SetOwner(a.place.owner)
		}
	}
	return true
}

// sessionBound records sess, a's session on its channel: on a datagram
// channel the frames of a's source keep a live (Session.OwnerHeard), and a
// reclaimed association removes its sessions, so that the next frame of
// its master on each channel makes a new one, or is refused. It reports
// false, and removes sess, when a ended after it was bound (reclaim): the
// frame in hand is dropped and the master's next frame binds again.
func (s *Server) sessionBound(a *association, sess *channel.Session) bool {
	ch := sess.Channel()
	s.mu.Lock()
	if !s.closed && s.assocs[a.master] != a {
		s.bound[ch] = slices.DeleteFunc(s.bound[ch], func(x *association) bool { return x == a })
		if len(s.bound[ch]) == 0 {
			delete(s.bound, ch)
		}
		s.mu.Unlock()
		sess.Remove()
		return false
	}
	select {
	case <-ch.Done():
		// Ended: unbindLocked forgets it, or has.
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
	return true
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
		if sess, ok := p.sessions[ch]; ok && ch.Datagram() {
			var h time.Time
			if p.charged {
				h = sess.OwnerHeard()
			} else {
				h, _ = sess.HeardFrom()
			}
			if h.After(p.live) {
				p.live = h
			}
		}
		delete(p.sessions, ch)
	}
	for _, a := range s.bound[ch] {
		if a.place.charged {
			s.mayIdleAt(a.place.src, now)
		}
	}
	delete(s.bound, ch)
}

// lastLive returns when a was last known to have a live connection of its
// source, and whether it has one now: a stream channel of its source bound
// to it that has not ended (any, when a is charged to no source). The
// caller holds s.mu.
func (a *association) lastLive() (time.Time, bool) {
	p := &a.place
	if p.liveStream() {
		return time.Time{}, true
	}
	live := p.live
	for ch, sess := range p.sessions {
		if !ch.Datagram() {
			continue
		}
		var h time.Time
		if p.charged {
			h = sess.OwnerHeard()
		} else {
			h, _ = sess.HeardFrom()
		}
		if h.After(live) {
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
// least recently, the older first. A scan of every association that finds
// none sets reclaimAfter: until then, or a change that may make one idle
// sooner (mayIdleAt), none is scanned again. The caller holds s.mu.
func (s *Server) reclaimable(now time.Time, of *source) *association {
	var victim *association
	var victimLive time.Time
	next := now.Add(100 * 365 * 24 * time.Hour) // none may idle before a change
	consider := func(a *association) {
		s.placeVisits++
		live, isLive := a.lastLive()
		if isLive {
			return // its connection's end lowers reclaimAfter
		}
		if now.Sub(live) < s.idleAge {
			if at := live.Add(s.idleAge); at.Before(next) {
				next = at
			}
			return
		}
		if s.follow(a, now) {
			if at := now.Add(s.idleAge); at.Before(next) {
				next = at
			}
			return
		}
		if victim == nil || live.Before(victimLive) || (live.Equal(victimLive) && a.place.seq < victim.place.seq) {
			victim, victimLive = a, live
		}
	}
	if of != nil {
		for a := range s.chargedBy[*of] {
			consider(a)
		}
		if victim == nil && s.assocSources[*of] >= s.assocShare {
			s.sourceReclaimAfter[*of] = next
		} else {
			delete(s.sourceReclaimAfter, *of)
		}
		return victim
	}
	for _, a := range s.assocs {
		if a.place.charged {
			consider(a)
		}
	}
	if victim == nil {
		s.reclaimAfter = next
	} else {
		s.reclaimAfter = time.Time{}
	}
	return victim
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
	s.unchargeFrom(a, a.place.src)
	for key, f := range s.freezes {
		if f.owner == a {
			s.cancelFreeze(key)
		}
	}
	r := &reclaimed{a: a, events: a.events.len()}
	unbound := func(ch *channel.Channel) {
		s.bound[ch] = slices.DeleteFunc(s.bound[ch], func(x *association) bool { return x == a })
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
	s.limits.reclaimedEvents.Add(uint64(r.events))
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
	s.observe(SecurityEvent{Kind: EventAssociationReclaimed, Master: r.a.master, DroppedEvents: uint64(r.events), Err: errReclaimed})
}
