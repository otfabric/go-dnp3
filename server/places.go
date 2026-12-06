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
	// streams are the stream channels bound to it that have not ended,
	// datagrams the datagram channels, with the session on each (nil until
	// it is added).
	streams   map[*channel.Channel]struct{}
	datagrams map[*channel.Channel]*channel.Session
	// live is when it was last known to have a live connection: when it was
	// made, a stream connection of it ended, or a datagram channel was bound
	// to it. A datagram session's Heard is later when its master was heard
	// since.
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
		if s.assocSources[src] >= s.assocShare {
			s.mu.Unlock()
			s.limits.associationsPerSource.Add(1)
			return nil, errSourceAssociations
		}
		if len(s.assocs) >= s.maxAssocs {
			v := s.reclaimable(now)
			if v == nil {
				s.mu.Unlock()
				s.limits.associations.Add(1)
				return nil, errTooManyAssociations
			}
			gone = s.reclaim(v)
		}
		a = newAssociation(s, m)
		a.place.charged, a.place.src = true, src
		s.assocSources[src]++
		s.start(a, now)
	}
	s.bindLocked(a, ch, now)
	s.mu.Unlock()
	gone.report(s)
	return a, nil
}

// bindLocked records that ch is bound to a: a stream channel keeps it live
// until it ends; a datagram channel makes it live now, and then while its
// master is heard on it. The caller holds s.mu.
func (s *Server) bindLocked(a *association, ch *channel.Channel, now time.Time) {
	// A channel's reader binds each master once (the frames of a bound
	// master go to its session), so ch is not among a's yet.
	p := &a.place
	if ch.Datagram() {
		// Live from now: its session is added next (sessionBound).
		p.live = now
	} else {
		if p.streams == nil {
			p.streams = map[*channel.Channel]struct{}{}
		}
		p.streams[ch] = struct{}{}
	}
	s.bound[ch] = append(s.bound[ch], a)
}

// sessionBound records sess, a's session on a datagram channel: its
// master's frames keep a live (Session.Heard), and a reclaimed association
// removes it, so that the next frame of that master makes a new one.
func (s *Server) sessionBound(a *association, sess *channel.Session) {
	if !sess.Channel().Datagram() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.place.datagrams == nil {
		a.place.datagrams = map[*channel.Channel]*channel.Session{}
	}
	a.place.datagrams[sess.Channel()] = sess
}

// unbindLocked forgets ch, which ended, in the associations bound to it:
// an association whose last stream connection it was is live until now.
// The caller holds s.mu.
func (s *Server) unbindLocked(ch *channel.Channel, now time.Time) {
	for _, a := range s.bound[ch] {
		p := &a.place
		if _, ok := p.streams[ch]; ok {
			delete(p.streams, ch)
			if len(p.streams) == 0 {
				p.live = now
			}
		}
		delete(p.datagrams, ch)
	}
	delete(s.bound, ch)
}

// lastLive returns when a was last known to have a live connection, and
// whether it has one now: a stream channel bound to it that has not ended.
// The caller holds s.mu.
func (a *association) lastLive() (time.Time, bool) {
	p := &a.place
	if len(p.streams) > 0 {
		return time.Time{}, true
	}
	live := p.live
	for _, sess := range p.datagrams {
		if h := sess.Heard(); h.After(live) {
			live = h
		}
	}
	return live, false
}

// reclaimable returns the association that gives its place to a new master
// at now, or nil: of those a frame made that have had no live connection
// for WithAssociationIdleAge, the one live least recently, the older first.
// The caller holds s.mu.
func (s *Server) reclaimable(now time.Time) *association {
	var victim *association
	var victimLive time.Time
	for _, a := range s.assocs {
		if !a.place.charged {
			continue
		}
		live, isLive := a.lastLive()
		if isLive || now.Sub(live) < s.idleAge {
			continue
		}
		if victim == nil || live.Before(victimLive) || (live.Equal(victimLive) && a.place.seq < victim.place.seq) {
			victim, victimLive = a, live
		}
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
// holds s.mu; report reports it, and removes its sessions on the datagram
// channels, after s.mu.
func (s *Server) reclaim(a *association) *reclaimed {
	delete(s.assocs, a.master)
	s.assocSources.give(a.place.src)
	for key, f := range s.freezes {
		if f.owner == a {
			s.cancelFreeze(key)
		}
	}
	r := &reclaimed{a: a, events: a.events.len()}
	for ch, sess := range a.place.datagrams {
		s.bound[ch] = slices.DeleteFunc(s.bound[ch], func(x *association) bool { return x == a })
		r.sessions = append(r.sessions, sess)
	}
	a.place.datagrams = nil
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
