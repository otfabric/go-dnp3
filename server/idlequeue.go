// SPDX-License-Identifier: MIT

package server

import "container/heap"

// idleQueue orders associations a frame made by when they may first be
// idle by their source for the idle age (placeState.idleAt), the older
// first among those at the same time. An association's idleAt is never
// later than when it is idle: liveness only moves later, so a key read
// earlier is a lower bound, made exact when it reaches the front
// (Server.reclaimable). The server keeps one queue of all of them and one
// per source; the caller holds Server.mu.
type idleQueue struct {
	items []*association
	// global selects the position each item keeps: placeState.qi in the
	// queue of all associations, placeState.sqi in a source's.
	global bool
}

// pos is where a is in q, plus one; 0 when a is not in q.
func (q *idleQueue) pos(a *association) *int {
	if q.global {
		return &a.place.qi
	}
	return &a.place.sqi
}

func (q *idleQueue) Len() int { return len(q.items) }

func (q *idleQueue) Less(i, j int) bool {
	x, y := &q.items[i].place, &q.items[j].place
	if c := x.idleAt.Compare(y.idleAt); c != 0 {
		return c < 0
	}
	return x.seq < y.seq
}

func (q *idleQueue) Swap(i, j int) {
	q.items[i], q.items[j] = q.items[j], q.items[i]
	*q.pos(q.items[i]) = i + 1
	*q.pos(q.items[j]) = j + 1
}

func (q *idleQueue) Push(x any) {
	a := x.(*association)
	q.items = append(q.items, a)
	*q.pos(a) = len(q.items)
}

func (q *idleQueue) Pop() any {
	n := len(q.items) - 1
	a := q.items[n]
	q.items[n] = nil
	q.items = q.items[:n]
	*q.pos(a) = 0
	return a
}

// set puts a in q, or moves it, for its idleAt.
func (q *idleQueue) set(a *association) {
	if i := *q.pos(a); i > 0 {
		heap.Fix(q, i-1)
		return
	}
	heap.Push(q, a)
}

// remove takes a out of q when it is in it.
func (q *idleQueue) remove(a *association) {
	if i := *q.pos(a); i > 0 {
		heap.Remove(q, i-1)
	}
}

// front is the association that may be idle first, or nil.
func (q *idleQueue) front() *association {
	if q == nil || len(q.items) == 0 {
		return nil
	}
	return q.items[0]
}
