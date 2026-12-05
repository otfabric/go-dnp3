// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/logx"
)

// PointType is a kind of point in the [Database].
type PointType uint8

// Point types.
const (
	BinaryInput PointType = iota
	DoubleBitInput
	BinaryOutput
	Counter
	FrozenCounter
	AnalogInput
	FrozenAnalogInput
	AnalogOutput
	OctetString
	// SecurityStatistic are the Secure Authentication statistics (group
	// 121, events group 122). The outstation keeps them per association
	// when secure authentication is on; they cannot be added to the
	// database.
	SecurityStatistic
	// BinaryOutputCommand and AnalogOutputCommand are the command events
	// (groups 13 and 43) of the outputs whose PointConfig has a
	// CommandEventClass. They have no static objects and cannot be added
	// to the database.
	BinaryOutputCommand
	AnalogOutputCommand
	// TimeAndInterval are indexed absolute times with an interval (g50v4,
	// app.AbsoluteTime with Units), for example a schedule. They have no
	// events and no class.
	TimeAndInterval
	// fileStatusEvent are the file transport status events (g70v6) of the
	// files the outstation closed on its own (IEEE 1815-2012 4.4.17.1.1):
	// internal, with no points and no static objects.
	fileStatusEvent
	numPointTypes
)

// String returns the name of the point type, for example "analog input".
func (t PointType) String() string {
	switch t {
	case BinaryInput:
		return "binary input"
	case DoubleBitInput:
		return "double-bit input"
	case BinaryOutput:
		return "binary output"
	case Counter:
		return "counter"
	case FrozenCounter:
		return "frozen counter"
	case AnalogInput:
		return "analog input"
	case FrozenAnalogInput:
		return "frozen analog input"
	case AnalogOutput:
		return "analog output"
	case OctetString:
		return "octet string"
	case SecurityStatistic:
		return "security statistic"
	case BinaryOutputCommand:
		return "binary output command"
	case AnalogOutputCommand:
		return "analog output command"
	case TimeAndInterval:
		return "time and interval"
	case fileStatusEvent:
		return "file transport status"
	default:
		return fmt.Sprintf("point type %d", uint8(t))
	}
}

// typeInfo is what the outstation knows about a point type: its groups and
// default variations.
type typeInfo struct {
	staticGroup, eventGroup uint8
	staticDefault           uint8
	eventDefault            uint8
}

var types = [numPointTypes]typeInfo{
	BinaryInput:         {1, 2, 2, 2},
	DoubleBitInput:      {3, 4, 2, 2},
	BinaryOutput:        {10, 11, 2, 2},
	Counter:             {20, 22, 1, 5},
	FrozenCounter:       {21, 23, 1, 5},
	AnalogInput:         {30, 32, 1, 3},
	FrozenAnalogInput:   {31, 33, 1, 3},
	AnalogOutput:        {40, 42, 1, 3},
	OctetString:         {110, 111, 0, 0},
	SecurityStatistic:   {121, 122, 1, 2},
	BinaryOutputCommand: {0, 13, 0, 2},
	AnalogOutputCommand: {0, 43, 0, 3},
	TimeAndInterval:     {50, 0, 4, 0},
}

// pointTypeOfGroup returns the point type whose static or event group is g.
func pointTypeOfGroup(g uint8) (PointType, bool, bool) {
	for t := range numPointTypes {
		switch g {
		case 0:
			// Group 0 is device attributes; no type has static group 0
			// objects.
		case types[t].staticGroup:
			return t, false, true
		case types[t].eventGroup:
			return t, true, true
		}
	}
	return 0, false, false
}

// Class is an event class: 0 means the point produces no events (it is
// still reported in class 0), 1..3 are the event classes.
type Class uint8

// PointConfig configures one point.
type PointConfig struct {
	// Class is the event class, 0..3. Events are only produced for 1..3.
	Class Class

	// StaticVariation is the variation of the point in class 0 and in
	// reads of "any variation"; 0 selects the type's default (g1v2, g3v2,
	// g10v2, g20v1, g21v1, g30v1, g31v1, g40v1).
	StaticVariation uint8

	// EventVariation is the variation of the point's events; 0 selects
	// the default (g2v2, g4v2, g11v2, g22v5, g23v5, g32v3, g33v3, g42v3).
	EventVariation uint8

	// Deadband applies to counters, frozen counters and analog points: a
	// change of the value produces an event only when it exceeds the
	// deadband. Flag changes always produce one. It must be a finite number
	// of at least zero; Add refuses NaN, infinity and negative deadbands, and
	// a WRITE of one is answered with IIN2.2.
	Deadband float64

	// ExcludeFromClass0 leaves the point out of class 0 responses; it can
	// still be read by group and variation.
	ExcludeFromClass0 bool

	// CommandEventClass, for binary and analog outputs, reports every
	// OPERATE, DIRECT_OPERATE and DIRECT_OPERATE_NR of the point as a
	// command event in that class: g13 (the commanded state) or g43 (the
	// commanded value) with the status the handler returned. 0 reports
	// none.
	CommandEventClass Class

	// CommandEventVariation is the variation of the command events; 0
	// selects g13v2 or g43v3 (with time).
	CommandEventVariation uint8
}

type point struct {
	index uint32
	cfg   PointConfig
	// def is the configuration the point was added with, whose classes a
	// restart restores.
	def   PointConfig
	value app.Value
	// last is the value of the last event, for change detection.
	last app.Value
	// added is the commit that added the point (Add): a Batch that
	// started before it is refused (ErrBatchInvalidated).
	added uint64
	// changed is the last commit that changed what can be read of the
	// value, its value or flags (sameReading): see Database.seq.
	changed uint64
}

// Database holds the points of an outstation. It is safe for concurrent
// use; updates produce events in the event buffers of every association.
type Database struct {
	srv *Server

	mu     sync.RWMutex
	points [numPointTypes]map[uint32]*point
	// sorted holds the indexes of each type in ascending order; nil when
	// it must be rebuilt.
	sorted [numPointTypes][]uint32
	// seq numbers the commits that update values or add points, under
	// mu: a Batch conflicts with every commit numbered after the one it
	// started at that changed the value or flags of a point it updates,
	// and is invalidated by one that added such a point.
	seq uint64

	// running counts the Batch functions running, at most
	// MaxConcurrentBatches: an execution-capacity reservation, never
	// waited for.
	running atomic.Int32
	stats   batchCounters
}

func newDatabase(s *Server) *Database {
	db := &Database{srv: s}
	for t := range db.points {
		db.points[t] = make(map[uint32]*point)
	}
	return db
}

// valueKind checks that v is the value type of t.
func valueKind(t PointType, v app.Value) error {
	ok := false
	switch t {
	case BinaryInput, BinaryOutput:
		_, ok = v.(app.Binary)
	case DoubleBitInput:
		_, ok = v.(app.DoubleBitBinary)
	case Counter, FrozenCounter:
		_, ok = v.(app.Counter)
	case AnalogInput, FrozenAnalogInput, AnalogOutput:
		_, ok = v.(app.Analog)
	case TimeAndInterval:
		_, ok = v.(app.AbsoluteTime)
	case OctetString:
		var s app.OctetString
		s, ok = v.(app.OctetString)
		if ok && (len(s.Data) == 0 || len(s.Data) > 255) {
			return fmt.Errorf("%w: octet string of %d octets", dnp3.ErrInvalidOption, len(s.Data))
		}
	default:
	}
	if !ok {
		return fmt.Errorf("%w: %T is not a %s value", dnp3.ErrInvalidOption, v, t)
	}
	return nil
}

// Add adds a point with its configuration and initial value. Adding an
// index that exists replaces its configuration and value. The data of an
// octet string is copied. A Batch whose function started before Add does
// not commit an update of the point it adds (ErrBatchInvalidated).
func (db *Database) Add(t PointType, index uint32, cfg PointConfig, initial app.Value) error {
	if t >= numPointTypes || t == SecurityStatistic || t == BinaryOutputCommand || t == AnalogOutputCommand {
		return fmt.Errorf("%w: %s", dnp3.ErrInvalidOption, t)
	}
	if err := valueKind(t, initial); err != nil {
		return err
	}
	if cfg.Class > 3 {
		return fmt.Errorf("%w: class %d", dnp3.ErrInvalidOption, cfg.Class)
	}
	if !validDeadband(cfg.Deadband) {
		return fmt.Errorf("%w: deadband %v", dnp3.ErrInvalidOption, cfg.Deadband)
	}
	if err := checkVariation(t, cfg); err != nil {
		return err
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	_, existed := db.points[t][index]
	initial = sanitize(t, initial)
	// A commit of its own: a Batch that started before it does not
	// commit an update of this point, whether the index was new, replaced
	// or removed and added again.
	db.seq++
	db.points[t][index] = &point{index: index, cfg: cfg, def: cfg, value: initial, last: initial, added: db.seq, changed: db.seq}
	if !existed {
		db.rebuildSorted(t)
	}
	return nil
}

// validDeadband reports whether d is a deadband: a number of at least zero.
// Positive infinity prevents event generation (IEEE 1815-2012 A.18.3.2.3,
// p. 608); a NaN deadband would also never raise an event for a change,
// but not on purpose, and a negative one would raise one for every update.
func validDeadband(d float64) bool {
	return d >= 0
}

// sanitize clears the flag bits an outstation does not send as set: the
// ROLLOVER flag of counters (IEEE 1815-2012 Table 11-5, p. 325: outstations
// shall not set it) and the bits Annex A reserves, which are always 0
// (bit 6 of binary inputs, bits 5 and 6 of binary outputs, A.6.2.2.2,
// p. 500; bit 7 of counters and analogs, e.g. A.10.1.2.2, p. 517). The
// state bits are carried in the value, not the flags. An octet string is
// copied: the database keeps its own data, whatever the caller does with
// the slice it passed.
func sanitize(t PointType, v app.Value) app.Value {
	switch x := v.(type) {
	case app.OctetString:
		x.Data = bytes.Clone(x.Data)
		return x
	case app.Binary:
		keep := app.Flags(0x3F)
		if t == BinaryOutput {
			keep = 0x1F
		}
		x.Flags &= keep
		return x
	case app.Counter:
		x.Flags &^= app.FlagRollover | 0x80
		return x
	case app.Analog:
		x.Flags &= 0x7F
		return x
	default:
		return v
	}
}

// silentOutput reports whether an output point produces no events of its
// status (g11, g42): an output event is generated only for a point whose
// static object a class 0 response returns (A.7.1.1, p. 501; A.21.1.1,
// p. 620).
func silentOutput(t PointType, cfg PointConfig) bool {
	return (t == BinaryOutput || t == AnalogOutput) && cfg.ExcludeFromClass0
}

func checkVariation(t PointType, cfg PointConfig) error {
	ti := types[t]
	if t == OctetString {
		return nil
	}
	if t == TimeAndInterval {
		if cfg.Class != 0 || cfg.EventVariation != 0 || (cfg.StaticVariation != 0 && cfg.StaticVariation != 4) {
			return fmt.Errorf("%w: a time and interval is g50v4 and has no events", dnp3.ErrInvalidOption)
		}
		return nil
	}
	if v := cfg.StaticVariation; v != 0 && !app.GV(ti.staticGroup, v).Known() {
		return fmt.Errorf("%w: static variation g%dv%d", dnp3.ErrInvalidOption, ti.staticGroup, v)
	}
	if v := cfg.EventVariation; v != 0 && !app.GV(ti.eventGroup, v).Known() {
		return fmt.Errorf("%w: event variation g%dv%d", dnp3.ErrInvalidOption, ti.eventGroup, v)
	}
	if cfg.CommandEventClass > 3 {
		return fmt.Errorf("%w: command event class %d", dnp3.ErrInvalidOption, cfg.CommandEventClass)
	}
	if cfg.CommandEventClass != 0 || cfg.CommandEventVariation != 0 {
		ct := BinaryOutputCommand
		switch t {
		case BinaryOutput:
		case AnalogOutput:
			ct = AnalogOutputCommand
		default:
			return fmt.Errorf("%w: command events for a %s", dnp3.ErrInvalidOption, t)
		}
		if v := cfg.CommandEventVariation; v != 0 && !app.GV(types[ct].eventGroup, v).Known() {
			return fmt.Errorf("%w: command event variation g%dv%d", dnp3.ErrInvalidOption, types[ct].eventGroup, v)
		}
	}
	return nil
}

// Remove removes a point. It reports whether the point existed.
func (db *Database) Remove(t PointType, index uint32) bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	if t >= numPointTypes {
		return false
	}
	if _, ok := db.points[t][index]; !ok {
		return false
	}
	delete(db.points[t], index)
	db.rebuildSorted(t)
	return true
}

// Get returns the current value of a point. The data of an octet string
// is a copy: changing it does not change the point.
func (db *Database) Get(t PointType, index uint32) (app.Value, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if t >= numPointTypes {
		return nil, false
	}
	p, ok := db.points[t][index]
	if !ok {
		return nil, false
	}
	if s, isString := p.value.(app.OctetString); isString {
		s.Data = bytes.Clone(s.Data)
		return s, true
	}
	return p.value, true
}

// Len returns the number of points of type t.
func (db *Database) Len(t PointType) int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if t >= numPointTypes {
		return 0
	}
	return len(db.points[t])
}

// EventMode selects when an update produces an event.
type EventMode uint8

// Event modes.
const (
	// EventOnChange produces an event when the value changes (beyond the
	// deadband) or the flags change. It is the default.
	EventOnChange EventMode = iota
	// EventForce always produces an event, also for an unchanged value.
	EventForce
	// EventSuppress never produces one: the static value changes
	// silently.
	EventSuppress
)

// Update sets the value of a point and produces an event as mode says. A
// zero Time in the value is stamped with the outstation's clock for the
// event. The data of an octet string is copied. Update runs no
// application code: it is applied at once, with the database locked, and
// counts as a commit for the Batches whose functions are running.
func (db *Database) Update(t PointType, index uint32, v app.Value, mode EventMode) error {
	var err error
	db.update(func(b *Batch) { err = b.Update(t, index, v, mode) })
	return err
}

// MaxConcurrentBatches is how many functions of [Database.Batch] run at
// once on one Database. A Batch beyond it is refused with [ErrBatchBusy]
// without calling its function, and counted in [BatchStats].Refused.
const MaxConcurrentBatches = 32

// MaxBatchUpdates is how many updates one [Batch] stages. An update beyond
// it is refused with [ErrBatchFull], and the Batch then commits nothing:
// it returns ErrBatchFull and is counted in [BatchStats].Overflowed.
const MaxBatchUpdates = 16384

// Errors of [Database.Batch]. A Batch that returns one of them applied
// nothing and reported no event, and did not call its function again.
var (
	// ErrBatchBusy reports a Batch refused because MaxConcurrentBatches
	// functions were running: its function was not called.
	ErrBatchBusy = errors.New("server: too many Database.Batch functions running")

	// ErrBatchFull reports a Batch whose function staged more than
	// MaxBatchUpdates updates.
	ErrBatchFull = errors.New("server: Database.Batch staged too many updates")

	// ErrBatchConflict reports a Batch that updates a point whose value or
	// flags another commit (a Batch, Database.Update, a freeze) changed
	// while its function ran: committing it would overwrite a value its
	// function did not see. A commit that changes only the time of the
	// value is not one (since v1.24.0).
	ErrBatchConflict = errors.New("server: Database.Batch conflicts with a commit made while its function ran")

	// ErrBatchInvalidated reports a Batch that updates a point which was
	// removed, replaced or added (Database.Remove, Database.Add) while its
	// function ran, whether before or after the function staged its update
	// (before v1.24.0, only after), and an update staged on a Batch whose
	// function has returned.
	ErrBatchInvalidated = errors.New("server: Database.Batch updates a point that was removed or replaced")
)

// BatchStats counts the outcomes of [Database.Batch] on one Database.
type BatchStats struct {
	// Committed counts the Batches that applied their updates.
	Committed uint64
	// Failed counts the Batches whose function returned an error,
	// panicked or ended its goroutine (runtime.Goexit): nothing applied.
	Failed uint64
	// Refused counts the Batches refused with ErrBatchBusy.
	Refused uint64
	// Overflowed counts the Batches refused with ErrBatchFull.
	Overflowed uint64
	// Conflicted counts the Batches refused with ErrBatchConflict.
	Conflicted uint64
	// Invalidated counts the Batches refused with ErrBatchInvalidated.
	Invalidated uint64
}

type batchCounters struct {
	committed, failed, refused, overflowed, conflicted, invalidated atomic.Uint64
}

// BatchStats returns the counts of the Batches of the database.
func (db *Database) BatchStats() BatchStats {
	c := &db.stats
	return BatchStats{
		Committed: c.committed.Load(), Failed: c.failed.Load(), Refused: c.refused.Load(),
		Overflowed: c.overflowed.Load(), Conflicted: c.conflicted.Load(), Invalidated: c.invalidated.Load(),
	}
}

// Batch is a set of updates applied together: the events they produce
// reach the event buffers at once, so that they are reported in the same
// response. The function of [Database.Batch] stages them with Update; the
// Batch applies them when the function returns nil.
type Batch struct {
	db *Database
	// direct is a Batch of the library's own (Database.Update, a freeze):
	// its updates are applied as they are made, with the database locked,
	// and their events collected in events.
	direct bool
	events []event

	mu sync.Mutex
	// start is the commit the Batch started at.
	start  uint64
	staged []stagedUpdate
	// ended is set when the function has returned; full when it staged
	// more than MaxBatchUpdates.
	ended, full bool
}

// stagedUpdate is an update of a Batch, applied at its commit.
type stagedUpdate struct {
	// p is the point when the update was staged: the commit checks that it
	// is still the database's.
	p     *point
	t     PointType
	index uint32
	mode  EventMode
	v     app.Value
}

// Update is [Database.Update] inside a batch. It checks the point type,
// the value and that the point exists, and stages the update: it is
// applied, and decides on an event as mode says, when the Batch commits.
// [Database.Get] returns the committed value until then. An update beyond
// MaxBatchUpdates returns [ErrBatchFull] and the Batch then commits
// nothing; one made after the function of the Batch returned returns
// [ErrBatchInvalidated]. The data of an octet string is copied.
func (b *Batch) Update(t PointType, index uint32, v app.Value, mode EventMode) error {
	if t >= numPointTypes || t == SecurityStatistic || t == BinaryOutputCommand || t == AnalogOutputCommand {
		return fmt.Errorf("%w: %s", dnp3.ErrInvalidOption, t)
	}
	if err := valueKind(t, v); err != nil {
		return err
	}
	v = sanitize(t, v)
	if b.direct { // the caller holds db.mu for writing
		p, ok := b.db.points[t][index]
		if !ok {
			return noPoint(t, index)
		}
		b.events = b.db.apply(b.events, t, p, v, mode)
		return nil
	}
	b.db.mu.RLock()
	p, ok := b.db.points[t][index]
	b.db.mu.RUnlock()
	if !ok {
		return noPoint(t, index)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.ended:
		return fmt.Errorf("%w: the function of the Batch has returned", ErrBatchInvalidated)
	case len(b.staged) >= MaxBatchUpdates:
		b.full = true
		return fmt.Errorf("%w: more than %d", ErrBatchFull, MaxBatchUpdates)
	}
	b.staged = append(b.staged, stagedUpdate{p: p, t: t, index: index, mode: mode, v: v})
	return nil
}

func noPoint(t PointType, index uint32) error {
	return fmt.Errorf("%w: no %s at index %d", dnp3.ErrInvalidOption, t, index)
}

// apply sets the value of p, of type t, and appends the event it produces
// to evs. The caller holds db.mu for writing and has numbered the commit
// (db.seq).
func (db *Database) apply(evs []event, t PointType, p *point, v app.Value, mode EventMode) []event {
	if !sameReading(p.value, v) {
		p.changed = db.seq
	}
	p.value = v
	if p.cfg.Class == 0 || silentOutput(t, p.cfg) {
		// A point without an event class reports no change, so the next
		// one is measured from its current value: once ASSIGN_CLASS gives
		// it a class, an event reports a change of the value the master
		// can read, not of the value it had when it was added.
		p.last = v
		return evs
	}
	if mode == EventSuppress {
		return evs
	}
	if mode == EventForce || changed(p.last, v, p.cfg.Deadband) {
		p.last = v
		evs = append(evs, db.newEvent(t, p, v))
	}
	return evs
}

// Batch runs fn, which stages updates with the Batch's Update, and then
// commits them together: their events reach every association at once,
// so that they are reported in the same response.
//
// fn runs on the caller's goroutine without the database locked: it may
// call the Database (Get, Update, Batch), and masters are served while it
// runs. It does not see what it stages: Get returns the committed values.
// When fn returns nil, Batch commits with the database locked. It first
// checks every update against what was committed while fn ran:
//   - a point that was removed, replaced or added (Remove, Add) since
//     Batch started refuses the commit with [ErrBatchInvalidated], also
//     when the function staged its update after the replacement;
//   - a point whose value or flags another commit (a Batch,
//     Database.Update, a freeze of a master) changed since Batch started
//     refuses it with [ErrBatchConflict]. A commit that changes only the
//     time of a point's value, such as FREEZE_CLEAR of a counter at 0,
//     does not: what fn could read of the point is unchanged. A counter a
//     master clears (FREEZE_CLEAR) is refused at each clear that changes
//     it; update such a counter with Database.Update, or with a short fn
//     run again on ErrBatchConflict.
//
// Otherwise it applies every update in the order staged, decides on the
// events as each mode says, and hands them to the associations before the
// next commit hands its own: every association gets the events in commit
// order. A refused commit applies nothing and reports no event, and Batch
// never calls fn again: the application decides whether to run it again.
//
// When fn returns an error, nothing it staged is applied and no event is
// reported; Batch returns the error. A fn that panics is logged with its
// stack, at error level, and counts as one that returned an error, which
// Batch returns. A fn that ends its goroutine (runtime.Goexit) ends the
// caller's too, so Batch does not return: that is logged at error level,
// and nothing it staged is applied.
//
// At most [MaxConcurrentBatches] functions run at once on a Database, and
// a Batch stages at most [MaxBatchUpdates] updates: beyond either, Batch
// refuses with [ErrBatchBusy] or [ErrBatchFull]. [Database.BatchStats]
// counts every outcome.
func (db *Database) Batch(fn func(*Batch) error) error {
	if db.running.Add(1) > MaxConcurrentBatches {
		db.running.Add(-1)
		db.stats.refused.Add(1)
		return fmt.Errorf("%w: %d", ErrBatchBusy, MaxConcurrentBatches)
	}
	db.mu.RLock()
	b := &Batch{db: db, start: db.seq}
	db.mu.RUnlock()
	returned := false
	defer db.exited(b, &returned)
	fail, err := logx.Try("Database.Batch function", func() error { return fn(b) })
	returned = true
	b.end()
	if fail != nil && db.srv != nil { // a Database of no Server has no logger
		db.srv.log.Report(fail)
	}
	if err != nil {
		db.stats.failed.Add(1)
		return err
	}
	if b.full {
		db.stats.overflowed.Add(1)
		return fmt.Errorf("%w: more than %d", ErrBatchFull, MaxBatchUpdates)
	}
	return db.commit(b)
}

// end marks the function of b as returned: b stages nothing more.
func (b *Batch) end() {
	b.mu.Lock()
	b.ended = true
	b.mu.Unlock()
}

// exited releases the execution capacity of a Batch. When its fn ended
// the goroutine (runtime.Goexit, which recover does not see) instead of
// returning, it logs that: nothing fn staged is applied, as for a fn that
// returned an error.
func (db *Database) exited(b *Batch, returned *bool) {
	db.running.Add(-1)
	if *returned {
		return
	}
	b.end()
	db.stats.failed.Add(1)
	if db.srv != nil {
		db.srv.log.Error("callback ended its goroutine: nothing of the batch applied, no events reported",
			"callback", "Database.Batch function", "error", dnp3.ErrCallbackExited)
	}
}

// commit checks the updates b staged against the commits made since it
// started and applies them, or refuses them all.
func (db *Database) commit(b *Batch) error {
	db.mu.Lock()
	for i := range b.staged {
		u := &b.staged[i]
		if db.points[u.t][u.index] != u.p || u.p.added > b.start {
			db.mu.Unlock()
			db.stats.invalidated.Add(1)
			return fmt.Errorf("%w: %s %d", ErrBatchInvalidated, u.t, u.index)
		}
		if u.p.changed > b.start {
			db.mu.Unlock()
			db.stats.conflicted.Add(1)
			return fmt.Errorf("%w: %s %d", ErrBatchConflict, u.t, u.index)
		}
	}
	db.seq++
	var evs []event
	for i := range b.staged {
		u := &b.staged[i]
		evs = db.apply(evs, u.t, u.p, u.v, u.mode)
	}
	db.unlockAndPublish(evs)
	db.stats.committed.Add(1)
	return nil
}

// update applies fn, updates of the library's own that run no
// application code, as one commit: with the database locked, the events
// handed on as a Batch's.
func (db *Database) update(fn func(*Batch)) {
	b := &Batch{db: db, direct: true}
	db.mu.Lock()
	db.seq++
	fn(b)
	db.unlockAndPublish(b.events)
}

// unlockAndPublish unlocks the database, which the caller holds for
// writing, and hands evs to every association. The events are handed on
// in the order of the commits: the next commit cannot take the lock
// before this one holds the server's pubMu.
func (db *Database) unlockAndPublish(evs []event) {
	publish := len(evs) > 0 && db.srv != nil
	if publish {
		db.srv.pubMu.Lock()
	}
	db.mu.Unlock()
	if publish {
		db.srv.publishLocked(evs)
		db.srv.pubMu.Unlock()
	}
}

func (db *Database) newEvent(t PointType, p *point, v app.Value) event {
	ts := timeOf(v)
	if ts == 0 && db.srv != nil {
		ts = db.srv.clock.now()
		v = withTime(v, ts)
	}
	return event{typ: t, index: p.index, class: p.cfg.Class, variation: p.cfg.EventVariation, value: v}
}

func timeOf(v app.Value) app.Timestamp {
	switch x := v.(type) {
	case app.Binary:
		return x.Time
	case app.DoubleBitBinary:
		return x.Time
	case app.Counter:
		return x.Time
	case app.Analog:
		return x.Time
	default:
		return 0
	}
}

func withTime(v app.Value, ts app.Timestamp) app.Value {
	switch x := v.(type) {
	case app.Binary:
		x.Time = ts
		return x
	case app.DoubleBitBinary:
		x.Time = ts
		return x
	case app.Counter:
		x.Time = ts
		return x
	case app.Analog:
		x.Time = ts
		return x
	default:
		return v
	}
}

// sameReading reports whether v reads as old: the same value and flags,
// whatever its time. A commit that leaves the reading of a point as it
// was (a counter cleared at 0, a value updated with a new time only) does
// not refuse a Batch that updates the point (ErrBatchConflict).
func sameReading(old, v app.Value) bool {
	switch x := v.(type) {
	case app.Binary:
		o, ok := old.(app.Binary)
		return ok && o.Value == x.Value && o.Flags == x.Flags
	case app.DoubleBitBinary:
		o, ok := old.(app.DoubleBitBinary)
		return ok && o.Value == x.Value && o.Flags == x.Flags
	case app.Counter:
		o, ok := old.(app.Counter)
		return ok && o.Value == x.Value && o.Flags == x.Flags
	case app.Analog:
		o, ok := old.(app.Analog)
		return ok && math.Float64bits(o.Value) == math.Float64bits(x.Value) && o.Flags == x.Flags
	case app.OctetString:
		o, ok := old.(app.OctetString)
		return ok && string(o.Data) == string(x.Data)
	case app.AbsoluteTime:
		o, ok := old.(app.AbsoluteTime)
		return ok && o == x
	default:
		return false
	}
}

// changed reports whether v differs from the value of the last event
// enough to produce a new one.
func changed(last, v app.Value, deadband float64) bool {
	if math.IsInf(deadband, 1) {
		// A deadband of positive infinity prevents event generation
		// (IEEE 1815-2012 A.18.3.2.3, p. 608).
		return false
	}
	switch x := v.(type) {
	case app.Binary:
		l := last.(app.Binary)
		return l.Value != x.Value || l.Flags != x.Flags
	case app.DoubleBitBinary:
		l := last.(app.DoubleBitBinary)
		return l.Value != x.Value || l.Flags != x.Flags
	case app.Counter:
		l := last.(app.Counter)
		if l.Flags != x.Flags {
			return true
		}
		// Counters wrap: the change is the unsigned difference.
		d := min(x.Value-l.Value, l.Value-x.Value)
		return float64(d) > deadband || (deadband == 0 && d != 0)
	case app.Analog:
		l := last.(app.Analog)
		if l.Flags != x.Flags {
			return true
		}
		if math.IsNaN(x.Value) != math.IsNaN(l.Value) {
			return true
		}
		d := math.Abs(x.Value - l.Value)
		return d > deadband || (deadband == 0 && d != 0)
	case app.OctetString:
		l := last.(app.OctetString)
		return string(l.Data) != string(x.Data)
	default:
		return false
	}
}

// size returns the number of points of every type. The caller holds mu.
func (db *Database) size() int {
	n := 0
	for t := range db.points {
		n += len(db.points[t])
	}
	return n
}

// indexes returns the sorted indexes of type t. The caller holds mu (read
// or write). The slice is rebuilt by Add and Remove under the write lock,
// so reads never mutate shared state.
func (db *Database) indexes(t PointType) []uint32 {
	return db.sorted[t]
}

// rebuildSorted recomputes the sorted index slice of t. The caller holds
// the write lock.
func (db *Database) rebuildSorted(t PointType) {
	idx := make([]uint32, 0, len(db.points[t]))
	for i := range db.points[t] {
		idx = append(idx, i)
	}
	slices.Sort(idx)
	db.sorted[t] = idx
}

// assignClass sets the class of the points of t in the range (all when
// all is set). For BinaryOutputCommand and AnalogOutputCommand it sets the
// command event class of the binary or analog outputs (IEEE 1815-2012
// Table 4-12, p. 63: g12v0 and g41v0 assign the classes of g13 and g43).
// It reports whether every index of the range existed. The caller holds
// mu for writing.
func (db *Database) assignClass(t PointType, all bool, start, stop uint32, c Class) bool {
	set := func(p *point) { p.cfg.Class = c }
	switch t {
	case BinaryOutputCommand:
		t, set = BinaryOutput, func(p *point) { p.cfg.CommandEventClass = c }
	case AnalogOutputCommand:
		t, set = AnalogOutput, func(p *point) { p.cfg.CommandEventClass = c }
	default:
	}
	if all {
		for _, p := range db.points[t] {
			set(p)
		}
		return true
	}
	if stop < start {
		return true
	}
	// Walk the points that exist rather than the range, which a request can
	// make 2^32 long: the work is bounded by the size of the database.
	idx := db.indexes(t)
	from, _ := slices.BinarySearch(idx, start)
	n := 0
	for _, i := range idx[from:] {
		if i > stop {
			break
		}
		set(db.points[t][i])
		n++
	}
	return uint64(n) == uint64(stop)-uint64(start)+1
}

// revertClasses gives every point its configured class and command event
// class again: an outstation that does not keep class assignments across
// a restart reverts to its defaults (IEEE 1815-2012 4.4.14, p. 63).
func (db *Database) revertClasses() {
	db.mu.Lock()
	defer db.mu.Unlock()
	for t := range db.points {
		for _, p := range db.points[t] {
			p.cfg.Class, p.cfg.CommandEventClass = p.def.Class, p.def.CommandEventClass
		}
	}
}
