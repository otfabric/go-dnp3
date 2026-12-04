// SPDX-License-Identifier: MIT

package client

import (
	"sync"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/logx"
)

// dualReport is a kind of entry the dual end point's accept loop reports
// to the application's logger.
type dualReport uint8

const (
	// reportPlacesFull: a connection closed because no place among
	// maxDecisions was free for it.
	reportPlacesFull dualReport = iota
	// reportShareUsed: a connection closed because its source held
	// maxDecisionsPerSource places.
	reportShareUsed
	// reportInUse: a connection closed because another one is in use.
	reportInUse
	// reportAcceptFailed: an Accept of the listener that failed.
	reportAcceptFailed
	// reportAcceptFailure: an Accept that did not return normally, with
	// its stack.
	reportAcceptFailure
	// reportAcceptExited: an Accept that ended the accept loop's goroutine.
	reportAcceptExited
	numDualReports
)

// dualPending is what waits to be reported of one kind: how many times it
// happened since its last entry, and the details of the latest.
type dualPending struct {
	count  int
	remote string
	limit  int
	err    error
	fail   *logx.Failure
}

// dualReporter carries the entries of the dual end point's accept loop to
// the application's logger on a goroutine of its own (writeReports), so
// that the accept loop never waits for the logger: a logger that stalls
// delays the entries, not the connections. What waits is bounded: per kind
// of entry, the count since its last entry and the details of the latest,
// which the next entry of that kind carries (the field count). The
// goroutine is started when there is something to report and ends when
// there is nothing; the client's WaitGroup counts it, so Close waits for
// the entries reported before it.
type dualReporter struct {
	mu      sync.Mutex
	pending [numDualReports]dualPending
	// running is set while writeReports runs (one at most).
	running bool
}

// report hands an entry of kind, with the details of latest, to the
// goroutine that writes the entries, and starts it when it is not running.
// It never calls the application's code. The caller holds a count of the
// client's WaitGroup (the accept loop, or a decision of allow).
func (d *dualEndpoint) report(kind dualReport, latest dualPending) {
	if d.c.log == nil {
		return
	}
	r := &d.reports
	r.mu.Lock()
	latest.count = r.pending[kind].count + 1
	r.pending[kind] = latest
	start := !r.running
	r.running = true
	r.mu.Unlock()
	if start {
		// Not an Add from zero: the caller's count is held (report).
		d.c.wg.Add(1)
		go d.writeReports()
	}
}

// writeReports writes the entries waiting in d.reports until none waits.
// A logger that ends the goroutine (runtime.Goexit) loses the entries in
// hand; those reported since are written by a new goroutine.
func (d *dualEndpoint) writeReports() {
	defer d.c.wg.Done()
	returned := false
	defer func() {
		if !returned {
			// This goroutine still holds its count: not an Add from zero.
			d.c.wg.Add(1)
			go d.writeReports()
		}
	}()
	r := &d.reports
	for {
		r.mu.Lock()
		batch := r.pending
		r.pending = [numDualReports]dualPending{}
		empty := true
		for _, p := range batch {
			empty = empty && p.count == 0
		}
		if empty {
			r.running = false
		}
		r.mu.Unlock()
		if empty {
			returned = true
			return
		}
		for kind, p := range batch {
			if p.count > 0 {
				d.writeReport(dualReport(kind), p)
			}
		}
	}
}

// writeReport writes the entry of kind for p: the details of the latest,
// and count, the number of times it happened since the last entry of its
// kind.
func (d *dualEndpoint) writeReport(kind dualReport, p dualPending) {
	log := d.c.log
	switch kind {
	case reportPlacesFull:
		log.Warn("outstation connection refused: too many decisions of allow in progress",
			"remote_addr", p.remote, "limit", p.limit, "count", p.count)
	case reportShareUsed:
		log.Warn("outstation connection refused: too many decisions of allow in progress for its address",
			"remote_addr", p.remote, "limit", p.limit, "count", p.count)
	case reportInUse:
		log.Warn("outstation connection refused: already connected", "remote_addr", p.remote, "count", p.count)
	case reportAcceptFailed:
		log.Warn("dual end point accept failed", "error", p.err, "count", p.count)
	case reportAcceptFailure:
		log.Report(p.fail)
	default: // reportAcceptExited
		log.Error("callback ended its goroutine: the dual end point goes on accepting",
			"error", dnp3.ErrCallbackExited, "count", p.count)
	}
}
