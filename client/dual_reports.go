// SPDX-License-Identifier: MIT

package client

import (
	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/logx"
)

// The kinds of entry the dual end point's accept loop reports to the
// application's logger, through a logx.Queue (dualEndpoint.reports).
const (
	// reportPlacesFull: a connection closed because no place among
	// maxDecisions was free for it.
	reportPlacesFull = iota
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

// newDualReports returns the queue through which the accept loop of d
// logs: its entries are written by a goroutine of their own, which the
// client's WaitGroup counts, so that the accept loop never waits for the
// logger, and Close waits for the entries reported before it. It has no
// events.
func newDualReports(d *dualEndpoint) *logx.Queue {
	return logx.NewQueue(logx.QueueConfig{
		Kinds: numDualReports,
		Spawn: func(f func()) bool {
			// The caller holds a count of the WaitGroup (the accept loop, a
			// decision of allow, or the reporting goroutine that starts the
			// next): not an Add from zero.
			d.c.wg.Go(f)
			return true
		},
		Write: d.writeReport,
	})
}

// report hands an entry of kind, with the details of latest, to the
// goroutine that writes the entries. It never calls the application's
// code.
func (d *dualEndpoint) report(kind int, latest logx.Entry) {
	if d.c.log != nil {
		d.reports.Report(kind, latest)
	}
}

// writeReport writes the entry of kind for e: the details of the latest,
// and count, the number of times it happened since the last entry of its
// kind.
func (d *dualEndpoint) writeReport(kind int, e logx.Entry) {
	log := d.c.log
	switch kind {
	case reportPlacesFull:
		log.Warn("outstation connection refused: too many decisions of allow in progress",
			"remote_addr", e.Remote, "limit", e.Limit, "count", e.Count)
	case reportShareUsed:
		log.Warn("outstation connection refused: too many decisions of allow in progress for its address",
			"remote_addr", e.Remote, "limit", e.Limit, "count", e.Count)
	case reportInUse:
		log.Warn("outstation connection refused: already connected", "remote_addr", e.Remote, "count", e.Count)
	case reportAcceptFailed:
		log.Warn("dual end point accept failed", "error", e.Err, "count", e.Count)
	case reportAcceptFailure:
		log.Report(e.Fail)
	default: // reportAcceptExited
		log.Error("callback ended its goroutine: the dual end point goes on accepting",
			"error", dnp3.ErrCallbackExited, "count", e.Count)
	}
}
