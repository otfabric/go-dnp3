// SPDX-License-Identifier: MIT

package server

import (
	"net"

	"github.com/otfabric/go-dnp3/internal/logx"
)

// The kinds of log entry of the outstation's accept loops (Server.Serve,
// Group.Serve, ServeByMasterIP).
const (
	acceptFailed = iota
	refusedNotMasterIP
	refusedLimit
	failedAccept
	failedRemoteAddr
	failedClose
	numAcceptReports
)

// acceptEventDepth is the number of security events of an accept loop that
// wait for WithSecurityEvents at most; one beyond is dropped and counted.
const acceptEventDepth = 64

// acceptReports is how the accept loops of a Server, or of a Group, report
// to the application: what they log, and the security events of the
// connections they refuse. Both are written and delivered by a goroutine of
// their own (logx.Queue), which the Server's or Group's WaitGroup counts,
// so that an accept loop calls no application code but the listener and
// its connections, and a logger or WithSecurityEvents function that does
// not return delays the reports, not the next connection.
//
// Log entries of one kind are combined while the goroutine is busy: the
// next carries the latest remote address and count, the number since the
// last entry of its kind. Security events are delivered one by one, in the
// order of the refusals, at most acceptEventDepth waiting; one beyond is
// dropped and counted, and the count is logged. A nil *acceptReports
// reports nothing.
type acceptReports struct {
	log *logx.Logger
	// observe delivers a security event; nil without WithSecurityEvents.
	observe func(SecurityEvent)
	q       *logx.Queue
}

// newAcceptReports returns the reports of the accept loops of an
// outstation that logs to log, delivers its security events with observe
// (nil for none), and starts goroutines with spawn, which refuses once it
// is closed.
func newAcceptReports(log *logx.Logger, observe func(SecurityEvent), spawn func(func()) bool) *acceptReports {
	r := &acceptReports{log: log, observe: observe}
	r.q = logx.NewQueue(logx.QueueConfig{
		Kinds: numAcceptReports,
		Depth: acceptEventDepth,
		Spawn: spawn,
		Write: r.write,
		Dropped: func(n int) {
			r.log.Warn("security events of refused connections dropped: WithSecurityEvents did not keep up", "count", n)
		},
	})
	return r
}

// refused reports a connection from remote closed at accept: the entry of
// kind, with limit for refusedLimit, and EventConnectionRefused with err.
func (r *acceptReports) refused(kind int, remote net.Addr, limit int, err error) {
	if r == nil {
		return
	}
	if r.log != nil {
		r.q.Report(kind, logx.Entry{Remote: addrString(remote), Limit: limit})
	}
	if r.observe != nil {
		e := SecurityEvent{Kind: EventConnectionRefused, Remote: remote, Err: err}
		r.q.Event(func() { r.observe(e) })
	}
}

// acceptFailed reports an Accept that failed, after which the loop pauses.
func (r *acceptReports) acceptFailed(err error) {
	if r != nil && r.log != nil {
		r.q.Report(acceptFailed, logx.Entry{Err: err})
	}
}

// failure reports a call of the listener or of an accepted connection that
// did not return normally; a nil fail reports nothing.
func (r *acceptReports) failure(kind int, fail *logx.Failure) {
	if r != nil && r.log != nil && fail != nil {
		r.q.Report(kind, logx.Entry{Fail: fail})
	}
}

// write writes the entry of kind for e.
func (r *acceptReports) write(kind int, e logx.Entry) {
	switch kind {
	case acceptFailed:
		r.log.Warn("accept failed", "error", e.Err, "count", e.Count)
	case refusedNotMasterIP:
		r.log.Warn("connection refused: address not among WithMasterIPs", "remote", e.Remote, "count", e.Count)
	case refusedLimit:
		r.log.Warn("connection refused: limit reached", "remote", e.Remote, "limit", e.Limit, "count", e.Count)
	default: // failedAccept, failedRemoteAddr, failedClose
		r.log.Report(e.Fail)
	}
}
