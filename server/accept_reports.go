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
	refusedSourceLimit
	failedAccept
	failedRemoteAddr
	failedClose
	numAcceptReports
)

// acceptReports is how the accept loops of a Server, or of a Group, report
// to the application: what they log, and the security events of the
// connections they refuse, so that an accept loop calls no application
// code but the listener and its connections, and a logger or
// WithSecurityEvents function that does not return delays the reports,
// not the next connection.
//
// Log entries are written by a goroutine of their own (logx.Queue), which
// the Server's or Group's WaitGroup counts; entries of one kind are
// combined while it is busy: the next carries the latest remote address
// and count, the number since the last entry of its kind. Security events
// are handed to the goroutine of the security events (Server.observe),
// which calls no application code here and never waits: refusals of one
// reason are counted into the event that waits (SecurityEvent.Count), and
// one beyond the bound of that goroutine is dropped and counted in
// Server.Observations. A nil *acceptReports reports nothing.
type acceptReports struct {
	log *logx.Logger
	// observe hands a security event to the security events' goroutine; nil
	// without WithSecurityEvents.
	observe func(SecurityEvent)
	q       *logx.Queue
}

// newAcceptReports returns the reports of the accept loops of an
// outstation that logs to log, hands its security events to observe (nil
// for none), and starts goroutines with spawn, which refuses once it is
// closed.
func newAcceptReports(log *logx.Logger, observe func(SecurityEvent), spawn func(func()) bool) *acceptReports {
	r := &acceptReports{log: log, observe: observe}
	r.q = logx.NewQueue(logx.QueueConfig{
		Kinds: numAcceptReports,
		Spawn: spawn,
		Write: r.write,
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
		r.observe(SecurityEvent{Kind: EventConnectionRefused, Remote: remote, Err: err})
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
	case refusedSourceLimit:
		r.log.Warn("connection refused: limit per source reached", "remote", e.Remote, "limit", e.Limit, "count", e.Count)
	default: // failedAccept, failedRemoteAddr, failedClose
		r.log.Report(e.Fail)
	}
}
