// SPDX-License-Identifier: MIT

package dnp3

// Observations counts the calls of the application's logger and metrics,
// and of a server's WithSecurityEvents, that a client or a server made, or
// did not make. They are made on goroutines of their own, never on one of
// the protocol's: the ordinary calls on one, the security-relevant ones
// (the Security fields) on another, each one at a time and in order. At
// most 1024 wait on each; one beyond is dropped.
type Observations struct {
	// Delivered counts the calls made.
	Delivered uint64
	// Dropped counts the calls not made because too many waited: the
	// application's code did not keep up.
	Dropped uint64
	// Discarded counts the calls not made because they came after Close,
	// or still waited when Close returned.
	Discarded uint64
	// SecurityDelivered, SecurityDropped and SecurityDiscarded count the
	// calls that report security-relevant facts among Delivered, Dropped
	// and Discarded: a server's WithSecurityEvents (since v1.25.0), and
	// Metrics.OnFramingError, Metrics.OnDecodeError and, on a client,
	// ClientMetrics.OnLateResponse (since v1.26.0). They wait on a
	// goroutine of their own, with a bound of their own (1024), so that
	// calls of the logger and the other metrics that do not keep up neither
	// delay nor drop them, and one that blocks delays only the others of
	// these calls.
	SecurityDelivered, SecurityDropped, SecurityDiscarded uint64
}
