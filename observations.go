// SPDX-License-Identifier: MIT

package dnp3

// Observations counts the calls of the application's logger and metrics,
// and of a server's WithSecurityEvents, that a client or a server made, or
// did not make. They are made on a goroutine of their own, one at a time
// and in order, never on one of the protocol's: at most 1024 wait; one
// beyond is dropped.
type Observations struct {
	// Delivered counts the calls made.
	Delivered uint64
	// Dropped counts the calls not made because too many waited: the
	// application's code did not keep up.
	Dropped uint64
	// Discarded counts the calls not made because they came after Close,
	// or still waited when Close returned.
	Discarded uint64
}
