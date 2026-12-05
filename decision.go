// SPDX-License-Identifier: MIT

package dnp3

import (
	"errors"
	"fmt"
	"time"
)

// DefaultDecisionTimeout is the bound of a decision hook by default: the
// server's WithAuthorizer and SecureAuth.Classify, the client's
// WithDualEndpoint allow (server.WithDecisionTimeout,
// client.WithDecisionTimeout). Since v1.24.0.
const DefaultDecisionTimeout = 5 * time.Second

// MaxDecisionTimeout is the longest bound a decision hook takes. Since
// v1.24.0.
const MaxDecisionTimeout = time.Minute

// ErrDecisionTimedOut is matched by the error of a decision the library
// made without the application's decision hook: the hook did not return
// within its bound, or was not called because a call of it that had not
// returned within its bound still ran (a *[DecisionError]). Such a
// decision fails closed: the request or the connection is refused. Since
// v1.24.0.
var ErrDecisionTimedOut = errors.New("dnp3: the decision hook did not return within its bound")

// DecisionError is the error of a decision made without its hook. It
// matches ErrDecisionTimedOut. Since v1.24.0.
type DecisionError struct {
	// Hook names the decision hook, such as "Authorizer".
	Hook string
	// Timeout is the hook's bound.
	Timeout time.Duration
	// NotCalled says that the hook was not called: a call of it that did
	// not return within Timeout still ran.
	NotCalled bool
}

func (e *DecisionError) Error() string {
	if e.NotCalled {
		return fmt.Sprintf("dnp3: %s was not called: a call of it that did not return within %v still runs", e.Hook, e.Timeout)
	}
	return fmt.Sprintf("dnp3: %s did not return within %v", e.Hook, e.Timeout)
}

// Is reports whether target is ErrDecisionTimedOut.
func (e *DecisionError) Is(target error) bool { return target == ErrDecisionTimedOut }

// DecisionStats counts the calls of one decision hook of the application
// (see ErrDecisionTimedOut). Since v1.24.0.
type DecisionStats struct {
	// Running is the number of calls of the hook that have not returned,
	// those the library stopped waiting for included.
	Running int
	// Abandoned is the number of calls the library stopped waiting for
	// (at the hook's bound, or because the server or client closed) that
	// have not returned.
	Abandoned int
	// AbandonedTotal counts the calls the library stopped waiting for,
	// whether or not they have returned since. It never decreases.
	AbandonedTotal uint64
	// Late counts the calls that returned after the library had stopped
	// waiting for them: their decision was discarded.
	Late uint64
	// NotCalled counts the decisions made without calling the hook,
	// because a call of it the library stopped waiting for still ran for
	// the same master: they failed closed.
	NotCalled uint64
}
