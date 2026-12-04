// SPDX-License-Identifier: MIT

package channel

import (
	"context"
	"sync"
)

// Reports holds calls of the application's metrics that arose while their
// caller held its own locks, such as a client's turn or its send lock, so
// that they are made once it released them: a method that calls back into
// the client then finds those locks free. A nil *Reports makes each call at
// once.
//
// A session reports the frames it wrote under its own lock (pmu) after
// releasing it, to the Reports of the context the frames were sent with
// when there is one.
type Reports struct {
	mu    sync.Mutex
	calls []func()
}

// Add records call, or makes it at once when r is nil.
func (r *Reports) Add(call func()) {
	if r == nil {
		call()
		return
	}
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
}

// Flush makes the recorded calls, in the order they were added. The caller
// holds none of its locks.
func (r *Reports) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	calls := r.calls
	r.calls = nil
	r.mu.Unlock()
	for _, call := range calls {
		call()
	}
}

type reportsKey struct{}

// WithReports returns ctx carrying r; a nil r returns ctx.
func WithReports(ctx context.Context, r *Reports) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, reportsKey{}, r)
}

// ReportsFrom returns the Reports of WithReports, or nil.
func ReportsFrom(ctx context.Context) *Reports {
	r, _ := ctx.Value(reportsKey{}).(*Reports)
	return r
}
