// SPDX-License-Identifier: MIT

// Package appframe tells whether the calling goroutine is one of the
// library's goroutines that call the application's code, by the frame
// that goroutine runs under, not by an identifier of the goroutine: a
// Close called from a callback must not wait for the goroutine it runs on.
//
// There are two kinds of such goroutines, each run under a frame of its
// own: Serve runs the body of a goroutine that calls the application's
// handlers and decision hooks (a server's association, a client's
// dispatcher, a decision hook's call), and Observe the body of an
// observation lane's goroutine (the logger, metrics and security events).
// InServe and InObserve report whether that frame is on the calling
// goroutine's stack. The library calls Close on none of these goroutines
// itself: a Close that finds the frame is called from the application's
// code.
//
// The answer says what kind of goroutine the caller is, not of which
// server or client: a Close that trusts it does not wait for one goroutine
// of that kind of its own, and counts it as abandoned, whether it is its
// caller or one of the same kind that it left for a callback of another
// server or client. A false negative (the frame is not found, for example
// in a goroutine that a callback starts) makes Close wait for its caller
// until its bound, and then count it as abandoned. Neither function ever
// reports true for a goroutine that does not run under its frame.
//
// This is the only package of the module that reads a stack
// (TestNoGoroutineIdentity, in the module's root).
package appframe

import (
	"reflect"
	"runtime"
)

// Serve runs f, the body of a goroutine that calls the application's
// handlers or decision hooks. Its frame is what InServe looks for, so it is
// never inlined (TestFramesNotInlined).
//
//go:noinline
func Serve(f func()) {
	f()
}

// Observe runs f, the body of an observation lane's goroutine. Its frame is
// what InObserve looks for, so it is never inlined (TestFramesNotInlined).
//
//go:noinline
func Observe(f func()) {
	f()
}

var (
	serveEntry   = reflect.ValueOf(Serve).Pointer()
	observeEntry = reflect.ValueOf(Observe).Pointer()
)

// InServe reports whether the calling goroutine runs under Serve.
func InServe() bool { return inside(serveEntry) }

// InObserve reports whether the calling goroutine runs under Observe.
func InObserve() bool { return inside(observeEntry) }

// inside reports whether the function that starts at entry is on the
// calling goroutine's stack, at any depth. It walks the whole stack: it is
// meant for Close, not for a hot path.
func inside(entry uintptr) bool {
	pcs := make([]uintptr, 64)
	for {
		n := runtime.Callers(2, pcs)
		if n < len(pcs) {
			pcs = pcs[:n]
			break
		}
		pcs = make([]uintptr, 2*len(pcs))
	}
	frames := runtime.CallersFrames(pcs)
	for {
		f, more := frames.Next()
		if f.Entry == entry {
			return true
		}
		if !more {
			return false
		}
	}
}
