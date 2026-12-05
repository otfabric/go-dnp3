// SPDX-License-Identifier: MIT

// Package logx is how the library writes its log entries: a constant message
// plus key-value fields. They go to the application's logger as structured
// fields when it implements dnp3.FieldLogger, and as one formatted line
// otherwise.
//
// It is also how the library calls the application's code (guard.go): a
// call that does not return normally is logged with its stack, and its
// caller goes on with an error instead of the goroutine, and with it the
// process, ending. A call of the application's logger that does not return
// normally loses its entry and is reported once more through Errorf.
package logx

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
)

// Logger writes entries of one component. A nil *Logger discards everything,
// so call sites need no nil checks.
type Logger struct {
	base   dnp3.Logger
	fields dnp3.FieldLogger   // base with the component fields, when structured
	ctx    dnp3.ContextLogger // base, when context-aware
	static []any              // component fields, for the context path
	prefix string             // for the formatted path
	debug  func() bool
	// lane, when set, delivers every entry on its goroutine (On); level
	// then holds the result of debug as last read there.
	lane  *Lane
	level *atomic.Bool
	// lazy, with a lane, stands for fields: With leaves the call of the
	// application's FieldLogger.With to the lane's goroutine.
	lazy *lazyFields
}

// lazyFields is a FieldLogger.With made when first needed.
type lazyFields struct {
	once   sync.Once
	l      *Logger
	parent func() dnp3.FieldLogger
	kv     []any
	fl     dnp3.FieldLogger
}

func (z *lazyFields) get() dnp3.FieldLogger {
	z.once.Do(func() {
		if p := z.parent(); p != nil {
			z.fl = z.l.withFields(p, z.kv)
		}
	})
	return z.fl
}

// fieldLogger returns the structured logger with the component fields, or
// nil for the formatted path. With a lane it runs on its goroutine only.
func (l *Logger) fieldLogger() dnp3.FieldLogger {
	if l.lazy != nil {
		return l.lazy.get()
	}
	return l.fields
}

// On returns l writing its entries through lane: the application's logger
// is called on the lane's goroutine only, never on the caller's. Whether
// debug entries are written is read from the logger once here and then
// after each observation the lane delivers, on its goroutine.
func (l *Logger) On(lane *Lane) *Logger {
	if l == nil || lane == nil {
		return l
	}
	c := *l
	c.lane = lane
	c.level = new(atomic.Bool)
	c.level.Store(l.debug == nil || l.debugEnabled())
	if l.debug != nil {
		read := func() { c.level.Store(l.debugEnabled()) }
		lane.refresh.Store(&read)
		lane.read.Store(time.Now().UnixNano())
	}
	return &c
}

// send runs f, a call of the application's logger, through the lane, or
// at once without one.
func (l *Logger) send(f func()) {
	if l != nil && l.lane != nil {
		l.lane.Add(f)
		return
	}
	f()
}

// New returns a logger for a component ("client", "server"). kv are fields
// every entry of the component carries. A nil base returns nil.
func New(base dnp3.Logger, component string, kv ...any) *Logger {
	if base == nil {
		return nil
	}
	l := &Logger{base: base, prefix: "dnp3 " + component}
	l.static = append([]any{"component", "dnp3." + component}, kv...)
	if fl, ok := base.(dnp3.FieldLogger); ok {
		l.fields = l.withFields(fl, l.static)
	}
	l.ctx, _ = base.(dnp3.ContextLogger)
	if d, ok := base.(interface{ DebugEnabled() bool }); ok {
		l.debug = d.DebugEnabled
	}
	if len(kv) > 0 {
		l.prefix += format(kv)
	}
	return l
}

// With returns a logger that adds kv to every entry.
func (l *Logger) With(kv ...any) *Logger {
	if l == nil {
		return nil
	}
	c := *l
	c.static = append(append([]any(nil), l.static...), kv...)
	switch {
	case l.lane != nil && (l.fields != nil || l.lazy != nil):
		c.fields = nil
		c.lazy = &lazyFields{l: &c, parent: l.fieldLogger, kv: kv}
	case l.fields != nil:
		c.fields = c.withFields(l.fields, kv)
	}
	c.prefix += format(kv)
	return &c
}

// withFields returns fl.With(kv...), or nil, the formatted path, when that
// does not return normally.
func (l *Logger) withFields(fl dnp3.FieldLogger, kv []any) dnp3.FieldLogger {
	defer l.rescue()
	return fl.With(kv...)
}

// DebugEnabled reports whether a debug entry would be written. It is true
// unless the application's logger says otherwise, and false when its
// DebugEnabled does not return normally.
func (l *Logger) DebugEnabled() bool {
	if l != nil && l.level != nil {
		l.lane.Refresh()
		return l.level.Load()
	}
	return l != nil && (l.debug == nil || l.debugEnabled())
}

func (l *Logger) debugEnabled() bool {
	defer l.rescue()
	return l.debug()
}

// rescue ends a call of the application's logger that did not return
// normally: the entry is lost, and the failure is written as a formatted
// line through Errorf, which a logger that fails on one entry still takes.
// When that does not return normally either, it is dropped.
func (l *Logger) rescue() {
	if r := recover(); r != nil {
		l.loggerFailed(r)
	}
}

func (l *Logger) loggerFailed(r any) {
	defer func() { _ = recover() }()
	l.base.Errorf("%s", l.line(msgFailed, []any{"callback", "Logger", "value", r, "stack", string(debug.Stack())}))
}

// format renders fields as " key=value ...".
func format(kv []any) string {
	var sb strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&sb, " %v=%v", kv[i], kv[i+1])
	}
	return sb.String()
}

func (l *Logger) line(msg string, kv []any) string {
	return l.prefix + ": " + msg + format(kv)
}

// Debug writes a debug entry.
func (l *Logger) Debug(msg string, kv ...any) {
	if l == nil {
		return
	}
	l.send(func() {
		defer l.rescue()
		if fl := l.fieldLogger(); fl != nil {
			fl.DebugKV(msg, kv...)
		} else {
			l.base.Debugf("%s", l.line(msg, kv))
		}
	})
}

// Info writes an informational entry.
func (l *Logger) Info(msg string, kv ...any) {
	if l == nil {
		return
	}
	l.send(func() {
		defer l.rescue()
		if fl := l.fieldLogger(); fl != nil {
			fl.InfoKV(msg, kv...)
		} else {
			l.base.Infof("%s", l.line(msg, kv))
		}
	})
}

// Warn writes a warning.
func (l *Logger) Warn(msg string, kv ...any) {
	if l == nil {
		return
	}
	l.send(func() {
		defer l.rescue()
		if fl := l.fieldLogger(); fl != nil {
			fl.WarnKV(msg, kv...)
		} else {
			l.base.Warnf("%s", l.line(msg, kv))
		}
	})
}

// Error writes an error entry.
func (l *Logger) Error(msg string, kv ...any) {
	if l == nil {
		return
	}
	l.send(func() {
		defer l.rescue()
		if fl := l.fieldLogger(); fl != nil {
			fl.ErrorKV(msg, kv...)
		} else {
			l.base.Errorf("%s", l.line(msg, kv))
		}
	})
}

// DebugContext writes a debug entry that belongs to the request ctx came
// with, through the application's ContextLogger when it has one.
func (l *Logger) DebugContext(ctx context.Context, msg string, kv ...any) {
	if l == nil {
		return
	}
	if l.ctx == nil {
		l.Debug(msg, kv...)
		return
	}
	l.send(func() {
		defer l.rescue()
		l.ctx.DebugContext(ctx, msg, append(append([]any(nil), l.static...), kv...)...)
	})
}

// WarnContext is the warning counterpart of DebugContext.
func (l *Logger) WarnContext(ctx context.Context, msg string, kv ...any) {
	if l == nil {
		return
	}
	if l.ctx == nil {
		l.Warn(msg, kv...)
		return
	}
	l.send(func() {
		defer l.rescue()
		l.ctx.WarnContext(ctx, msg, append(append([]any(nil), l.static...), kv...)...)
	})
}
