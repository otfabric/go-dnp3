// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// OperateType says how a control reached the outstation.
type OperateType uint8

// Operate types.
const (
	// SelectBeforeOperate: the OPERATE of a select-before-operate pair.
	SelectBeforeOperate OperateType = iota
	// DirectOperate: DIRECT_OPERATE, answered with the status.
	DirectOperate
	// DirectOperateNoAck: DIRECT_OPERATE_NR, not answered.
	DirectOperateNoAck
)

// String returns "select-before-operate", "direct-operate" or
// "direct-operate-no-ack".
func (o OperateType) String() string {
	switch o {
	case SelectBeforeOperate:
		return "select-before-operate"
	case DirectOperate:
		return "direct-operate"
	default:
		return "direct-operate-no-ack"
	}
}

// Command is one control a master sent.
type Command struct {
	// GV is the object of the control: app.G12V1 (control relay output
	// block), app.G12V2 (pattern control block) or app.G41V1..app.G41V4
	// (analog output block).
	GV app.GroupVariation
	// Index is the point index.
	Index uint32
	// Value is an app.CROB or an app.AnalogOutput. Its Status field is
	// zero: a control whose request carries another status does not reach
	// the Handler. NON_PARTICIPATING (126) is echoed unchanged (IEEE
	// 1815-2012 Table 11-7 footnote a, p. 330), any other status is
	// answered with FORMAT_ERROR (TB2014-002), and a CROB with the queue
	// bit set with NOT_SUPPORTED (A.8.1.2.2, p. 506).
	//
	// A CROB with Count 0 is passed on as it came. IEEE 1815-2012
	// A.8.1.2.2 (p. 506) makes support for it optional; an outstation that
	// supports it does not change the output, ignores the on and off
	// times and returns the status it would have returned. That is the
	// Handler's to do.
	Value app.Value
	// Master is the link address of the master that sent the control.
	Master link.Address
}

// Handler executes controls. Its methods are called on the goroutine of
// the master's association, one request at a time per master; a slow
// handler delays that master's requests, not the others'.
//
// The returned status is echoed to the master. A handler that does not
// support a point returns app.StatusNotSupported; the response then also
// sets IIN2.2 (PARAMETER_ERROR).
//
// A handler, and every optional handler interface, may call
// [Server.Close]: Close does not wait for the association goroutine it is
// called on, and counts it as abandoned until the handler returns
// (Server.Abandoned, Server.AbandonedRunning). ctx is canceled when the
// server closes; a handler that does not return within WithCloseTimeout of
// Close is abandoned and counted alike.
type Handler interface {
	// Select checks whether the control could be executed now, without
	// executing it.
	Select(ctx context.Context, c Command) app.CommandStatus

	// Operate executes the control.
	Operate(ctx context.Context, c Command, op OperateType) app.CommandStatus
}

// NopHandler is a [Handler] that supports no control. Embed it in your
// own type to implement the optional handler interfaces only.
type NopHandler struct{}

// Select returns app.StatusNotSupported.
func (NopHandler) Select(context.Context, Command) app.CommandStatus { return app.StatusNotSupported }

// Operate returns app.StatusNotSupported.
func (NopHandler) Operate(context.Context, Command, OperateType) app.CommandStatus {
	return app.StatusNotSupported
}

// HandlerFunc adapts a function to a [Handler] that executes direct
// operates and select-before-operate pairs alike: Select returns success
// for every control the function would be called with, Operate calls it.
type HandlerFunc func(ctx context.Context, c Command, op OperateType) app.CommandStatus

// Select returns app.StatusSuccess.
func (HandlerFunc) Select(context.Context, Command) app.CommandStatus { return app.StatusSuccess }

// Operate calls f.
func (f HandlerFunc) Operate(ctx context.Context, c Command, op OperateType) app.CommandStatus {
	return f(ctx, c, op)
}

// RestartHandler is an optional interface of the [Handler]: without it,
// COLD_RESTART and WARM_RESTART are answered with IIN2.0
// (NO_FUNC_CODE_SUPPORT).
type RestartHandler interface {
	// Restart schedules a restart and returns the time after which the
	// master may poll again. The outstation answers before the restart
	// takes place; restarting the process (or calling Server.Restart) is
	// up to the handler. A non-nil error refuses the restart.
	Restart(ctx context.Context, cold bool) (time.Duration, error)
}

// TimeHandler is an optional interface of the [Handler]. The outstation
// keeps its own clock, set by time synchronization; a TimeHandler is told
// of every synchronization as well, for example to set the device clock.
type TimeHandler interface {
	SetTime(ctx context.Context, t time.Time)
}

// ApplicationHandler is an optional interface of the [Handler] for the
// function codes that act on the outstation's applications:
// INITIALIZE_DATA, INITIALIZE_APPL, START_APPL, STOP_APPL, SAVE_CONFIG and
// ACTIVATE_CONFIG. It returns the IIN2 bits of the response: the request
// errors IIN2.0 to IIN2.2, or 0 for success, and IIN2.4
// (ALREADY_EXECUTING, IEEE 1815-2012 4.5.13, p. 87) while the operation
// requested is still running; other bits are ignored. Without it these
// functions are answered with IIN2.0.
//
// A successful SAVE_CONFIG is answered with a time delay of 0 (g52v2,
// 4.4.12, p. 60): the handler has saved the configuration when it
// returns. INITIALIZE_DATA is obsolete, and new designs shall not
// implement it (4.4.10, p. 58): a handler returns
// app.IINNoFuncCodeSupport for it.
type ApplicationHandler interface {
	Application(ctx context.Context, fc app.FunctionCode, headers []app.Header) app.IIN
}

// ActivateConfigHandler is an optional interface of the [Handler] for
// ACTIVATE_CONFIG (function code 31). When the handler implements it,
// ACTIVATE_CONFIG goes to ActivateConfig instead of [ApplicationHandler].
//
// headers are the request's objects: file specifications (g70v8, as
// app.FileSpecification) or octet strings (g110) that name the
// configurations to activate. ActivateConfig returns the status of
// requested operation and the IIN2 error bits of the response. Without an
// error bit the response carries the status in one g91v1 object with
// qualifier 0x07 (count 1); with one, the response has no object. A status
// that does not encode (app.ActivateConfigStatus.Raw) or does not fit the
// largest response fragment is answered with IIN2.2 (PARAMETER_ERROR).
//
// ActivateConfig checks the request; it does not activate. IEEE 1815-2012
// 4.4.20 (p. 78) has the outstation complete the transmission of the
// g91v1 response before it starts the activation, and activate nothing
// when a check fails. The outstation sends the response after
// ActivateConfig returns, so a handler starts the activation after that,
// for example from a goroutine. The response's IIN reflect the current
// conditions: the handler does not set IIN2.5 for a failed check, and
// IIN1.7 is set by the restart itself, not in anticipation of it.
type ActivateConfigHandler interface {
	ActivateConfig(ctx context.Context, headers []app.Header) (app.ActivateConfigStatus, app.IIN)
}

// AttributeSetWriteHandler is an optional interface of the [Handler]: it is
// told of a write of a writable device attribute of a set of
// WithAttributeSet before the outstation stores it, and refuses it with an
// error (answered with PARAMETER_ERROR).
type AttributeSetWriteHandler interface {
	WriteAttributeSet(ctx context.Context, set uint16, variation uint8, a app.Attribute) error
}

// WriteHandler is an optional interface of the [Handler] for WRITE
// requests on objects the outstation does not handle itself: device
// attributes (group 0) and octet strings (group 110). The outstation
// calls WriteOctetString before it stores a written octet string in its
// database: an octet string the handler refuses is not stored and
// produces no event. Errors are answered with IIN2.2 (PARAMETER_ERROR).
type WriteHandler interface {
	WriteAttribute(ctx context.Context, variation uint8, a app.Attribute) error
	WriteOctetString(ctx context.Context, index uint32, data []byte) error
}
