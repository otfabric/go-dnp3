// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/internal/logx"
)

// Result is the answer of the outstation to a request.
type Result struct {
	// IIN are the internal indications of the last fragment.
	IIN app.IIN
	// Fragments are the response fragments, in order. Empty for requests
	// without a response.
	Fragments []*app.Fragment

	// request is the encoding of the request as sent; a session key
	// change's confirmation is a MAC over it.
	request []byte
	// raw are the encodings of Fragments, as received.
	raw [][]byte
	// sending and sent are when the request was handed to the link layer
	// and when that returned; arrived is when the first fragment of the
	// response reached the client.
	sending, sent, arrived time.Time
	// rx and rxFirst are the receive numbers (Client.rx) of the last
	// fragment and of the first.
	rx, rxFirst uint64
}

// Measurements returns the measurements of all fragments.
func (r *Result) Measurements() []Measurement {
	var out []Measurement
	for _, f := range r.Fragments {
		out = append(out, Measurements(f)...)
	}
	return out
}

// Headers returns the object headers of all fragments.
func (r *Result) Headers() []app.Header {
	var out []app.Header
	for _, f := range r.Fragments {
		out = append(out, f.Headers...)
	}
	return out
}

// transaction is one request waiting for its response.
type transaction struct {
	frags chan received
	errc  chan error
}

// received is a response fragment with its encoding, which secure
// authentication needs exactly as it was sent, the time it reached the
// client and its receive number (Client.rx).
type received struct {
	f   *app.Fragment
	raw []byte
	at  time.Time
	rx  uint64
}

func newTransaction() *transaction {
	return &transaction{frags: make(chan received, 16), errc: make(chan error, 1)}
}

// discardUnread reports the fragments t was given that its request did not
// take before it ended: they came too late for it (dnp3.ClientMetrics),
// reported at once. t is no longer
// pending, so no fragment follows them.
func (c *Client) discardUnread(ctx context.Context, t *transaction) {
	for {
		select {
		case r := <-t.frags:
			c.lateResponse(ctx, r.f)
		default:
			return
		}
	}
}

// accept takes a response fragment, on the session's goroutine.
func (t *transaction) accept(f *app.Fragment, raw []byte, at time.Time, rx uint64) bool {
	select {
	case t.frags <- received{f, raw, at, rx}:
		return true
	default:
		return false
	}
}

func (t *transaction) fail(err error) {
	if err == nil {
		err = dnp3.ErrClosed
	}
	select {
	case t.errc <- err:
	default:
	}
}

// acquire waits for the client's turn: one transaction at a time.
func (c *Client) acquire(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return dnp3.ErrClosed
	}
	if n := c.waiting; n >= c.opts.queueLimit {
		c.mu.Unlock()
		return fmt.Errorf("%w: %d requests waiting", dnp3.ErrBusy, n)
	}
	c.waiting++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.waiting--
		c.mu.Unlock()
	}()
	select {
	case c.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closeCh:
		return dnp3.ErrClosed
	}
}

func (c *Client) release() { <-c.turn }

// exchange sends one request and collects its response. The caller holds
// the turn.
//
// The request takes the next sequence number only once it is about to be
// sent: one refused before (WithMaxRequestFragment, or a critical request
// without session keys, keysFor) leaves no gap (IEEE 1815-2012 clause 4.3
// Rule 14). The response is received as Table 6-2 of
// clause 6.3 says: awaiting its first fragment, a fragment that is not
// the first (FIR) or has another sequence number is discarded (rows 3 and
// 5); during a multi-fragment response, a repeat of the last fragment is
// confirmed again (rows 8 and 14), and any other fragment but the next
// abandons the response with dnp3.ErrProtocol, unconfirmed (rows 9, 11,
// 13 and 15 to 17), and so does the fragment that would take the
// response beyond WithMaxResponse, each fragment counted by fragmentCost.
//
// An automatic task's request is not sent while the handler's queue is
// full (attempt waits for room before the first): the second request of a
// two-step exchange, such as a time synchronization, then fails with
// dnp3.ErrBusy.
func (c *Client) exchange(ctx context.Context, fc app.FunctionCode, hs []app.Header) (out *Result, outErr error) {
	if err := c.allows(fc); err != nil {
		return nil, err
	}
	if isAutomatic(ctx) && c.handlerFull() {
		return nil, fmt.Errorf("%w: handler queue full: automatic %s request not sent", dnp3.ErrBusy, fc)
	}
	c.mu.Lock()
	sess := c.sess
	seq := c.seq
	c.mu.Unlock()
	if sess == nil {
		return nil, dnp3.ErrNotConnected
	}
	if err := c.keysFor(fc); err != nil {
		return nil, err
	}
	req := &app.Fragment{Control: app.SingleControl(seq), Function: fc, Headers: hs}
	if err := c.fits(req); err != nil {
		return nil, err
	}
	aggressive, err := c.aggressive(req)
	if err != nil {
		return nil, err
	}
	data, err := req.Encode()
	if err != nil {
		return nil, err
	}
	t := newTransaction()
	defer func() {
		c.mu.Lock()
		if c.pending == t {
			c.pending = nil
		}
		c.mu.Unlock()
		c.discardUnread(ctx, t)
	}()

	if c.log.DebugEnabled() {
		c.log.DebugContext(ctx, "request sent", "fragment", logx.Fragment(req))
	}
	res := &Result{request: data}
	// sendMu is held while a fragment is handled, for its confirmation:
	// the request waits for it within its context.
	if err := c.lockSend(ctx); err != nil {
		return nil, err
	}
	// The sequence number is taken only now that the request is sent
	// (IEEE 1815-2012 clause 4.3 Rule 14).
	c.mu.Lock()
	c.seq = app.NextSeq(seq)
	c.pending = t
	c.mu.Unlock()
	res.sending = time.Now()
	// From here the request may have reached the outstation: a control
	// that gets no response may have been executed (outcomeUnknown).
	defer func() {
		if outErr != nil && isControl(fc) && (out == nil || len(out.Fragments) == 0) {
			outErr = outcomeUnknown(fc, outErr)
		}
	}()
	if isTimeSync(fc, hs) {
		// IEEE 1815-2012 clause 10.3.4.1: as unconfirmed user data, with
		// no link layer retries.
		err = sess.SendUnconfirmed(ctx, data)
	} else {
		err = sess.Send(ctx, data)
	}
	res.sent = time.Now()
	if err != nil {
		c.unlockSend()
		return nil, sendError(err)
	}
	// Reported while sendMu is held, so before the fragments of its
	// response (receiveLocked).
	c.sent(ctx, req, len(data))
	c.unlockSend()
	if fc.NoAck() {
		if aggressive {
			return res, nil
		}
		return res, c.noAckChallenge(ctx, sess, t, fc, seq, data)
	}

	timer := time.NewTimer(c.opts.responseTimeout)
	defer timer.Stop()
	expect := seq
	var last []byte // the last fragment accepted
	held := 0       // the cost of the fragments accepted (fragmentCost), at most WithMaxResponse
	challenged := false
	// errIIN are the error indications of the fragments accepted: those of
	// every fragment, not only the last, reject the request (IEEE
	// 1815-2012 clause 4.4.4.3 Rule 8 for a SELECT).
	var errIIN app.IIN
	// restarts counts the restarts of the response timer since the last
	// fragment accepted that did not come with a new fragment: at most
	// maxRestarts (restart).
	restarts := 0
	restart := func() {
		if restarts < maxRestarts {
			restarts++
			timer.Reset(c.opts.responseTimeout)
		}
	}
	for {
		select {
		case rf := <-t.frags:
			f := rf.f
			if f.Function == app.FuncAuthResponse {
				// Secure authentication: a challenge of the request or of
				// a CONFIRM, or an error (IEEE 1815-2012 clauses 7.5.1.3,
				// 7.5.2.3.2 j).
				critical, ofRequest := c.challenged(f.Control.Seq, seq, data, len(res.Fragments) > 0)
				if critical == nil {
					c.onStrayAuth(ctx, sess, f, rf.raw)
					continue
				}
				next, err := c.onAuthResponse(ctx, sess, f, rf.raw, critical)
				if err != nil {
					c.onAuthFailure(fc, aggressive, err)
					return res, err
				}
				if next >= 0 {
					if ofRequest {
						expect, challenged = uint8(next&0x0F), true // an application sequence number, 0..15
					}
					restart()
					continue
				}
			}
			if len(res.Fragments) == 0 {
				// AwaitFirst.
				if f.Control.Seq != expect || !f.Control.FIR {
					c.log.Debug("response fragment out of sequence ignored", "seq", f.Control.Seq, "want", expect)
					c.lateResponse(ctx, f)
					continue
				}
				res.arrived = rf.at
				if challenged {
					c.challengeAccepted()
				}
			} else {
				// Assembly.
				if bytes.Equal(rf.raw, last) {
					c.log.Debug("repeated response fragment", "seq", f.Control.Seq)
					c.confirmSolicited(ctx, sess, f, rf.raw)
					restart()
					continue
				}
				if f.Control.Seq != expect || f.Control.FIR {
					return res, fmt.Errorf("%w: response fragment seq %d (FIR %t) where seq %d was due: %s response abandoned",
						dnp3.ErrProtocol, f.Control.Seq, f.Control.FIR, expect, fc)
				}
			}
			cost := fragmentCost(f, rf.raw)
			if cost > c.opts.maxResponse-held {
				return res, fmt.Errorf("%w: response fragment seq %d would take the %s response beyond %d octets (WithMaxResponse): response abandoned",
					dnp3.ErrProtocol, f.Control.Seq, fc, c.opts.maxResponse)
			}
			held += cost
			var beforeIIN func(app.FunctionCode)
			if f.Control.FIN {
				// What follows the last fragment, such as a challenge of
				// its CONFIRM (IEEE 1815-2012 clause 7.5.2.3.2 j), is no
				// longer this request's.
				c.mu.Lock()
				if c.pending == t {
					c.pending = nil
				}
				beforeIIN = c.beforeIIN
				c.mu.Unlock()
			}
			c.confirmSolicited(ctx, sess, f, rf.raw)
			last = rf.raw
			res.Fragments = append(res.Fragments, f)
			res.raw = append(res.raw, rf.raw)
			res.IIN = f.IIN
			if len(res.Fragments) == 1 {
				res.rxFirst = rf.rx
			}
			res.rx = rf.rx
			errIIN |= f.IIN & dnp3.IINErrorBits
			c.events.response(f, cost, false, isAutomatic(ctx))
			if f.Control.FIN {
				if beforeIIN != nil {
					beforeIIN(fc) // a test's
				}
				c.onIIN(ctx, f.IIN, rf.rx)
				if errIIN != 0 {
					return res, &dnp3.IINError{Function: fc, IIN: f.IIN | errIIN}
				}
				return res, nil
			}
			expect = app.NextSeq(expect)
			restarts = 0
			timer.Reset(c.opts.responseTimeout)
		case err := <-t.errc:
			return res, fmt.Errorf("%w: %w", dnp3.ErrConnectionLost, err)
		case <-timer.C:
			return res, fmt.Errorf("%w: no response to %s (seq %d) within %v", dnp3.ErrTimeout, fc, expect, c.opts.responseTimeout)
		case <-ctx.Done():
			return res, ctx.Err()
		case <-c.closeCh:
			return res, dnp3.ErrClosed
		}
	}
}

// confirmSolicited confirms a solicited response fragment that asks for it
// (CON), raw as received, unless WithSolicitedConfirm turned that off.
func (c *Client) confirmSolicited(ctx context.Context, sess *channel.Session, f *app.Fragment, raw []byte) {
	if !f.Control.CON {
		return
	}
	if c.opts.noSolConfirm {
		c.log.Debug("response not confirmed (WithSolicitedConfirm)", "seq", f.Control.Seq)
		return
	}
	c.confirmResponse(ctx, sess, f, raw, false)
}

// fits checks, with WithMaxRequestFragment, that a request fits the
// request fragment limit before secure authentication adds its aggressive
// mode objects, so that a request refused for its size does not use up a
// challenge sequence number. aggressive adds them only when the request
// still fits with them.
func (c *Client) fits(req *app.Fragment) error {
	lim := c.opts.maxTxFragment
	if lim == 0 {
		return nil
	}
	data, err := req.Encode()
	if err != nil {
		return err
	}
	if len(data) > lim {
		return invalidOption("%s request of %d octets exceeds the request fragment limit of %d (WithMaxRequestFragment)", req.Function, len(data), lim)
	}
	return nil
}

// isTimeSync reports whether a request is a time synchronization message
// of IEEE 1815-2012 clause 10.3.4.1: DELAY_MEASURE, RECORD_CURRENT_TIME or
// a WRITE of g50v1 or g50v3.
func isTimeSync(fc app.FunctionCode, hs []app.Header) bool {
	switch fc {
	case app.FuncDelayMeasure, app.FuncRecordCurrentTime:
		return true
	case app.FuncWrite:
		for _, h := range hs {
			if h.GV == app.G50V1 || h.GV == app.G50V3 {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func sendError(err error) error {
	switch {
	case errors.Is(err, dnp3.ErrConnectionLost), errors.Is(err, dnp3.ErrClosed),
		errors.Is(err, dnp3.ErrTimeout), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return fmt.Errorf("%w: %w", dnp3.ErrConnectionLost, err)
	}
}

// do runs fn with the turn held, reporting to metrics and repeating it as
// WithRetry says when idempotent.
func (c *Client) do(ctx context.Context, fc app.FunctionCode, idempotent bool, fn func(ctx context.Context) error) error {
	remote := c.remoteAddr()
	out := uint16(c.opts.remote)
	if c.rm != nil {
		c.rm.OnRequest(remote, out, fc)
	}
	start := time.Now()
	attempts := 1
	var backoff time.Duration
	if r := c.opts.retry; r != nil && idempotent {
		attempts, backoff = r.Attempts, r.Backoff
	}
	var err error
	for i := 1; ; i++ {
		err = c.attempt(ctx, fn)
		if err == nil || i >= attempts || !retryable(ctx, err) {
			break
		}
		wait := jittered(backoff, c.opts.retry.Jitter)
		c.log.WarnContext(ctx, "request failed, retrying", "function", fc.String(), "attempt", i,
			"retry_in", wait.String(), "error", err)
		if c.rm != nil {
			c.rm.OnRetry(remote, out, fc, i, err)
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			err = ctx.Err()
		case <-c.closeCh:
			err = dnp3.ErrClosed
		}
		if ctx.Err() != nil || c.isClosed() {
			break
		}
		backoff = min(2*backoff, c.opts.retry.MaxBackoff)
	}
	if c.rm != nil {
		c.rm.OnRequestDone(c.remoteAddr(), out, fc, time.Since(start), err)
	}
	return err
}

// attempt runs fn once with the turn held. An automatic task's attempt
// waits first while the handler's queue is full, and starts only with the
// turn and room in the queue: so each automatic request starts below the
// bound of the queue (maxNotices, maxNoticeCost).
//
// The calls of the application's metrics that fn makes are handed to the
// observation goroutine at once, in the order fn makes them: a metric
// may call into the client, as it runs there.
func (c *Client) attempt(ctx context.Context, fn func(ctx context.Context) error) error {
	auto := isAutomatic(ctx)
	for {
		if auto {
			if err := c.waitRoom(ctx); err != nil {
				return err
			}
		}
		if err := c.acquire(ctx); err != nil {
			return err
		}
		if !auto || !c.handlerFull() {
			break
		}
		// The queue filled while waiting for the turn.
		c.release()
	}
	defer c.release()
	return fn(ctx)
}

// isControl reports whether fc executes controls: OPERATE,
// DIRECT_OPERATE and DIRECT_OPERATE_NO_ACK.
func isControl(fc app.FunctionCode) bool {
	return fc == app.FuncOperate || fc == app.FuncDirectOperate || fc == app.FuncDirectOperateNoAck
}

// outcomeUnknown is err of a control request that was handed to the link
// layer and got no response: it wraps dnp3.ErrOutcomeUnknown as well.
func outcomeUnknown(fc app.FunctionCode, err error) error {
	return fmt.Errorf("%w: %s sent, no response: %w", dnp3.ErrOutcomeUnknown, fc, err)
}

// automaticKey marks the context of an automatic task (runTask).
type automaticKey struct{}

// isAutomatic reports whether ctx is that of an automatic task.
func isAutomatic(ctx context.Context) bool {
	v, _ := ctx.Value(automaticKey{}).(bool)
	return v
}

// handlerFull reports whether the Handler's queue is full; without a
// Handler, responses are not queued and it never is.
func (c *Client) handlerFull() bool {
	return c.opts.handler != nil && c.events.full()
}

// waitRoom waits until the Handler's queue is not full.
func (c *Client) waitRoom(ctx context.Context) error {
	for c.handlerFull() {
		select {
		case <-c.events.room:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closeCh:
			return dnp3.ErrClosed
		}
	}
	return nil
}

// maxRestarts bounds the restarts of the response timer that come without
// a new fragment of the response: for a repeat of the last fragment
// accepted (IEEE 1815-2012 Table 6-2 rows 8 and 14) and for a secure
// authentication challenge. An outstation does not retry a solicited
// response (clause 4.3 Rule 17), so a repeat comes from a lower layer and
// a few suffice; past them, the repeat or the challenge is still handled
// but the response must go on within the running response timeout.
const maxRestarts = 3

// objectCost is what a response fragment counts for each object it
// decodes to (app.Decode): an Object and its boxed value keep 40 to 50
// octets of memory (measured for packed binary inputs g1v1 and g3v1,
// binary inputs g1v2, events g2v2 and analog inputs g30v1 and g30v4), while
// packed variations carry up to eight objects in one octet.
const objectCost = 48

// headerCost is what a response fragment counts for each object header it
// decodes to: an app.Header keeps 48 octets of memory on a 64-bit
// platform, while a header without objects (a count of 0) takes 4 octets
// of the fragment.
const headerCost = 48

// fragmentCost is what a response fragment counts against WithMaxResponse
// and the Handler's queue: its octets, or objectCost for each object and
// headerCost for each object header it decodes to when that is more. What
// the client keeps of a fragment, its octets and the decoded fragment,
// then stays within a small multiple of its cost, however densely the
// objects and headers are packed.
func fragmentCost(f *app.Fragment, raw []byte) int {
	decoded := min(len(f.Headers), math.MaxInt/2/headerCost) * headerCost
	for _, h := range f.Headers {
		decoded += min(len(h.Objects), (math.MaxInt-decoded)/objectCost) * objectCost
	}
	return max(len(raw), decoded)
}

// retryable reports whether a failed attempt may be repeated: transport
// failures and timeouts, while the caller's context is still alive.
func retryable(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	return errors.Is(err, dnp3.ErrTimeout) || errors.Is(err, dnp3.ErrConnectionLost) || errors.Is(err, dnp3.ErrNotConnected)
}

// request is a single exchange through do.
func (c *Client) request(ctx context.Context, fc app.FunctionCode, idempotent bool, hs ...app.Header) (*Result, error) {
	var res *Result
	err := c.do(ctx, fc, idempotent, func(ctx context.Context) error {
		var err error
		res, err = c.exchange(ctx, fc, hs)
		return err
	})
	return res, err
}

// allows returns the error of a request of a function code
// WithAllowedFunctions does not list, or nil.
func (c *Client) allows(fcs ...app.FunctionCode) error {
	if c.opts.allowed == nil {
		return nil
	}
	for _, fc := range fcs {
		switch fc {
		case app.FuncConfirm, app.FuncAuthRequest, app.FuncAuthRequestNoAck:
			continue
		default:
		}
		if !c.opts.allowed[fc] {
			return fmt.Errorf("%w: %s is not among WithAllowedFunctions: not sent", dnp3.ErrRefused, fc)
		}
	}
	return nil
}
