// SPDX-License-Identifier: MIT

package e2e

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/client"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/server"
)

// lossMode is what lossProxy does to the first response to the request
// it is armed for.
type lossMode int

const (
	// dropResponse drops it: the master's request times out.
	dropResponse lossMode = iota
	// cutConnection closes both connections instead of forwarding it: the
	// master loses the connection after the outstation carried out the
	// request.
	cutConnection
)

func (m lossMode) String() string {
	if m == dropResponse {
		return "response lost"
	}
	return "connection lost"
}

// lossProxy is a TCP proxy between a master and an outstation that reads
// whole link frames (IEEE 1815-2012 clause 9.2). Armed for a function
// code, it counts the requests of that function the outstation receives,
// with their sequence numbers, and loses the first response that follows
// one of them as its mode says. Every request and response is a single
// frame here.
type lossProxy struct {
	l      net.Listener
	target string
	mode   lossMode

	mu      sync.Mutex
	armed   bool
	fc      app.FunctionCode
	pending bool // a request of fc went to the outstation, its response not yet seen
	fired   bool
	seqs    []uint8
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
}

func newLossProxy(t *testing.T, target string, mode lossMode) *lossProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &lossProxy{l: l, target: target, mode: mode, conns: map[net.Conn]struct{}{}}
	p.wg.Go(p.accept)
	t.Cleanup(p.close)
	return p
}

func (p *lossProxy) addr() string { return p.l.Addr().String() }

// arm starts counting the requests of fc and losing the first response
// to one of them.
func (p *lossProxy) arm(fc app.FunctionCode) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed, p.fc, p.pending, p.fired, p.seqs = true, fc, false, false, nil
}

// sent returns the sequence numbers of the requests of the armed function
// the outstation received, and whether a response was lost.
func (p *lossProxy) sent() ([]uint8, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.seqs), p.fired
}

func (p *lossProxy) accept() {
	for {
		in, err := p.l.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = in.Close()
			continue
		}
		p.mu.Lock()
		if p.conns == nil {
			p.mu.Unlock()
			_ = in.Close()
			_ = out.Close()
			return
		}
		p.conns[in], p.conns[out] = struct{}{}, struct{}{}
		p.mu.Unlock()
		p.wg.Go(func() { p.pump(in, out, true) })
		p.wg.Go(func() { p.pump(out, in, false) })
	}
}

// pump forwards the frames from src to dst; fromMaster says which way.
// The application layer starts after the transport header: data[1] is
// the application control octet and data[2] the function code.
func (p *lossProxy) pump(src, dst net.Conn, fromMaster bool) {
	defer func() { _ = src.Close(); _ = dst.Close() }()
	r := link.NewReader(src)
	for {
		f, err := r.ReadFrame()
		if errors.Is(err, link.ErrFraming) {
			continue
		}
		if err != nil {
			return
		}
		lose := false
		if len(f.Data) >= 3 {
			fc := app.FunctionCode(f.Data[2])
			p.mu.Lock()
			switch {
			case fromMaster && p.armed && fc == p.fc:
				p.seqs = append(p.seqs, f.Data[1]&0x0F)
				p.pending = true
			case !fromMaster && fc == app.FuncResponse && p.armed && p.pending && !p.fired:
				p.pending, p.fired, lose = false, true, true
			}
			p.mu.Unlock()
		}
		if lose && p.mode == cutConnection {
			return
		}
		if lose {
			continue
		}
		b, err := f.Encode()
		if err != nil {
			return
		}
		if _, err := dst.Write(b); err != nil {
			return
		}
	}
}

func (p *lossProxy) close() {
	_ = p.l.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
	p.mu.Unlock()
	p.wg.Wait()
}

// executions counts, at the outstation, what the application carried
// out: controls selected and operated, restarts, octet strings written,
// files opened for writing and file blocks written.
type executions struct {
	server.NopHandler
	selects, operates, restarts, writes atomic.Int64
	opens, blocks                       atomic.Int64
	fs                                  *memFS
}

func (e *executions) Select(context.Context, server.Command) app.CommandStatus {
	e.selects.Add(1)
	return app.StatusSuccess
}

func (e *executions) Operate(context.Context, server.Command, server.OperateType) app.CommandStatus {
	e.operates.Add(1)
	return app.StatusSuccess
}

func (e *executions) Restart(context.Context, bool) (time.Duration, error) {
	e.restarts.Add(1)
	return time.Second, nil
}

func (e *executions) WriteAttribute(context.Context, uint8, app.Attribute) error { return nil }

func (e *executions) WriteOctetString(context.Context, uint32, []byte) error {
	e.writes.Add(1)
	return nil
}

// countingFS is memFS counting the files opened for writing and the
// blocks written.
type countingFS struct {
	*memFS
	e *executions
}

func (c countingFS) Open(ctx context.Context, req server.FileRequest) (server.File, app.FileStatus) {
	f, st := c.memFS.Open(ctx, req)
	if f == nil || req.Mode == app.FileModeRead {
		return f, st
	}
	c.e.opens.Add(1)
	return countingFile{File: f, e: c.e}, st
}

type countingFile struct {
	server.File
	e *executions
}

func (f countingFile) Write(b []byte) (int, error) {
	f.e.blocks.Add(1)
	return f.File.Write(b)
}

// TestNoResendOfNonIdempotentRequests: whatever ends a request without
// its response, a lost response (the response timeout) or a lost
// connection after the outstation carried it out, the master with
// WithRetry and WithReconnect configured never sends a control, a
// restart, a WRITE or a file write again: counted at the outstation, the
// application carries each out once. IEEE 1815-2012 clause 4.4.4.3 Rule 9
// (the select-operate sequence is not retried), clause 4.4.5 Rule 2
// (DIRECT_OPERATE is never retried); WithRetry repeats only what is safe
// to repeat (client.Retry). A READ that lost its response is sent again,
// as a new request with the next sequence number (clause 4.3 Rule 14),
// which shows that the faults reach the master and that WithRetry is in
// force.
func TestNoResendOfNonIdempotentRequests(t *testing.T) {
	type op struct {
		name string
		fc   app.FunctionCode // the request whose response is lost
		run  func(ctx context.Context, c *client.Client) error
		// count is what the outstation carried out of it.
		count func(e *executions) map[string]int64
		want  map[string]int64
	}
	crob := client.CROB(0, app.OpLatchOn, 0, 0)
	ops := []op{
		{"direct operate", app.FuncDirectOperate,
			func(ctx context.Context, c *client.Client) error {
				_, err := c.Operate(ctx, client.DirectOperate, crob)
				return err
			},
			func(e *executions) map[string]int64 { return map[string]int64{"operate": e.operates.Load()} },
			map[string]int64{"operate": 1}},
		{"select of select-before-operate", app.FuncSelect,
			func(ctx context.Context, c *client.Client) error {
				_, err := c.Operate(ctx, client.SelectBeforeOperate, crob)
				return err
			},
			func(e *executions) map[string]int64 {
				return map[string]int64{"select": e.selects.Load(), "operate": e.operates.Load()}
			},
			map[string]int64{"select": 1, "operate": 0}},
		{"operate of select-before-operate", app.FuncOperate,
			func(ctx context.Context, c *client.Client) error {
				_, err := c.Operate(ctx, client.SelectBeforeOperate, crob)
				return err
			},
			func(e *executions) map[string]int64 {
				return map[string]int64{"select": e.selects.Load(), "operate": e.operates.Load()}
			},
			map[string]int64{"select": 1, "operate": 1}},
		{"write", app.FuncWrite,
			func(ctx context.Context, c *client.Client) error {
				_, err := c.Write(ctx, app.Ranged(app.GV(110, 3), 0, app.OctetString{Data: []byte("new")}))
				return err
			},
			func(e *executions) map[string]int64 { return map[string]int64{"write": e.writes.Load()} },
			map[string]int64{"write": 1}},
		{"cold restart", app.FuncColdRestart,
			func(ctx context.Context, c *client.Client) error { _, err := c.ColdRestart(ctx); return err },
			func(e *executions) map[string]int64 { return map[string]int64{"restart": e.restarts.Load()} },
			map[string]int64{"restart": 1}},
		{"warm restart", app.FuncWarmRestart,
			func(ctx context.Context, c *client.Client) error { _, err := c.WarmRestart(ctx); return err },
			func(e *executions) map[string]int64 { return map[string]int64{"restart": e.restarts.Load()} },
			map[string]int64{"restart": 1}},
		{"file open for writing", app.FuncOpenFile,
			func(ctx context.Context, c *client.Client) error {
				_, err := c.WriteFile(ctx, "/new.bin", bytes.NewReader([]byte("content")), 7, client.FileOptions{})
				return err
			},
			func(e *executions) map[string]int64 {
				return map[string]int64{"open": e.opens.Load(), "block": e.blocks.Load()}
			},
			map[string]int64{"open": 1, "block": 0}},
		{"file block write", app.FuncWrite,
			func(ctx context.Context, c *client.Client) error {
				_, err := c.WriteFile(ctx, "/new.bin", bytes.NewReader([]byte("content")), 7, client.FileOptions{})
				return err
			},
			func(e *executions) map[string]int64 {
				return map[string]int64{"open": e.opens.Load(), "block": e.blocks.Load()}
			},
			map[string]int64{"open": 1, "block": 1}},
	}
	for _, mode := range []lossMode{dropResponse, cutConnection} {
		for _, o := range ops {
			t.Run(mode.String()+"/"+o.name, func(t *testing.T) {
				e := &executions{}
				p := newLossPair(t, mode, e)
				p.proxy.arm(o.fc)
				err := o.run(ctx(t), p.c)
				switch {
				case mode == dropResponse && !errors.Is(err, dnp3.ErrTimeout):
					t.Errorf("%s without its response: %v, want a dnp3.ErrTimeout", o.name, err)
				case mode == cutConnection && !errors.Is(err, dnp3.ErrConnectionLost):
					t.Errorf("%s with the connection lost: %v, want a dnp3.ErrConnectionLost", o.name, err)
				}
				seqs, fired := p.proxy.sent()
				if !fired {
					t.Fatalf("no response to %s was lost: the fault did not happen", o.fc)
				}
				if len(seqs) != 1 {
					t.Errorf("%s sent %d times (sequence numbers %v), want once", o.fc, len(seqs), seqs)
				}
				if got := o.count(e); !mapsEqual(got, o.want) {
					t.Errorf("the outstation carried out %v, want %v", got, o.want)
				}
			})
		}
		t.Run(mode.String()+"/read is repeated", func(t *testing.T) {
			p := newLossPair(t, mode, &executions{})
			p.proxy.arm(app.FuncRead)
			if _, err := p.c.Read(ctx(t), app.ClassHeaders(0)...); err != nil {
				t.Fatalf("READ with WithRetry: %v", err)
			}
			seqs, fired := p.proxy.sent()
			if !fired || len(seqs) < 2 {
				t.Fatalf("READ sent with sequence numbers %v (a response lost: %v), want it repeated", seqs, fired)
			}
			for i := 1; i < len(seqs); i++ {
				if seqs[i] == seqs[i-1] {
					t.Errorf("READ repeated with the same sequence number %d: a retry, not a new request (clause 4.3 Rule 14)", seqs[i])
				}
			}
		})
	}
}

func mapsEqual(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

type lossPair struct {
	proxy *lossProxy
	c     *client.Client
}

// newLossPair starts an outstation counting into e, a lossProxy before it
// and a master that retries and reconnects, connected through the proxy.
func newLossPair(t *testing.T, mode lossMode, e *executions) *lossPair {
	t.Helper()
	e.fs = newMemFS()
	srv, err := server.New(server.WithMasters(1), server.WithHandler(e), server.WithFileServer(countingFS{memFS: e.fs, e: e}))
	if err != nil {
		t.Fatal(err)
	}
	db := srv.Database()
	_ = db.AddBinaryOutput(0, server.PointConfig{}, app.Binary{Flags: app.FlagOnline})
	_ = db.Add(server.OctetString, 0, server.PointConfig{}, app.OctetString{Data: []byte("old")})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close(); <-served })
	proxy := newLossProxy(t, l.Addr().String(), mode)
	c, err := client.New(proxy.addr(),
		client.WithResponseTimeout(300*time.Millisecond),
		client.WithStartup(client.Startup{}), client.WithAutoIntegrity(false),
		client.WithAutoEventPoll(false), client.WithAutoClearRestart(false),
		client.WithReconnect(client.Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 20 * time.Millisecond}),
		// The pauses leave the reconnect time to happen before the
		// repeated READ of the cutConnection case.
		client.WithRetry(client.Retry{Attempts: 5, Backoff: 50 * time.Millisecond}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Connect(ctx(t)); err != nil {
		t.Fatal(err)
	}
	return &lossPair{proxy: proxy, c: c}
}
