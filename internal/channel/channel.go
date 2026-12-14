// SPDX-License-Identifier: MIT

// Package channel runs the DNP3 data link layer procedures and the
// transport function over one byte stream: a TCP connection, a serial port
// or a UDP socket.
//
// A Channel owns the stream and one reader goroutine. Frames are routed by
// their address pair to a Session, which keeps the link state of one
// association (frame count bits, reset state, keep-alive) and the
// transport sequence numbers, and delivers reassembled fragments in order
// on a goroutine of its own. Several sessions share a channel on a
// multi-drop serial line.
package channel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/link"
)

// Stream is the transport a channel runs over. A net.Conn satisfies it.
type Stream interface {
	io.ReadWriteCloser
}

// writeDeadliner is implemented by streams whose writes can be bounded.
type writeDeadliner interface {
	SetWriteDeadline(t time.Time) error
}

// DatagramStream is implemented by a Stream whose reads are datagrams,
// such as a UDP socket. A link frame never spans datagrams (IEEE
// 1815-2012 clause 13.2.3.2.3), so the channel decodes each datagram on
// its own: it takes every frame in it, and a damaged or cut frame costs
// the rest of that datagram only.
type DatagramStream interface {
	// ReadDatagram returns the next datagram. An error ends the channel.
	ReadDatagram() ([]byte, error)
}

// frameReader is a link.Reader, or the per-datagram reader.
type frameReader interface {
	ReadFrame() (link.Frame, error)
}

// datagramReader reads the frames of a DatagramStream, one datagram at a
// time.
type datagramReader struct {
	s   DatagramStream
	cur *link.Reader // over the current datagram; nil between datagrams
}

func (d *datagramReader) ReadFrame() (link.Frame, error) {
	for {
		if d.cur == nil {
			dg, err := d.s.ReadDatagram()
			if err != nil {
				return link.Frame{}, err
			}
			d.cur = link.NewReader(bytes.NewReader(dg))
		}
		f, err := d.cur.ReadFrame()
		switch {
		case errors.Is(err, io.EOF):
			d.cur = nil // the datagram is done
		case errors.Is(err, io.ErrUnexpectedEOF):
			d.cur = nil
			return link.Frame{}, fmt.Errorf("%w: frame cut at the end of a datagram", link.ErrFraming)
		default:
			return f, err
		}
	}
}

// netStream reports whether s is a network stream (TCP, TLS or UDP), as
// opposed to a serial line or a pipe.
func netStream(s Stream) bool {
	if _, ok := s.(DatagramStream); ok {
		return true
	}
	c, ok := s.(net.Conn)
	if !ok {
		return false
	}
	switch c.LocalAddr().(type) {
	case *net.TCPAddr, *net.UDPAddr:
		return true
	}
	return false
}

// Config configures a channel.
type Config struct {
	// Remote is the address of the peer, for logs and metrics.
	Remote net.Addr
	// Metrics, when not nil, observes frames and fragments.
	Metrics dnp3.Metrics
	// Log is the component logger; nil discards.
	Log *logx.Logger
	// Accept is called for frames whose address pair has no session. It
	// may add a session for them and return it, or return nil to drop the
	// frame. A nil Accept drops them.
	Accept func(local, remote link.Address) *Session
	// WriteTimeout bounds each write on streams that support deadlines.
	// Zero means 10 seconds.
	WriteTimeout time.Duration
	// ID identifies the channel in the facts the library reports; zero
	// when the owner does not number its channels.
	ID uint64
}

type key struct{ local, remote link.Address }

// Channel is one byte stream and the sessions on it.
type Channel struct {
	cfg      Config
	stream   Stream
	reader   frameReader
	datagram bool

	// wmu serializes writes: a writer holds it by a send, and waits for
	// it only until the channel closes (acquireWrite).
	wmu chan struct{}
	// watchdog closes the channel when a write of a stream without write
	// deadlines takes longer than WriteTimeout; guarded by wmu.
	watchdog *time.Timer

	mu       sync.Mutex
	sessions map[key]*Session
	err      error

	closing chan struct{} // closed by Close
	done    chan struct{} // closed when the reader and every session ended
	once    sync.Once
	wg      sync.WaitGroup
}

// New returns a channel over s. Add sessions, then call Start.
func New(s Stream, cfg Config) *Channel {
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 10 * time.Second
	}
	c := &Channel{
		cfg:      cfg,
		stream:   s,
		sessions: make(map[key]*Session),
		closing:  make(chan struct{}),
		done:     make(chan struct{}),
		wmu:      make(chan struct{}, 1),
	}
	if d, ok := s.(DatagramStream); ok {
		c.reader, c.datagram = &datagramReader{s: d}, true
	} else {
		c.reader = link.NewReader(s)
	}
	return c
}

// Datagram reports whether the channel runs over a datagram socket.
func (c *Channel) Datagram() bool { return c.datagram }

// Start starts reading. The channel runs until Close is called or the
// stream fails.
func (c *Channel) Start() {
	if c.cfg.Metrics != nil {
		c.cfg.Metrics.OnConnect(c.cfg.Remote)
	}
	c.wg.Add(1)
	go c.readLoop()
	go func() {
		c.wg.Wait()
		close(c.done)
	}()
}

// Remote returns the address of the peer.
func (c *Channel) Remote() net.Addr { return c.cfg.Remote }

// ID returns Config.ID.
func (c *Channel) ID() uint64 { return c.cfg.ID }

// Stream returns the stream the channel reads and writes.
func (c *Channel) Stream() Stream { return c.stream }

// exitedClose closes c when the goroutine that deferred it ends without
// having set *returned: application code it called (a stream, metrics, a
// fragment handler) called runtime.Goexit, which recover does not see.
// Without it the channel would stay open with nobody serving it.
func (c *Channel) exitedClose(returned *bool, goroutine string) {
	if !*returned {
		c.cfg.Log.Error("callback ended its goroutine: channel closed", "goroutine", goroutine)
		c.Close(fmt.Errorf("%w: %w", dnp3.ErrConnectionLost, dnp3.ErrCallbackExited))
	}
}

// Peer returns the address what is written goes to: the stream's own
// (Peer() net.Addr), which for a UDP socket is the master that sent the
// last datagram and nil before the first, or else Remote.
func (c *Channel) Peer() net.Addr {
	if p, ok := c.stream.(interface{ Peer() net.Addr }); ok {
		return p.Peer()
	}
	return c.cfg.Remote
}

// Done is closed when the channel has stopped: the reader and every
// session goroutine have returned.
func (c *Channel) Done() <-chan struct{} { return c.done }

// Closing is closed as soon as Close was called or the stream failed.
func (c *Channel) Closing() <-chan struct{} { return c.closing }

// Err returns the reason the channel stopped: nil when it was closed with
// a nil error, an error wrapping dnp3.ErrConnectionLost when the stream
// failed.
func (c *Channel) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close stops the channel with reason err (nil for an orderly close by the
// application) and closes the stream. It does not wait; use Done.
//
// The first call closes the stream and reports Metrics.OnDisconnect, both
// after the Once that picks it: the stream and the metrics may be the
// application's, and a Close they make, directly or through the owner's
// Close or CloseConnections, or a Close of another goroutine while they
// run, returns at once instead of waiting for the Once.
func (c *Channel) Close(err error) {
	first := false
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		close(c.closing)
		first = true
	})
	if !first {
		return
	}
	// The stream may be the application's: one whose Close does not
	// return normally is logged (logx.Do), and the channel stops.
	_ = logx.Do(c.cfg.Log, "Stream.Close", c.stream.Close)
	if c.cfg.Metrics != nil {
		c.cfg.Metrics.OnDisconnect(c.cfg.Remote, err)
	}
}

// AddSession adds a session for the address pair of cfg and starts its
// goroutine. It replaces nothing: adding a pair twice returns the
// existing session.
func (c *Channel) AddSession(cfg SessionConfig) *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := key{cfg.Local, cfg.Remote}
	if s, ok := c.sessions[k]; ok {
		return s
	}
	s := newSession(c, cfg)
	if cfg.Confirmed && netStream(c.stream) {
		c.cfg.Log.Warn("confirmed user data on a network stream: IEEE 1815-2012 clause 13.2.1.1 forbids it over TCP and UDP",
			"local_addr", cfg.Local, "remote_addr", cfg.Remote)
	}
	c.sessions[k] = s
	c.wg.Add(1)
	go s.run()
	return s
}

// Sessions returns the sessions of the channel.
func (c *Channel) Sessions() []*Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*Session, 0, len(c.sessions))
	for _, s := range c.sessions {
		out = append(out, s)
	}
	return out
}

func (c *Channel) lookup(local, remote link.Address) *Session {
	c.mu.Lock()
	s := c.sessions[key{local, remote}]
	c.mu.Unlock()
	if s == nil && c.cfg.Accept != nil {
		s = c.cfg.Accept(local, remote)
	}
	return s
}

// Session returns the session of the address pair, or nil.
func (c *Channel) Session(local, remote link.Address) *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessions[key{local, remote}]
}

// broadcastTargets returns the sessions that take a frame from remote to
// dest, a broadcast address or the self address: every session of the
// remote for a broadcast, those with SelfAddress for the self address.
func (c *Channel) broadcastTargets(dest, remote link.Address) []*Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*Session
	for k, s := range c.sessions {
		if k.remote == remote && (dest != link.SelfAddress || s.cfg.SelfAddress) {
			out = append(out, s)
		}
	}
	return out
}

func (c *Channel) readLoop() {
	defer c.wg.Done()
	returned := false
	defer c.exitedClose(&returned, "reader")
	c.readFrames()
	returned = true
}

func (c *Channel) readFrames() {
	for {
		// A read of the stream that does not return normally ends the
		// channel, as a failed read does.
		f, err := logx.Call(c.cfg.Log, "Stream.Read", c.reader.ReadFrame)
		if err != nil {
			if errors.Is(err, link.ErrFraming) {
				c.cfg.Log.Debug("framing error", "error", err)
				if c.cfg.Metrics != nil {
					c.cfg.Metrics.OnFramingError(c.cfg.Remote, err)
				}
				continue
			}
			select {
			case <-c.closing:
			default:
				if err == io.EOF {
					err = fmt.Errorf("%w: closed by peer", dnp3.ErrConnectionLost)
				} else {
					err = fmt.Errorf("%w: %w", dnp3.ErrConnectionLost, err)
				}
				c.Close(err)
			}
			return
		}
		if c.cfg.Metrics != nil {
			c.cfg.Metrics.OnFrameReceived(c.cfg.Remote, &f, link.EncodedLen(len(f.Data)))
		}
		if c.cfg.Log.DebugEnabled() {
			c.cfg.Log.Debug("frame received", "frame", logx.Frame(&f))
		}
		switch {
		case f.Dest.Broadcast() || f.Dest == link.SelfAddress:
			if c.cfg.Accept != nil {
				// Every station that takes the broadcast gets a session,
				// also when it is the master's first frame to it.
				c.cfg.Accept(f.Dest, f.Src)
			}
			targets := c.broadcastTargets(f.Dest, f.Src)
			for _, s := range targets {
				s.handleFrame(f)
			}
		default:
			if s := c.lookup(f.Dest, f.Src); s != nil {
				s.handleFrame(f)
			} else {
				c.cfg.Log.Debug("frame for unknown address pair dropped", "dest", f.Dest, "src", f.Src)
			}
		}
	}
}

// writeFrame encodes and writes f, and reports it (Metrics.OnFrameSent):
// for a writer that holds no lock of its own.
func (c *Channel) writeFrame(f *link.Frame) error {
	n, err := c.write(f)
	if err == nil {
		c.frameSent(f, n)
	}
	return err
}

// frameSent reports a frame written: n is its length on the wire.
func (c *Channel) frameSent(f *link.Frame, n int) {
	if c.cfg.Metrics != nil {
		c.cfg.Metrics.OnFrameSent(c.cfg.Remote, f, n)
	}
}

// write encodes and writes f, and returns its length on the wire. It does
// not report the frame: frameSent does, once the caller released its own
// locks.
func (c *Channel) write(f *link.Frame) (int, error) {
	b, err := f.Encode()
	if err != nil {
		return 0, err
	}
	if !c.acquireWrite() {
		return 0, c.closedErr()
	}
	returned := false
	defer c.exitedWrite(&returned)
	// A write that panics fails, as a failed write does, and is logged
	// after the unlock (logx.Try). One that ends the goroutine
	// (runtime.Goexit), which recover does not see, is handled by
	// exitedWrite: wmu is unlocked and the channel closed.
	//
	// The stream may be the application's. One with write deadlines gets
	// WriteTimeout as its deadline. For every stream, a write that has not
	// returned within its bound closes the channel, which closes the
	// stream: the other writers do not wait for it, and Close never does.
	// The bound is WriteTimeout, or twice it for a stream with write
	// deadlines, whose own deadline ends the write first unless the stream
	// ignores it.
	bound := c.writeBound()
	// One timer for the channel's writes, which wmu serializes.
	if c.watchdog == nil {
		c.watchdog = time.AfterFunc(bound, c.writeTimedOut)
	} else {
		c.watchdog.Reset(bound)
	}
	watchdog := c.watchdog
	fail, err := logx.Try("Stream.Write", func() error {
		if d, ok := c.stream.(writeDeadliner); ok {
			_ = d.SetWriteDeadline(time.Now().Add(c.cfg.WriteTimeout))
		}
		_, err := c.stream.Write(b)
		return err
	})
	watchdog.Stop()
	returned = true
	<-c.wmu
	c.cfg.Log.Report(fail)
	if err != nil {
		err = fmt.Errorf("%w: write: %w", dnp3.ErrConnectionLost, err)
		c.Close(err)
		return 0, err
	}
	if c.cfg.Log.DebugEnabled() {
		c.cfg.Log.Debug("frame sent", "frame", logx.Frame(f))
	}
	return len(b), nil
}

// writeTimedOut closes the channel for a write of a stream without write
// deadlines that has not returned within WriteTimeout.
func (c *Channel) writeTimedOut() {
	c.Close(fmt.Errorf("%w: write: %w: not done within %v", dnp3.ErrConnectionLost, dnp3.ErrTimeout, c.writeBound()))
}

// writeBound is how long a write may take before the watchdog closes the
// channel: WriteTimeout, or twice it for a stream with write deadlines,
// whose own deadline ends the write first unless the stream ignores it.
func (c *Channel) writeBound() time.Duration {
	if _, ok := c.stream.(writeDeadliner); ok {
		return 2 * c.cfg.WriteTimeout
	}
	return c.cfg.WriteTimeout
}

// acquireWrite takes wmu, and reports false without it once the channel
// is closing: a writer waits for another's write only while the channel
// stands, which a write that takes longer than WriteTimeout ends.
func (c *Channel) acquireWrite() bool {
	select {
	case c.wmu <- struct{}{}:
	case <-c.closing:
		return false
	}
	// Both may have been ready: a closing channel takes no write.
	select {
	case <-c.closing:
		<-c.wmu
		return false
	default:
		return true
	}
}

// exitedWrite is deferred by write, with wmu held: when the application's
// Stream.Write ended the goroutine (runtime.Goexit) instead of returning,
// it unlocks wmu, logs it and closes the channel, as a failed write does:
// the stream may hold part of a frame. Before, wmu stayed locked and every
// later write of the channel waited for ever.
func (c *Channel) exitedWrite(returned *bool) {
	if *returned {
		return
	}
	<-c.wmu
	c.cfg.Log.Error("callback ended its goroutine: channel closed", "callback", "Stream.Write", "error", dnp3.ErrCallbackExited)
	c.Close(fmt.Errorf("%w: write: %w", dnp3.ErrConnectionLost, dnp3.ErrCallbackExited))
}

// closedErr returns the error for an operation on a stopped channel.
func (c *Channel) closedErr() error {
	if err := c.Err(); err != nil {
		return err
	}
	return dnp3.ErrClosed
}

// DatagramErrorPasses reports whether a read or write error of a datagram
// socket concerns one datagram only, such as the ICMP port unreachable a
// connected UDP socket reports as ECONNREFUSED, or a send to a route that
// went away: the socket keeps working, so the error must not end the
// channel. A closed socket or an expired deadline does end it.
func DatagramErrorPasses(err error) bool {
	return !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrDeadlineExceeded)
}
