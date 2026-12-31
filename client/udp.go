// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/internal/channel"
	"github.com/otfabric/go-dnp3/internal/logx"
	"github.com/otfabric/go-dnp3/internal/workers"
)

// UDP returns a StreamOpener for DNP3 over UDP (port 20000 by convention):
// every link frame travels in a datagram to addr
// ("host:port"). Use it with WithStream:
//
//	c, err := client.New(addr, client.WithStream(client.UDP(addr)))
//
// It dials with a net.Dialer, not the dialer of WithDialer, which a
// stream opener does not see; use UDPWithDialer to supply one.
func UDP(addr string) StreamOpener {
	return UDPWithDialer(nil, addr)
}

// UDPWithDialer is UDP with the connected UDP socket opened by d: d is
// called with network "udp" and addr, and with the context of the
// Connect or reconnect attempt, which it must honour. d is held to the
// contract of WithDialer: a connection exactly when the error is nil.
// With d nil it is UDP. A net.Dialer with LocalAddr set is UDPFrom.
//
//	d := &net.Dialer{Control: allowlist}
//	c, err := client.New(addr, client.WithStream(client.UDPWithDialer(d, addr)))
func UDPWithDialer(d Dialer, addr string) StreamOpener {
	if d == nil {
		d = &net.Dialer{}
	}
	return func(ctx context.Context) (io.ReadWriteCloser, net.Addr, error) {
		conn, err := dialConn(ctx, d, "udp", addr)
		if err != nil {
			return nil, nil, err
		}
		return &udpConn{Conn: conn}, conn.RemoteAddr(), nil
	}
}

// UDPFrom is UDP with the local address the datagrams are sent from, for
// an outstation that sends its responses to a fixed port of the master
// (IEEE 1815-2012 Table 13-1, case 1) or takes requests from known ports
// only. local is "host:port"; an empty host is any address.
//
//	c, err := client.New(addr, client.WithStream(client.UDPFrom(":20000", addr)))
//
// Like UDP, it does not use the dialer of WithDialer; UDPWithDialer with
// a dialer that binds local is its counterpart with a dialer.
func UDPFrom(local, remote string) StreamOpener {
	return func(ctx context.Context) (io.ReadWriteCloser, net.Addr, error) {
		la, err := net.ResolveUDPAddr("udp", local)
		if err != nil {
			return nil, nil, err
		}
		return UDPWithDialer(&net.Dialer{LocalAddr: la}, remote)(ctx)
	}
}

// udpConn is a connected UDP socket whose errors for one datagram do not
// end the channel: an ICMP port unreachable, while the outstation is not
// listening yet or restarts, makes the next read fail with ECONNREFUSED,
// and the request is repeated by the response timeout instead.
//
// The channel reads it a datagram at a time (channel.DatagramStream), so
// that a datagram that carries several frames is read whole (IEEE
// 1815-2012 clause 13.2.3.2.3).
type udpConn struct {
	net.Conn
	// buf receives the datagrams: the channel copies each datagram's
	// frames out of it before it reads the next one.
	buf []byte
}

func (u *udpConn) Read(b []byte) (int, error) {
	for {
		n, err := u.Conn.Read(b)
		if err == nil || !channel.DatagramErrorPasses(err) {
			return n, err
		}
		time.Sleep(time.Millisecond) // a socket that keeps failing does not spin
	}
}

// ReadDatagram returns the next datagram, whole. It is valid until the
// next call: the channel's reader takes the frames of one datagram before
// it reads the next (channel.DatagramStream).
func (u *udpConn) ReadDatagram() ([]byte, error) {
	if u.buf == nil {
		u.buf = make([]byte, 65535)
	}
	n, err := u.Read(u.buf)
	if err != nil {
		return nil, err
	}
	return u.buf[:n], nil
}

func (u *udpConn) Write(b []byte) (int, error) {
	n, err := u.Conn.Write(b)
	if err != nil && channel.DatagramErrorPasses(err) {
		return len(b), nil
	}
	return n, err
}

// Accept returns a StreamOpener for an outstation that establishes the
// connection (the dual end point of IEEE 1815-2012): it waits
// for the outstation to connect on l. Use it with WithStream; with
// WithReconnect the client waits for the next connection when one ends.
// The client does not close l. For TLS, give a listener of
// tls.NewListener: the master is the TLS server of such a connection. Its
// TLS handshake completes, within 10 seconds, before the opener returns
// the connection; one whose handshake fails is closed and the next
// connection accepted.
//
// The opener has at most one Accept on l in progress. An attempt that ends
// before a connection came, by its context, leaves that Accept to the next
// attempt, which takes the connection it returns. The pending Accept ends
// when l is closed: Client.Close does not wait for it, and counts its
// goroutine as abandoned (Client.Abandoned, Client.AbandonedRunning until
// the application closes l); a connection it returns after Close, or
// returned before Close with no attempt to take it, is closed, whatever
// ended the client's last attempt.
//
//	l, _ := net.Listen("tcp", ":20000")
//	c, err := client.New("outstation", client.WithStream(client.Accept(l)))
func Accept(l net.Listener) StreamOpener {
	a := &acceptor{l: l, handshake: handshakeTimeout}
	return a.open
}

// acceptor is the state of an Accept opener.
type acceptor struct {
	l net.Listener
	// handshake bounds the TLS handshake of a connection (handshakeTimeout).
	handshake time.Duration
	mu        sync.Mutex
	// pending is the Accept in progress; nil when none is.
	pending *pendingAccept
}

// pendingAccept is one Accept on the listener. Its goroutine holds the
// outcome until an attempt takes it on ch, or closes the connection once
// no attempt will: the client that counts the goroutine is closed, or an
// attempt saw the close (gone).
type pendingAccept struct {
	ch   chan accepted
	gone chan struct{}
	once sync.Once
}

type accepted struct {
	conn net.Conn
	err  error
}

func (a *acceptor) open(ctx context.Context) (io.ReadWriteCloser, net.Addr, error) {
	a.mu.Lock()
	p := a.pending
	if p == nil {
		p = &pendingAccept{ch: make(chan accepted), gone: make(chan struct{})}
		a.pending = p
		// An Accept that does not return normally is an Accept error,
		// logged through the client's logger. Its goroutine counts in the
		// client's (workers.Detached): Close counts it as abandoned, and
		// closes closed.
		log := logx.FromContext(ctx)
		detached := workers.FromContext(ctx)
		closed := detached.Closed()
		detached.Start()
		go func() {
			defer detached.Done()
			conn, err := a.accept(log, closed)
			// An attempt of a client that is closing may still take the
			// connection; the client closes it then.
			select {
			case p.ch <- accepted{conn, err}:
				return
			case <-closed:
			case <-p.gone:
			}
			a.abandon(p)
			if conn != nil {
				_ = conn.Close()
			}
		}()
	}
	a.mu.Unlock()
	select {
	case r := <-p.ch:
		a.done(p)
		if r.err != nil {
			return nil, nil, r.err
		}
		return r.conn, r.conn.RemoteAddr(), nil
	case <-ctx.Done():
		if errors.Is(context.Cause(ctx), dnp3.ErrClosed) {
			// The client is closed: no attempt follows, and the connection
			// the pending Accept takes is closed rather than kept.
			a.abandon(p)
		}
		return nil, nil, ctx.Err()
	}
}

// accept accepts the next connection on l whose TLS handshake, when it has
// one (tls.NewListener), completes: within a.handshake, and until the
// client is closed (closed). A connection whose handshake fails is closed
// and the next one accepted, so that it never becomes the client's
// connection.
func (a *acceptor) accept(log *logx.Logger, closed <-chan struct{}) (net.Conn, error) {
	for {
		conn, err := logx.Call(log, "net.Listener.Accept", a.l.Accept)
		if err != nil {
			return conn, err
		}
		hs := handshaker(conn)
		if hs == nil {
			return conn, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), a.handshake)
		stop := make(chan struct{})
		// The watcher is not counted among the client's goroutines: its
		// caller, the opener's Accept, is detached and abandoned at
		// Close, and the watcher ends as soon as Close begins (closed)
		// or the handshake ends (stop), whichever comes first.
		go func() {
			select {
			case <-closed:
				cancel()
			case <-stop:
			}
		}()
		// The handshake runs the callbacks of the application's tls.Config.
		err = logx.Do(log, "TLS handshake", func() error { return hs.HandshakeContext(ctx) })
		close(stop)
		cancel()
		if err == nil {
			return conn, nil
		}
		_ = conn.Close()
		log.Warn("outstation connection refused: TLS handshake failed", "remote_addr", conn.RemoteAddr().String(), "error", err)
		select {
		case <-closed:
			return nil, dnp3.ErrClosed
		default:
		}
	}
}

// abandon forgets the Accept p and tells its goroutine that no attempt
// takes its outcome.
func (a *acceptor) abandon(p *pendingAccept) {
	a.done(p)
	p.once.Do(func() { close(p.gone) })
}

// done forgets the Accept p, so that the next attempt starts another.
func (a *acceptor) done(p *pendingAccept) {
	a.mu.Lock()
	if a.pending == p {
		a.pending = nil
	}
	a.mu.Unlock()
}
