// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
)

// Tests of a master that speaks over UDP while the outstation also serves
// stream connections: a stream connection takes over a datagram
// association only when its master is silent (IEEE 1815-2012 clause
// 13.2.3.3 with Table 13-1). They run in a synctest bubble, on the
// in-memory UDP socket packetConn and net.Pipe connections, so that the
// keep-alive interval and the link timeout pass at once.

// datagramMaster is master 1 on the in-memory UDP socket of outstation 10.
type datagramMaster struct {
	t    *testing.T
	pc   *packetConn
	addr net.Addr
}

func newDatagramMaster(t *testing.T, pc *packetConn) *datagramMaster {
	return &datagramMaster{t: t, pc: pc, addr: udpAt("127.0.0.1", 40000)}
}

// send sends f to the outstation in one datagram.
func (m *datagramMaster) send(f *app.Fragment) {
	m.t.Helper()
	m.pc.send(m.t, m.addr, requestFrame(m.t, 10, f))
}

// recv returns the next fragment of function fc sent to the master within
// d, skipping link frames without user data such as keep-alives.
func (m *datagramMaster) recv(fc app.FunctionCode, d time.Duration) *app.Fragment {
	m.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case p := <-m.pc.out:
			f, _, err := link.Decode(p.b)
			if err != nil {
				m.t.Fatal(err)
			}
			if p.addr.String() != m.addr.String() {
				m.t.Fatalf("%s sent to %v, not to the master", f.String(), p.addr)
			}
			if f.Function != link.PrimaryUnconfirmedUserData {
				continue
			}
			frag, err := app.Decode(f.Data[1:])
			if err != nil {
				m.t.Fatal(err)
			}
			if frag.Function == fc {
				return frag
			}
		case <-deadline:
			m.t.Fatalf("no %s to the master over UDP within %v", fc, d)
			return nil
		}
	}
}

// poll sends a READ of the internal indications and waits for its
// response over UDP.
func (m *datagramMaster) poll(seq uint8) {
	m.t.Helper()
	m.send(readIIN(seq))
	if f := m.recv(app.FuncResponse, 3*time.Second); f.Control.Seq != seq {
		m.t.Fatalf("response %s, want sequence %d", f, seq)
	}
}

// streamPeer is a stream connection to the outstation, served with
// ServeConn as a TCP connection is, that records every frame it receives.
type streamPeer struct {
	t      *testing.T
	conn   net.Conn
	frames chan link.Frame
	done   chan struct{} // closed when the outstation closed the connection
}

func dialStream(t *testing.T, srv *Server, port int) *streamPeer {
	t.Helper()
	near, far := net.Pipe()
	p := &streamPeer{t: t, conn: far, frames: make(chan link.Frame, 256), done: make(chan struct{})}
	t.Cleanup(func() { _ = far.Close() })
	go func() { _ = srv.ServeConn(near, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 9), Port: port}) }()
	go func() {
		defer close(p.done)
		r := link.NewReader(far)
		for {
			f, err := r.ReadFrame()
			if err != nil {
				return
			}
			p.frames <- f
		}
	}()
	return p
}

// write sends frames on the connection; an error means that the outstation
// closed it.
func (p *streamPeer) write(fs ...link.Frame) {
	_, _ = p.conn.Write(encodeFrames(p.t, fs...))
}

// rejected fails unless the outstation closed the connection.
func (p *streamPeer) rejected() {
	p.t.Helper()
	select {
	case <-p.done:
	default:
		p.t.Error("the stream connection was not closed while the master was live on UDP")
	}
}

// noUserData fails if the connection received a response, an unsolicited
// response or any other user data.
func (p *streamPeer) noUserData() {
	p.t.Helper()
	for {
		select {
		case f := <-p.frames:
			if f.Function.HasData() {
				p.t.Errorf("the stream connection received user data meant for the master: %s", f.String())
			}
		default:
			return
		}
	}
}

// response returns the next response the connection receives within 3
// seconds.
func (p *streamPeer) response() *app.Fragment {
	p.t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case f := <-p.frames:
			if f.Function != link.PrimaryUnconfirmedUserData {
				continue
			}
			frag, err := app.Decode(f.Data[1:])
			if err != nil {
				p.t.Fatal(err)
			}
			if frag.Function == app.FuncResponse {
				return frag
			}
		case <-deadline:
			p.t.Fatal("no response on the stream connection")
			return nil
		}
	}
}

func newSyncServer(t *testing.T, opts ...Option) *Server {
	t.Helper()
	srv, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// TestStreamRejectedWhileDatagramMasterPolls: with one master configured,
// a stream connection is bound to the master's association as it opens.
// While the master polls over UDP, the connection is closed without a
// frame of user data, and the master's polls go on being answered over
// UDP.
func TestStreamRejectedWhileDatagramMasterPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newSyncServer(t, WithMasters(1))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m := newDatagramMaster(t, pc)
		m.poll(1)

		p := dialStream(t, srv, 50001)
		synctest.Wait()
		p.rejected()
		p.noUserData()

		m.poll(2)
		time.Sleep(30 * time.Second)
		m.poll(3)
		p.noUserData()
	})
}

// TestStreamWithMasterAddressRejectedWhileDatagramMasterPolls: with
// several masters configured, a stream connection is bound to a master's
// association by its first frame. A request with the address of the
// master that polls over UDP closes the connection unanswered.
func TestStreamWithMasterAddressRejectedWhileDatagramMasterPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newSyncServer(t, WithMasters(1, 2))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m := newDatagramMaster(t, pc)
		m.poll(1)

		p := dialStream(t, srv, 50002)
		synctest.Wait()
		p.write(requestFrame(t, 10, readIIN(5)))
		synctest.Wait()
		p.rejected()
		p.noUserData()

		m.poll(2)
		p.noUserData()
	})
}

// TestStreamTakesOverFromSilentDatagramMaster: the master on UDP counts
// as connected for the keep-alive interval and the link timeout after it
// was last heard. A stream connection within that time is closed; one
// after it, when the outstation's keep-alive went unanswered, takes the
// association and is answered.
func TestStreamTakesOverFromSilentDatagramMaster(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const keepAlive, timeout = 10 * time.Second, time.Second
		srv := newSyncServer(t, WithMasters(1), WithLink(Link{KeepAlive: keepAlive, Timeout: timeout}))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m := newDatagramMaster(t, pc)
		m.poll(1)

		// Past the keep-alive interval, the outstation's keep-alive waits
		// for its answer: the master still counts as connected.
		time.Sleep(keepAlive + timeout/2)
		early := dialStream(t, srv, 50003)
		synctest.Wait()
		early.rejected()
		early.noUserData()

		// The keep-alive went unanswered: the master is silent.
		time.Sleep(timeout)
		late := dialStream(t, srv, 50004)
		synctest.Wait()
		a := srv.association(1)
		if cur := onAssoc(t, a, func() bool { return a.sess != nil && !a.sess.Channel().Datagram() }); !cur {
			t.Fatal("the stream connection did not take over from the silent master")
		}
		late.write(requestFrame(t, 10, readIIN(7)))
		if f := late.response(); f.Control.Seq != 7 {
			t.Fatalf("response %s", f)
		}
	})
}

// TestDatagramMasterLiveThroughKeepAlives: a master that sends no request
// for several keep-alive intervals but answers the outstation's keep-alive
// counts as connected, so a stream connection is closed.
func TestDatagramMasterLiveThroughKeepAlives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const keepAlive, timeout = 10 * time.Second, time.Second
		srv := newSyncServer(t, WithMasters(1), WithLink(Link{KeepAlive: keepAlive, Timeout: timeout}))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m := newDatagramMaster(t, pc)
		m.poll(1)
		for range 3 {
			select {
			case p := <-pc.out:
				f, _, err := link.Decode(p.b)
				if err != nil || f.Function != link.PrimaryRequestLinkStatus {
					t.Fatalf("sent %s (%v), want the keep-alive", f.String(), err)
				}
				pc.send(t, m.addr, link.Frame{Dir: true, Function: link.SecondaryLinkStatus, Dest: 10, Src: 1})
			case <-time.After(2 * keepAlive):
				t.Fatal("no keep-alive")
			}
		}
		synctest.Wait()

		p := dialStream(t, srv, 50005)
		synctest.Wait()
		p.rejected()
		p.noUserData()
		m.poll(2)
	})
}

// TestStreamTakesOverFromUnheardDatagramSession: ServeUDP binds the
// session of the single configured master before anything arrives. A
// master that never spoke on the socket is not connected there, so its
// stream connection takes the association at once.
func TestStreamTakesOverFromUnheardDatagramSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newSyncServer(t, WithMasters(1))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		synctest.Wait()
		p := dialStream(t, srv, 50006)
		synctest.Wait()
		p.write(requestFrame(t, 10, readIIN(3)))
		if f := p.response(); f.Control.Seq != 3 {
			t.Fatalf("response %s", f)
		}
	})
}

// TestStreamTakesOverFromBroadcastOnlyDatagramSession: a master on TCP
// sends its broadcasts over UDP (Table 13-1). A broadcast is not addressed
// to the outstation alone, so it does not make the master connected on the
// socket: its TCP connection takes the association at once.
func TestStreamTakesOverFromBroadcastOnlyDatagramSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newSyncServer(t, WithMasters(1))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		pc.send(t, udpAt("127.0.0.1", 40000), requestFrame(t, link.BroadcastNoConfirm, linkLatchOn(1)))
		synctest.Wait()
		p := dialStream(t, srv, 50008)
		synctest.Wait()
		p.write(requestFrame(t, 10, readIIN(4)))
		if f := p.response(); f.Control.Seq != 4 {
			t.Fatalf("response %s", f)
		}
	})
}

// TestStreamGetsNothingMeantForDatagramMaster: with unsolicited reporting,
// a stream connection that opens while the master is live on UDP receives
// neither the null unsolicited response of a new connection nor the
// master's events: the master gets and confirms them over UDP, and its
// poll is answered there.
func TestStreamGetsNothingMeantForDatagramMaster(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newSyncServer(t, WithMasters(1), WithUnsolicited(Unsolicited{Enabled: true, Classes: []Class{1}}))
		if err := srv.Database().AddBinaryInput(0, PointConfig{Class: 1}, app.Binary{Flags: app.FlagOnline}); err != nil {
			t.Fatal(err)
		}
		pc := newPacketConn()
		m := newDatagramMaster(t, pc)
		go func() { _ = srv.ServeUDPTo(pc, m.addr) }()
		null := m.recv(app.FuncUnsolicitedResponse, 3*time.Second)
		m.send(confirm(null.Control.Seq, true))
		synctest.Wait()

		p := dialStream(t, srv, 50007)
		synctest.Wait()
		err := srv.Database().Batch(func(b *Batch) error {
			return b.Update(BinaryInput, 0, app.Binary{Value: true, Flags: app.FlagOnline}, EventForce)
		})
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		p.rejected()
		p.noUserData()

		u := m.recv(app.FuncUnsolicitedResponse, 3*time.Second)
		if len(u.Headers) == 0 {
			t.Fatalf("unsolicited response %s without the event", u)
		}
		m.send(confirm(u.Control.Seq, true))
		m.poll(1)
		p.noUserData()
	})
}
