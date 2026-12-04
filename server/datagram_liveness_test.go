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

// broadcastNoise sends a REQUEST_LINK_STATUS to the broadcast address with
// the master's link address from the master's UDP address every second,
// until the test ends: frames that anyone can send with that source
// address. It returns the number sent so far.
func broadcastNoise(t *testing.T, pc *packetConn, from net.Addr) func() int {
	t.Helper()
	stop := make(chan struct{})
	sent := make(chan int, 1)
	sent <- 0
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
			select {
			case pc.in <- packet{encodeFrames(t, link.Frame{Dir: true, Function: link.PrimaryRequestLinkStatus, Dest: link.BroadcastNoConfirm, Src: 1}), from}:
			case <-stop:
				return
			}
			sent <- <-sent + 1
		}
	}()
	t.Cleanup(func() { close(stop) })
	return func() int { n := <-sent; sent <- n; return n }
}

// linkResponder answers the outstation's keep-alives for the master on pc
// while answering is set, counts them, and passes the master's other
// fragments on to fragments.
type linkResponder struct {
	answering chan bool // holds the current setting
	probes    chan int  // holds the number of keep-alives received
	fragments chan *app.Fragment
}

func respondLinks(t *testing.T, m *datagramMaster, answer bool) *linkResponder {
	t.Helper()
	r := &linkResponder{answering: make(chan bool, 1), probes: make(chan int, 1), fragments: make(chan *app.Fragment, 64)}
	r.answering <- answer
	r.probes <- 0
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			var p packet
			select {
			case p = <-m.pc.out:
			case <-stop:
				return
			}
			f, _, err := link.Decode(p.b)
			if err != nil {
				continue
			}
			if f.Function == link.PrimaryUnconfirmedUserData {
				if frag, err := app.Decode(f.Data[1:]); err == nil {
					r.fragments <- frag
				}
				continue
			}
			if f.Function == link.PrimaryRequestLinkStatus {
				r.probes <- <-r.probes + 1
				a := <-r.answering
				r.answering <- a
				if a {
					select {
					case m.pc.in <- packet{encodeFrames(t, link.Frame{Dir: true, Function: link.SecondaryLinkStatus, Dest: 10, Src: 1}), m.addr}:
					case <-stop:
						return
					}
				}
			}
		}
	}()
	return r
}

func (r *linkResponder) probed() int { n := <-r.probes; r.probes <- n; return n }

// poll sends a READ of the internal indications and waits for its
// response, which the responder passes on.
func (r *linkResponder) poll(t *testing.T, m *datagramMaster, seq uint8) {
	t.Helper()
	m.send(readIIN(seq))
	for {
		select {
		case f := <-r.fragments:
			if f.Function == app.FuncResponse && f.Control.Seq == seq {
				return
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no response to poll %d over UDP", seq)
		}
	}
}

// TestDatagramMasterLiveDespiteBroadcastNoise: a master on UDP that polls
// every 5 minutes, far less often than the keep-alive interval, while
// broadcasts with its addresses arrive every second. The broadcasts do not
// delay the outstation's keep-alive: the master is asked every interval,
// answers, and stays connected, so a stream connection at any time is
// closed and the master's polls are answered.
func TestDatagramMasterLiveDespiteBroadcastNoise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const keepAlive, timeout = 10 * time.Second, time.Second
		srv := newSyncServer(t, WithMasters(1), WithLink(Link{KeepAlive: keepAlive, Timeout: timeout}))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m := newDatagramMaster(t, pc)
		r := respondLinks(t, m, true)
		r.poll(t, m, 1)
		noise := broadcastNoise(t, pc, m.addr)

		for i := range 3 {
			start := time.Now()
			for j, at := range []time.Duration{keepAlive + timeout/2, time.Minute, 4*time.Minute + 50*time.Second} {
				time.Sleep(time.Until(start.Add(at)))
				p := dialStream(t, srv, 52000+10*i+j)
				synctest.Wait()
				p.rejected()
				p.noUserData()
			}
			time.Sleep(time.Until(start.Add(5 * time.Minute)))
			r.poll(t, m, uint8(i+2))
		}
		if n := noise(); n < 899 {
			t.Errorf("%d broadcasts sent, want one a second", n)
		}
		if n := r.probed(); n < 60 {
			t.Errorf("%d keep-alives in 15 minutes, want one per interval of silence", n)
		}
	})
}

// TestStreamTakesOverFromSilentMasterDespiteBroadcastNoise: the same
// broadcasts every second, and a master that answers the keep-alive for
// two minutes and then no longer does. It counts as connected until its
// last answer is older than the keep-alive interval and the link timeout;
// then a stream connection takes the association and is answered.
func TestStreamTakesOverFromSilentMasterDespiteBroadcastNoise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const keepAlive, timeout = 10 * time.Second, time.Second
		srv := newSyncServer(t, WithMasters(1), WithLink(Link{KeepAlive: keepAlive, Timeout: timeout}))
		pc := newPacketConn()
		go func() { _ = srv.ServeUDP(pc) }()
		m := newDatagramMaster(t, pc)
		r := respondLinks(t, m, true)
		r.poll(t, m, 1)
		broadcastNoise(t, pc, m.addr)

		time.Sleep(time.Minute)
		early := dialStream(t, srv, 53000)
		synctest.Wait()
		early.rejected()
		time.Sleep(time.Minute)

		// The master stops answering. Its last answer is at most one
		// keep-alive interval old: it still counts as connected.
		<-r.answering
		r.answering <- false
		stopped, asked := time.Now(), r.probed()
		p := dialStream(t, srv, 53001)
		synctest.Wait()
		p.rejected()

		a := srv.association(1)
		for i := 2; ; i++ {
			time.Sleep(time.Second)
			p := dialStream(t, srv, 53000+i)
			synctest.Wait()
			select {
			case <-p.done:
				if time.Since(stopped) > keepAlive+2*timeout {
					t.Fatalf("still rejected %v after the master's last answer could have come", time.Since(stopped))
				}
				continue
			default:
			}
			if cur := onAssoc(t, a, func() bool { return a.sess != nil && !a.sess.Channel().Datagram() }); !cur {
				t.Fatal("open stream connection is not the master's current one")
			}
			if waited := time.Since(stopped); waited <= timeout {
				t.Fatalf("taken %v after the master stopped answering, within the link timeout", waited)
			}
			p.write(requestFrame(t, 10, readIIN(9)))
			if f := p.response(); f.Control.Seq != 9 {
				t.Fatalf("response %s", f)
			}
			break
		}
		if r.probed() <= asked {
			t.Error("the silent master was not asked with a keep-alive")
		}
	})
}
