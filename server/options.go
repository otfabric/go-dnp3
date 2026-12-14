// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	dnp3 "github.com/otfabric/go-dnp3"
	"github.com/otfabric/go-dnp3/app"
	"github.com/otfabric/go-dnp3/link"
	"github.com/otfabric/go-dnp3/transport"
)

// Option configures a [Server].
type Option func(*options) error

// Unsolicited configures unsolicited responses.
type Unsolicited struct {
	// Enabled allows unsolicited responses. When set, the outstation sends
	// a null unsolicited response when a master connects and reports
	// events of the classes the master enables (or of Classes from the
	// start).
	Enabled bool
	// Classes are the classes (1..3) the outstation reports unsolicited
	// before any ENABLE_UNSOLICITED, once the master has confirmed the
	// null unsolicited response. This departs from IEEE 1815-2012, under
	// which an outstation sends no data unsolicited until the master
	// enables it with ENABLE_UNSOLICITED (5.1.1.1.1 Rule 3, p. 101;
	// 4.4.13, p. 60). It is meant for masters that never send
	// ENABLE_UNSOLICITED; leave it empty, the default, for a master that
	// enables the classes it wants.
	Classes []Class
	// HoldTime is how long new events are collected before they are sent
	// unsolicited. Zero sends at once.
	HoldTime time.Duration
	// HoldCount sends at once when this many events are pending, before
	// HoldTime has passed. Zero means no count trigger.
	HoldCount int
	// Retries is how often an unconfirmed unsolicited response is
	// repeated before it is given up; its events are kept and reported
	// later. Zero means 3; a negative value repeats it until it is
	// confirmed.
	Retries int
	// RetryDelay is the pause after an unsolicited response was given up.
	// Zero means 5 seconds.
	RetryDelay time.Duration
}

// Link configures the data link layer.
type Link struct {
	// Confirmed sends user data as CONFIRMED_USER_DATA. Set it on serial
	// links only: IEEE 1815-2012 clause 13.2.1.1 forbids confirmed link
	// frames over TCP and UDP, and a channel on a network stream with it
	// logs a warning. The default is UNCONFIRMED_USER_DATA.
	Confirmed bool
	// Timeout is the wait for a link layer answer. Zero means 2 seconds.
	Timeout time.Duration
	// Retries is the number of repeats of an unanswered primary frame.
	Retries int
	// KeepAlive is the idle time after which REQUEST_LINK_STATUS is sent
	// (the keep-alive of IEEE 1815-2012 clause 13.2.3.3.1); a peer that
	// does not answer it ends the connection. Zero means 60 seconds; any
	// positive duration is taken. A negative value disables it, which the
	// clause allows for testing only: in service, set a long interval
	// instead.
	KeepAlive time.Duration
}

type options struct {
	address     link.Address
	masters     []link.Address
	selfAddress bool
	handler     Handler
	logger      dnp3.Logger
	metrics     dnp3.Metrics
	tls         *tls.Config
	dialer      Dialer
	maxConns    int
	maxAssocs   int // 0: the default of WithMaxAssociations
	// The shares of WithMaxConnectionsPerSource,
	// WithMaxAssociationsPerSource and
	// WithMaxScheduledFreezesPerAssociation; 0: the default.
	connShare   int
	assocShare  int
	freezeShare int
	// idleAge is WithAssociationIdleAge; 0: the default.
	idleAge         time.Duration
	maxTxFragment   int
	maxRxFragment   int
	confirmTimeout  time.Duration
	selectTimeout   time.Duration
	maxControls     int
	unsolicited     Unsolicited
	link            Link
	eventLimits     map[PointType]int
	needTime        time.Duration
	attributes      map[uint16]*attributeSet
	files           FileServer
	fileTimeout     time.Duration
	fileClass       Class
	auth            *SecureAuth
	masterIPs       []netip.Prefix
	authorizer      Authorizer
	securityEvents  func(SecurityEvent)
	closeTimeout    time.Duration
	decisionTimeout time.Duration

	deadbandIntegerOnly bool
}

func defaultOptions() options {
	return options{
		address:         10,
		handler:         NopHandler{},
		maxConns:        16,
		maxTxFragment:   transport.DefaultMaxFragment,
		maxRxFragment:   transport.DefaultMaxFragment,
		confirmTimeout:  5 * time.Second,
		selectTimeout:   10 * time.Second,
		maxControls:     16,
		fileTimeout:     DefaultFileTimeout,
		fileClass:       1,
		closeTimeout:    DefaultCloseTimeout,
		decisionTimeout: dnp3.DefaultDecisionTimeout,
	}
}

// DefaultCloseTimeout is the time of WithCloseTimeout by default.
const DefaultCloseTimeout = 5 * time.Second

// MaxCloseTimeout is the longest WithCloseTimeout takes. Since v1.24.0.
const MaxCloseTimeout = time.Minute

// WithCloseTimeout sets how long Close waits at most for the goroutines
// of the outstation that run the application's code: its associations'
// (Handler, FileServer), the calls of its decision hooks (Authorizer,
// SecureAuth.Classify), those that close its listeners and connections
// (net.Listener.Close, the Close of a stream of ServeConn), the TLS
// handshakes of accepted connections, and the one that calls the logger,
// metrics and WithSecurityEvents. One still in that code then is
// abandoned and counted (Server.Abandoned, Server.AbandonedRunning). d
// must be positive and at most MaxCloseTimeout (since v1.24.0); the
// default is DefaultCloseTimeout.
func WithCloseTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 || d > MaxCloseTimeout {
			return invalidOption("close timeout %v not positive or above %v", d, MaxCloseTimeout)
		}
		o.closeTimeout = d
		return nil
	}
}

// WithDecisionTimeout bounds each call of the outstation's decision hooks,
// WithAuthorizer and SecureAuth.Classify. The hook runs on a goroutine of
// its own, which the association waits for at most d. A call that has not
// returned by then fails closed: the request is refused as the hook's
// refusal is, with an error that matches dnp3.ErrDecisionTimedOut (the
// Authorizer's in the EventDecision of WithSecurityEvents), and while that
// call still runs the master's further requests are refused the same way
// without calling the hook. A decision that returns later is discarded
// and counted (Server.DecisionStats). d must be positive and at most
// dnp3.MaxDecisionTimeout; the default is dnp3.DefaultDecisionTimeout.
// Since v1.24.0.
func WithDecisionTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 || d > dnp3.MaxDecisionTimeout {
			return invalidOption("decision timeout %v not positive or above %v", d, dnp3.MaxDecisionTimeout)
		}
		o.decisionTimeout = d
		return nil
	}
}

func invalidOption(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{dnp3.ErrInvalidOption}, args...)...)
}

// WithAddress sets the link address of the outstation. The default is 10.
func WithAddress(a link.Address) Option {
	return func(o *options) error {
		if a > link.MaxStationAddress {
			return invalidOption("outstation address %d", a)
		}
		o.address = a
		return nil
	}
}

// WithMasters restricts the masters the outstation answers to these link
// addresses. Their associations, and so their event buffers, exist from
// the start: events are kept while a master is not connected. Without it
// any master is answered and its association is created on first contact.
func WithMasters(addrs ...link.Address) Option {
	return func(o *options) error {
		for _, a := range addrs {
			if a > link.MaxStationAddress {
				return invalidOption("master address %d", a)
			}
		}
		o.masters = append([]link.Address(nil), addrs...)
		return nil
	}
}

// WithSelfAddress makes the outstation accept frames sent to the self
// address 0xFFFC as if they were sent to its own address.
func WithSelfAddress(enabled bool) Option {
	return func(o *options) error { o.selfAddress = enabled; return nil }
}

// WithHandler sets the handler for controls and, through its optional
// interfaces, for restarts, time synchronization, application functions
// and writes. The default supports no control.
func WithHandler(h Handler) Option {
	return func(o *options) error {
		if h == nil {
			return invalidOption("nil handler")
		}
		o.handler = h
		return nil
	}
}

// WithLogger sets the logger; logging is silent by default.
func WithLogger(l dnp3.Logger) Option {
	return func(o *options) error { o.logger = l; return nil }
}

// WithMetrics sets the metrics callbacks. A value that also implements
// dnp3.ServerMetrics receives the server-level callbacks. A callback that
// does not return normally is logged with its stack, at error level, and
// the server goes on as if it had returned.
func WithMetrics(m dnp3.Metrics) Option {
	return func(o *options) error { o.metrics = m; return nil }
}

// WithTLS serves TLS (IEEE 1815-2012 Annex B / IEC 62351-3) on the
// listeners of ListenAndServe, and is the TLS client configuration of
// DialAndServe. Serve and ServeConn take the connection as it is.
func WithTLS(cfg *tls.Config) Option {
	return func(o *options) error { o.tls = cfg; return nil }
}

// Dialer opens the TCP connections of DialAndServe; *net.Dialer satisfies
// it, as does a proxy's or a jump host's DialContext. It has the shape of
// client.Dialer.
//
// Like net.Dialer, a Dialer returns a non-nil connection exactly when the
// error is nil: one that returns neither fails the attempt, and a
// connection returned together with an error is closed. It must honour
// ctx, which carries the dial timeout (10 seconds) and ends when the
// context of DialAndServe does or the server is closed.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// WithDialer sets the dialer of DialAndServe: it is called with network
// "tcp" and the address given to DialAndServe, and with WithTLS the TLS
// handshake runs over the connection it returns (tls.Client). Use it to
// bind a source address, dial through a proxy, or refuse addresses (see
// SECURITY.md: an allowlist belongs in the dialer, for example in
// net.Dialer.Control, which sees the resolved IP). The listeners of
// ListenAndServe, Serve, ServeConn and the UDP functions do not dial and
// are not affected. nil keeps the default, a net.Dialer with a 10 second
// timeout.
func WithDialer(d Dialer) Option {
	return func(o *options) error { o.dialer = d; return nil }
}

// WithMaxConnections limits concurrent connections; further ones are
// closed at once. An accepted connection counts from the moment it is
// accepted, also during its TLS handshake. The default is 16.
//
// Each source holds at most a share of them (WithMaxConnectionsPerSource):
// the connections of Serve, ListenAndServe, ServeByMasterIP and, since
// v1.25.0, of ServeConn count against both. The sockets of ServeUDP,
// ServeUDPTo and ServeUDPFixed and the connections of DialAndServe count
// against the total only.
func WithMaxConnections(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max connections %d", n)
		}
		o.maxConns = n
		return nil
	}
}

// WithMaxConnectionsPerSource limits the connections one source may hold
// at once to n, a share of WithMaxConnections: a connection of a source
// that holds n is closed at once, as one beyond WithMaxConnections is,
// before its TLS handshake, and counted (Server.LimitStats). A source is
// an IPv4 address, or an IPv6 address by its /64 prefix; every stream
// whose remote address is nil or not an IP address (a serial line, a
// pipe) is of one and the same source. The share applies whatever the
// connection's master, TLS session or secure authentication, and counts
// the server's connections of its own accept paths and of every Group it
// is in together.
//
// The default is an eighth of WithMaxConnections, at least 1: 2 of the
// default 16. n must be positive and below WithMaxConnections, or 1 when
// that is 1; New refuses another value. Since v1.25.0.
func WithMaxConnectionsPerSource(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max connections per source %d", n)
		}
		o.connShare = n
		return nil
	}
}

// WithMaxAssociationsPerSource limits the associations a source may make
// to n, a share of WithMaxAssociations. An association that a master's
// frame makes (without WithMasters) is counted against the source of the
// connection the frame came on, or the source of the datagram over UDP,
// until it ends or, once it has been idle for its source for
// WithAssociationIdleAge, its charge follows its master to another source
// with room that the master is live from; the frame of a new master from a source that holds n is
// dropped as one beyond WithMaxAssociations is, and counted
// (Server.LimitStats). Sources are those of WithMaxConnectionsPerSource.
// The associations of WithMasters are counted against no source.
//
// The default is an eighth of WithMaxAssociations, at least 1: 2 of the
// default 16. n must be positive and below WithMaxAssociations, or 1 when
// that is 1; New refuses another value. With WithMasters, where no frame
// makes an association, n has no effect and need only be positive. Since
// v1.25.0.
func WithMaxAssociationsPerSource(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max associations per source %d", n)
		}
		o.assocShare = n
		return nil
	}
}

// MaxAssociationIdleAge is the longest WithAssociationIdleAge takes.
// Since v1.25.0.
const MaxAssociationIdleAge = 24 * time.Hour

// minAssociationIdleAge is the shortest default of WithAssociationIdleAge.
const minAssociationIdleAge = time.Minute

// MinAssociationIdleAge is the shortest WithAssociationIdleAge takes.
// Since v1.25.0.
const MinAssociationIdleAge = time.Second

// WithAssociationIdleAge sets how long an association that a master's
// frame made (without WithMasters) must have been without a live
// connection before its place may be given to a new master (see
// WithMaxAssociations). d must be at least MinAssociationIdleAge (a
// second) and at most MaxAssociationIdleAge. The default is a minute or
// twice the link's keep-alive interval (Link.KeepAlive, 60 seconds when
// zero or disabled), whichever is longer, and at most
// MaxAssociationIdleAge: two minutes with the default Link. Since v1.25.0.
//
// An association in the application's code, a Handler or FileServer
// method, a File's Read, Write or Close, or a decision hook
// (WithAuthorizer, SecureAuth.Classify) that has not returned, abandoned
// at its bound or not, counts as live: its place is not given while that
// code runs, nor while the association has an open file, which
// WithFileTimeout closes at the latest (since v1.26.0). Once the code returns, the association may
// give its place as soon as its connection has been gone for d.
func WithAssociationIdleAge(d time.Duration) Option {
	return func(o *options) error {
		if d < MinAssociationIdleAge || d > MaxAssociationIdleAge {
			return invalidOption("association idle age %v below %v or above %v", d, MinAssociationIdleAge, MaxAssociationIdleAge)
		}
		o.idleAge = d
		return nil
	}
}

// associationIdleAge returns the idle age of WithAssociationIdleAge: by
// default a minute or twice the keep-alive interval, at most
// MaxAssociationIdleAge, whatever the interval.
func (o *options) associationIdleAge() time.Duration {
	if o.idleAge > 0 {
		return o.idleAge
	}
	ka := o.link.KeepAlive
	if ka <= 0 {
		ka = 60 * time.Second
	}
	ka = min(ka, MaxAssociationIdleAge)
	return min(MaxAssociationIdleAge, max(minAssociationIdleAge, 2*ka))
}

// WithMaxScheduledFreezesPerAssociation limits the FREEZE_AT_TIME schedules
// one association may hold at once to n, a share of MaxScheduledFreezes;
// the schedules of an association that a master's frame made are counted
// against its source as well (WithMaxAssociationsPerSource), which holds
// at most n too. A request beyond either is refused as one beyond
// MaxScheduledFreezes is (IIN2.2 PARAMETER_ERROR). A schedule that a request of another
// association replaces moves to that association. n must be positive and
// below MaxScheduledFreezes; the default is 2. Since v1.25.0.
func WithMaxScheduledFreezesPerAssociation(n int) Option {
	return func(o *options) error {
		if n < 1 || n >= MaxScheduledFreezes {
			return invalidOption("scheduled freezes per association %d not positive or not below %d", n, MaxScheduledFreezes)
		}
		o.freezeShare = n
		return nil
	}
}

// defaultMaxAssociations is the limit of WithMaxAssociations without
// WithMasters.
const defaultMaxAssociations = 16

// WithMaxAssociations limits the associations the outstation keeps to n:
// one per master link address that has spoken to it, each with its event
// buffer. A frame from a master address beyond the limit is dropped,
// logged at debug level and reported to the OnDecodeError of WithMetrics;
// the associations that exist go on as before. The default is the number
// of WithMasters addresses when they are given, whose associations exist
// from the start (n may not be smaller), else 16.
//
// An association outlives the connections of its master: CloseConnections
// keeps it, and its events. One of WithMasters ends when the server is
// closed. Since v1.25.0, one that a master's frame made also ends when a
// new master needs its place, every place is taken, and it has had no live
// connection for WithAssociationIdleAge (a master over UDP: has not been
// heard for that long): of those, the one whose master was live least
// recently gives its place. Its buffered events are dropped and counted
// (EventAssociationReclaimed, Server.LimitStats), and its FREEZE_AT_TIME
// schedules end. While no place may be given, the new master's frame is
// dropped; nothing waits. While places are free, no association ends,
// except that a source that holds its share (WithMaxAssociationsPerSource)
// and makes a new master gives its own association that has been idle
// longest, if one has been idle for the idle age. Use
// WithMasters for masters whose events must be kept however long they are
// away. WithMaxAssociations(65520), one place for every master address (0
// to 0xFFEF), puts no limit on them in all.
//
// Each source makes at most a share of them (WithMaxAssociationsPerSource),
// whatever the total.
func WithMaxAssociations(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max associations %d", n)
		}
		o.maxAssocs = n
		return nil
	}
}

// maxAssociations returns the limit of WithMaxAssociations, or an error
// when it is below the number of WithMasters addresses.
func (o *options) maxAssociations() (int, error) {
	masters := len(slices.Compact(slices.Sorted(slices.Values(o.masters))))
	switch {
	case o.maxAssocs == 0 && masters > 0:
		return masters, nil
	case o.maxAssocs == 0:
		return defaultMaxAssociations, nil
	case o.maxAssocs < masters:
		return 0, invalidOption("max associations %d below the %d masters of WithMasters", o.maxAssocs, masters)
	default:
		return o.maxAssocs, nil
	}
}

// WithMaxFragment sets the largest response fragment the outstation sends
// (tx) and the largest request it reassembles (rx). The defaults are 2048;
// IEEE 1815-2012 requires at least 249.
func WithMaxFragment(tx, rx int) Option {
	return func(o *options) error {
		if tx < 249 || rx < 249 {
			return invalidOption("fragment sizes %d/%d below 249", tx, rx)
		}
		o.maxTxFragment, o.maxRxFragment = tx, rx
		return nil
	}
}

// WithConfirmTimeout sets how long the outstation waits for the
// application confirmation of a response or unsolicited response. The
// default is 5 seconds.
func WithConfirmTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalidOption("confirm timeout %v", d)
		}
		o.confirmTimeout = d
		return nil
	}
}

// WithSelectTimeout sets how long a SELECT stays valid for its OPERATE;
// an OPERATE after it is answered with TIMEOUT. The default is 10 seconds.
func WithSelectTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalidOption("select timeout %v", d)
		}
		o.selectTimeout = d
		return nil
	}
}

// WithMaxControls sets how many controls one request may carry; the
// controls beyond it are answered with TOO_MANY_OBJS. Every point a
// pattern control block (g12v2 with its mask g12v3) operates counts as a
// control: the block carries out those within the limit and is answered
// with TOO_MANY_OBJS when its mask names more. The default is 16.
func WithMaxControls(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max controls %d", n)
		}
		o.maxControls = n
		return nil
	}
}

// WithUnsolicited configures unsolicited responses; they are disabled by
// default.
func WithUnsolicited(u Unsolicited) Option {
	return func(o *options) error {
		for _, c := range u.Classes {
			if c < 1 || c > 3 {
				return invalidOption("unsolicited class %d", c)
			}
		}
		if u.Retries == 0 {
			u.Retries = 3
		}
		if u.RetryDelay <= 0 {
			u.RetryDelay = 5 * time.Second
		}
		o.unsolicited = u
		return nil
	}
}

// WithLink configures the data link layer.
func WithLink(l Link) Option {
	return func(o *options) error { o.link = l; return nil }
}

// WithEventLimits sets the number of events of each point type an
// association buffers; types not named keep [DefaultEventLimit]. When a
// buffer is full the oldest event of the type is discarded and the
// outstation reports IIN2.3 (EVENT_BUFFER_OVERFLOW) until the master has
// confirmed enough events for every buffer that lost one to have room for
// another (IEEE 1815-2012 4.5.12). A limit of 0 buffers no event of the
// type: an event of it with a class is lost, and IIN2.3 then stays set
// until a restart; give such points class 0 instead.
func WithEventLimits(limits map[PointType]int) Option {
	return func(o *options) error {
		o.eventLimits = make(map[PointType]int, len(limits))
		for t, n := range limits {
			if n < 0 || t >= numPointTypes {
				return invalidOption("event limit %d for %s", n, t)
			}
			o.eventLimits[t] = n
		}
		return nil
	}
}

// WithTimeSync makes the outstation request time synchronization (IIN1.4
// NEED_TIME) at start and again when interval has passed since the last
// one. Zero, the default, never requests it.
//
// Its time counts as unsynchronized, which relative-time events report
// with a g51v2 CTO instead of g51v1, until the first synchronization after
// the start or a restart, and again once twice the interval has passed
// without one.
func WithTimeSync(interval time.Duration) Option {
	return func(o *options) error {
		if interval < 0 {
			return invalidOption("time sync interval %v", interval)
		}
		o.needTime = interval
		return nil
	}
}

// WithDeadbandIntegerOnly reports analog input deadbands (group 34) in
// variations 1 and 2 only, for masters without floating point, as IEEE
// 1815-2012 A.18.3.2.3 (p. 609) requires a device that reports variation
// 3 to be configurable: a deadband is rounded to the nearest integer and
// limited to 4294967295, and a READ of g34v3 is answered with IIN2.1.
// Masters can still write any variation.
func WithDeadbandIntegerOnly(enabled bool) Option {
	return func(o *options) error { o.deadbandIntegerOnly = enabled; return nil }
}

// WithAttributes sets the device attributes of set 0 (group 0) the
// outstation reports, keyed by variation, for example
// app.AttrManufacturerName. The list of attribute variations (g0v255) is
// built from them; an attribute is writable when the [Handler] implements
// [WriteHandler]. The attributes' data is copied.
func WithAttributes(attrs map[uint8]app.Attribute) Option {
	return func(o *options) error { return o.addAttributeSet(0, attrs, nil, true) }
}

// WithAttributeSet sets the device attributes of another set (group 0,
// the set is the index; IEEE 1815-2012 clause 11.9.1), keyed by
// variation. The variations in writable can be written by a master, with
// a value of the same type: the outstation stores it and, when the
// [Handler] implements [AttributeSetWriteHandler], tells it first. Other
// writes are refused. The attributes' data is copied.
func WithAttributeSet(set uint16, attrs map[uint8]app.Attribute, writable ...uint8) Option {
	return func(o *options) error {
		for _, v := range writable {
			if _, ok := attrs[v]; !ok {
				return invalidOption("writable attribute %d of set %d does not exist", v, set)
			}
		}
		return o.addAttributeSet(set, attrs, writable, false)
	}
}

func (o *options) addAttributeSet(set uint16, attrs map[uint8]app.Attribute, writable []uint8, legacy bool) error {
	as := &attributeSet{attrs: make(map[uint8]app.Attribute, len(attrs)), writable: map[uint8]bool{}, legacy: legacy}
	for v, a := range attrs {
		if v == app.AttrAllAttributes || v == app.AttrListOfVariations || v == 0 {
			return invalidOption("attribute variation %d", v)
		}
		a.Data = bytes.Clone(a.Data) // the set keeps its own data
		as.attrs[v] = a
	}
	for _, v := range writable {
		as.writable[v] = true
	}
	if o.attributes == nil {
		o.attributes = map[uint16]*attributeSet{}
	}
	o.attributes[set] = as
	return nil
}

// WithMasterIPs limits the masters to those whose IP address lies in one
// of prefixes: a TCP connection from another address is closed when it is
// accepted, and a UDP datagram from another address is ignored. The
// default accepts any address. IEEE 1815-2012 clause 13.2.3.2.2 d requires
// an outstation to be configurable to accept UDP requests only from
// specific master IP addresses, and clause 13.2.3.1.4 a recommends the
// same validation of TCP connection requests. A single address is a prefix
// of its full length, such as netip.MustParsePrefix("192.0.2.7/32").
//
// The check applies to Serve, ListenAndServe, ServeUDP, ServeUDPTo and
// ServeUDPFixed; ServeConn serves the stream it is given.
func WithMasterIPs(prefixes ...netip.Prefix) Option {
	return func(o *options) error {
		if len(prefixes) == 0 {
			return invalidOption("WithMasterIPs: no prefix")
		}
		for _, p := range prefixes {
			if !p.IsValid() {
				return invalidOption("WithMasterIPs: invalid prefix %v", p)
			}
		}
		o.masterIPs = slices.Clone(prefixes)
		return nil
	}
}

// ipOf returns the IP address of a TCP or UDP address.
func ipOf(a net.Addr) (netip.Addr, bool) {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap(), true
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// inPrefixes reports whether the IP address of a lies in one of prefixes.
// An address without an IP address is in none.
func inPrefixes(prefixes []netip.Prefix, a net.Addr) bool {
	ip, ok := ipOf(a)
	if !ok {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// masterIPAllowed reports whether a master at a may connect: always
// without WithMasterIPs.
func (o *options) masterIPAllowed(a net.Addr) bool {
	return len(o.masterIPs) == 0 || inPrefixes(o.masterIPs, a)
}

// WithFileServer serves file transfer (group 70) from fs.
func WithFileServer(fs FileServer) Option {
	return func(o *options) error { o.files = fs; return nil }
}

// WithFileTimeout sets how long an open file may go without a request
// naming its handle; the default is [DefaultFileTimeout]. The outstation
// then closes it, aborted, and reports a file transport status event
// (g70v6) with status HANDLE_EXPIRED in the event class (1..3, the default
// 1), as IEEE 1815-2012 4.4.17.1.1 (p. 67) and 5.3.8 Rule 12 (p. 120)
// require; the timeout must be configurable up to one hour.
func WithFileTimeout(timeout time.Duration, class Class) Option {
	return func(o *options) error {
		if timeout <= 0 {
			return invalidOption("file timeout %v", timeout)
		}
		if class < 1 || class > 3 {
			return invalidOption("file event class %d", class)
		}
		o.fileTimeout, o.fileClass = timeout, class
		return nil
	}
}
