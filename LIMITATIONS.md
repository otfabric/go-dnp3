# Limitations

What go-dnp3 does not do, or does with restrictions. Details and the
comparison with other stacks are in
[INTEROPERABILITY.md](INTEROPERABILITY.md#feature-completeness-and-the-remaining-gaps).

## Conformance and certification

- **Nothing here is certified.** CI runs the DNP Users Group's IED
  certification procedures (dnp3c: 3.1 rev 1 at subset levels 2 and 3, 2.7
  at level 2) against a [test outstation](internal/cmd/conformance) built on
  the library. That run is not a certification, and go-dnp3 declares no
  subset level of its own.
- The dnp3c run does not cover what its Device Profile leaves out:
  double-bit inputs in 3.1r1 (the 2.7 run has them), serial and UDP,
  multi-drop, and the network tests of section 9.
- Peer results show that go-dnp3 and those stacks agree with each other;
  see [INTEROPERABILITY.md](INTEROPERABILITY.md) for what was run.
- **Secure Authentication and file transfer rest on two peers, both in
  Go**: DSC go-dnp3 and cB-Sigma dnp3. No C, C++ or Python implementation in
  the interop suite has either. Aggressive mode, a master against an
  outstation that enforces user roles, and reading deadbands back (g34)
  have no independent evidence at all; they are tested between go-dnp3's
  own ends ([INTEROPERABILITY.md](INTEROPERABILITY.md#evidence)).
- **No DNP3 hardware.** No test runs against an RTU or IED, and none of the
  recorded traffic in [testdata/captures](testdata/captures/README.md)
  identifies a physical device: it is software-generated or of unknown
  origin. The secure authentication recordings cannot be checked beyond
  their decoding: their keys are not in them.
- **No subset level is declared**, and the defaults are not tied to one:
  level-dependent options (event buffers, unsolicited, controls per
  request, attributes) are the application's to set. The group 0
  attributes of level 4 are reported only when the application sets
  them (`WithAttributes`, `WithAttributeSet`).
- **No XML Device Profile ships.** The "Device Profile" of the dnp3c run
  is that runner's INI file, not the XML profile of IEEE 1815-2012.

## Secure Authentication

- Update keys are configured out of band. The remote update key change,
  user management (g120v8, g120v10..v15, certificates) and AES-GMAC are not
  implemented.
- Aggressive mode is verified between go-dnp3's ends only: the interop
  suite does not exercise it with any reference
  ([INTEROPERABILITY.md](INTEROPERABILITY.md#evidence)). Its MAC follows
  Table A-9 since v1.11.0; it does not interoperate with go-dnp3
  releases before v1.11.0.
- The master does not challenge critical responses from an outstation.
- Secure Authentication is off by default (IEEE 1815-2012 clause 7.6.1.4.8
  asks for on): a library cannot enable it without keys. On the outstation
  it is set per `Server` and applies to every master of that server; each
  master has its own association, with its own sequence numbers and
  statistics, and its own session keys for each user.
- The outstation does not report to other associations that the maximum
  session key status count was exceeded (clause 7.6.1.4.6, error 12); it
  logs it. It does not report g0v209/g0v210 by itself; set them with
  `server.WithAttributes`.
- `client.Broadcast` does not use aggressive mode: with secure
  authentication the outstation discards a critical broadcast from a
  go-dnp3 master.
- A master with secure authentication and an update key fails `Connect`
  when the outstation does not take part in the session key change
  (clause 7.3.6 suggests carrying on with non-critical requests).
- With an update key, the master knows which requests are critical only
  from Table 7-7 (MANDATORY) and `WithAggressiveMode`: those it does not
  send while its session keys are not valid. Another function the
  outstation challenges is sent, and fails on the challenge.
- Without an update key, `secauth.User.Key` is used as the session key with
  no session key change. This is outside SAv5, works only between go-dnp3
  ends or a peer configured the same way, and is meant for testing (see
  [SECURITY.md](SECURITY.md)). Those keys never expire and are not
  invalidated after authentication failures.
- The statistics of critical messages sent by the outstation and of update
  key changes stay 0. Authorization failures are counted when the user's
  role refuses a request (always) and when `server.WithAuthorizer` refuses
  one that secure authentication verified (not for a broadcast or an `_NR`
  function code, as in v1.17).

## Secure authentication user roles

The outstation enforces user roles (`server.User`, `secauth.Role`; see
[SECURITY.md](SECURITY.md#user-roles)). It does not claim conformance to
IEEE 1815-2012 clause 7 for them: the normative text was not available.
What it rests on, and what is not verified against IEEE 1815-2012:

- **Sources.** The roles and their permissions are those of EPRI report
  3002003736, *DNP3 Secure Authentication: Implementation and Migration
  Guide and Demonstration Report* (2014), Table 2-2 (p. 2-6), which
  reproduces IEEE 1815-2012 Table 7-12. Clauses are cited from the public
  November 2011 draft of SAv5 (*DNP3 Secure Authentication v5*, 2011-11-08),
  section 7 and A.45. Neither is the standard.
- **The sources differ.** The 2011 draft's Table 7-12 has no SINGLEUSER
  (32 768 is the first private value), and its Table A-11 gives SECADM
  "Monitor data" Yes where its Table 7-12 says No, and names the column
  "Change Firmware" instead of "Change code". go-dnp3 follows EPRI Table 2-2
  (SINGLEUSER 32 768, private 32 769..65 535, SECADM without "Monitor data").
  The draft's 7.5.5.7 answers a non-permitted action with error "<5>
  Authorization Failed", its A.45.7 with code 7, AUTHORIZATION_FAILED
  (code 5 is "MAC algorithm not supported" there): go-dnp3 sends 7, as it did
  for `WithAuthorizer` since v1.17.0, and cB-Sigma dnp3's master reads it as
  authorization failed.
- **What a permission covers is not verified.** The table names permissions,
  not function codes or objects, and the draft calls their interpretation "a
  local issue" (Table A-11). The outstation's own reading is "Operate
  controls" for SELECT, OPERATE, DIRECT_OPERATE and DIRECT_OPERATE_NR, and
  "Transfer data files" R, W and D for OPEN_FILE by its mode, a WRITE of
  g70v5 only and DELETE_FILE. Everything else, "Monitor data", "Change
  config", "Change security config", "Change code" and "Local login"
  included, is the application's to classify (`SecureAuth.Classify`);
  unclassified requests are refused for every role but SINGLEUSER.
- **The restart clear is refused unless classified.** A master clears
  the restart indication (IIN1.7) with a WRITE of g80v1 whenever the
  outstation reports it, after a connect or a restart (go-dnp3's master
  does so by default, `client.WithAutoClearRestart`). WRITE is critical (Table 7-7),
  and the outstation requires no permission of its own for a WRITE of g80,
  so for a user with a role it is refused with error 7, AUTHORIZATION_FAILED,
  unless `SecureAuth.Classify` classifies it; IIN1.7 then stays set. The
  same holds for the other critical requests masters send by themselves:
  the WRITE of time (g50) and RECORD_CURRENT_TIME, and ENABLE_UNSOLICITED
  and DISABLE_UNSOLICITED of a startup sequence. A `Classify` for the
  restart clear, as `interop/auth_test.go` (`TestServerSecureAuthRoles`)
  uses it:

  ```go
  Classify: func(r server.Request) (secauth.Permissions, bool) {
  	if r.Function != app.FuncWrite || len(r.Headers) == 0 {
  		return 0, false
  	}
  	for _, h := range r.Headers {
  		if h.GV != app.G80V1 {
  			return 0, false
  		}
  	}
  	return secauth.PermMonitorData, true
  },
  ```
- **Roles apply to verified requests only.** A request that is not critical
  is not authenticated and names no user; "Monitor data" is not enforced for
  READ unless READ is made critical.
- **Not implemented:** the remote user status change and update key change
  (g120v8, g120v10 to g120v15), with which an authority adds, changes and
  removes users, and so the Expiry Interval of a role and the "Change
  security config" operations of SECADM and RBACMNT. Users are provisioned
  by the application (`Server.SetUser`, `Server.RemoveUser`). Private roles
  are refused, as the library knows no permissions for them; reserved ones
  too.
- **User numbers** are the outstation's, the same for every master. The
  standard lets the outstation choose a number per association in the
  remote update key change (7.5.4.4 of the draft), which is not
  implemented.
- **One MAC algorithm for all users** (`SecureAuth.User.MAC`): a challenge
  names the algorithm before the outstation knows the user.
- **Key material.** Session keys of a replaced or removed user are invalid
  from when `SetUser` or `RemoveUser` returns and are overwritten when the
  association next handles a message of the user; update keys are dropped,
  not overwritten.
- **Interoperability.** Verified with DSC go-dnp3's and cB-Sigma dnp3's
  masters acting for one user each (a VIEWER refused, an OPERATOR carried
  out). No reference in dnp3-interop exposes the roles of its own outstation
  through the container contract, so the outstation's decisions per role are
  compared with Table 2-2 only, in go-dnp3's own tests.

## Decision points and security facts

What the decision points of [SECURITY.md](SECURITY.md#decision-points) and
the security events of [OBSERVABILITY.md](OBSERVABILITY.md#security-events)
do not cover:

- **No decision point:** the link layer (REQUEST_LINK_STATUS, RESET_LINK_STATES,
  TEST_LINK_STATES are answered to whoever reaches a session); confirmations;
  secure authentication's own messages; a repeated request answered with its
  previous response; requests that do not decode and unserved function codes,
  answered with IIN2 bits. These are the exemptions of `server.WithAuthorizer`.
- **One decision per request.** `WithAuthorizer` decides a request as a whole:
  a refusal of single points of a control request is the `Handler`'s
  (`Select`, `Operate` return the status of each). A FREEZE_AT_TIME is not
  asked again when it fires, nor are the unsolicited responses an
  ENABLE_UNSOLICITED enabled.
- **Identity.** A master's link address is claimed by the peer; on a serial
  line there is no other identity. Over TCP and UDP `Request.Remote` is an
  address. A verified identity needs TLS with
  `tls.RequireAndVerifyClientCert`, or secure authentication. TLS is
  configured with the application's own `tls.Config`, so every capability of
  crypto/tls is available; revocation (CRL, OCSP) is the `tls.Config`'s to
  check, in `VerifyConnection`, once per connection: a connection is not
  asked again when a certificate expires while it is open. End it with
  `Server.CloseConnections`.
- **Stages not reported.** `SecurityEvent` reports a decision, an
  authentication and connection admission. It does not report the answer
  written to the transport; `Metrics.OnFragmentSent` reports a fragment
  handed to the transport, `ServerMetrics.OnHandled` a request handled, and
  neither is an acknowledgement by the master or an effect on a device.
- **The master** has no `SecurityEvent`: its facts are its errors, the
  `Metrics` callbacks and the log. Its framing errors, decode errors and
  late responses wait on a lane of their own, counted in the `Security`
  fields of `Observations` (since v1.26.0); its other security facts
  (secure-authentication warnings, refusals in `OnRequestDone`, the dual
  end point's log entries) are ordinary observations, and
  `SecurityStatistics` counts the secure-authentication ones without a
  consumer. Refused connections of a `Group` are
  reported to its first server's `WithSecurityEvents`.
- **`runtime.Goexit`** on a goroutine of the application (the caller of
  `Serve`, `DialAndServe` or a request method) ends that goroutine: the
  library cannot clean up after code it does not own.

## Objects without procedures

Data sets, private registration objects and the virtual terminal (groups 83,
85..88, 90 carried raw, except the one-octet data set characteristics g86v2;
112, 113 decoded) have no procedures: exchange them with the generic request
methods; in unsolicited responses they reach a `client.FragmentHandler`.
Group 91 is decoded for ACTIVATE_CONFIG (`Client.ActivateConfig`,
`server.ActivateConfigHandler`). The device storage buffer fill status
(g81v1) and the device profile (g82v1, carried raw) are decoded only; the
outstation does not send them. Group 100 is not supported: IEEE 1815-2012
defines no coding for it.

## Behaviour to plan for

- **Dual end point `Connect`**: with `WithDualEndpoint`, `Connect` dials
  the outstation and returns `dnp3.ErrConnectFailed` when that dial fails
  and no connection of the outstation is waiting: it does not wait for
  the outstation to connect. The end point listens from the first
  `Connect` on, and the client takes the outstation's connection once it
  arrives, without a further `Connect`. To wait for it, call
  `Client.WaitConnected` (since v1.29.0) after that `Connect`.

- **Dual end point decisions**: `WithDualEndpoint`'s `allow` decides at
  most 8 connections at once, one per source (an IPv4 address, or an IPv6
  /64 prefix), the last place kept for the outstation's address (the IP
  address given to `New`, or that of the last connection the client
  dialled). That place is kept only once the outstation's address is
  known: until the client has dialled once when `New` was given a host
  name, or when the outstation connects from another address, 7 sources
  with stalled decisions can fill the places, and a connection beyond
  them is closed without a decision. Over TLS each connection also completes its handshake in its
  place, within 10 s, before it is offered (since v1.28.0, also with
  `allow` nil): one whose handshake stalls holds that place, not the end
  point or the client's own dial. `client.Accept` over a TLS listener
  takes one connection at a time and completes its handshake before the
  next: a connection that stays silent, or whose handshake stalls,
  delays the next by up to 10 s, then is closed.

- **Dialers**: `client.WithDialer` covers the client's TCP and TLS
  connections, its reconnects and its own dial of the dual end point;
  `server.WithDialer` covers `DialAndServe`. A `WithStream` opener opens
  its stream itself and does not use `client.WithDialer`: `client.UDP` and
  `client.UDPFrom` dial with a `net.Dialer`; use
  `client.UDPWithDialer(d, addr)`, or a `StreamOpener` of your own, to
  supply one. `client.Accept`, `WithDualEndpoint`'s listener and the
  server's listeners and UDP sockets accept and do not dial. The client's
  dialer gets the context of `Connect` (or of the reconnect attempt) with
  the 10 s dial timeout, as the server's does. `client.WithDialer(nil)`
  and `server.WithDialer(nil)` keep the default (since v1.13.0; the
  client refused nil before).

- **UDP outstation**: one socket serves one master at a time; a master
  behind another address takes it over when it sends. `WithMasterIPs` and
  `ServeUDPFixed` limit who may. A stream connection does not take over
  from a master that is heard on the socket (see the associations per
  master address above).
- **Multi-fragment requests** are not reassembled by the outstation: a
  request is one fragment.
- **The response timeout runs per fragment, restarted at most 3 times
  without progress**: each new fragment of a response restarts
  `client.WithResponseTimeout`. A repeat of the last fragment accepted
  (IEEE 1815-2012 Table 6-2 rows 8 and 14) and a secure authentication
  challenge restart it too, at most 3 times between two new fragments
  (since v1.28.0): an outstation does not retry a solicited response
  (clause 4.3 Rule 17), so further repeats are confirmed but do not hold
  the request beyond the running timeout. A response that keeps making
  progress, fragment by fragment, is bounded by `WithMaxResponse` and by
  the request's context; automatic tasks run without a deadline, and
  `Close` ends them.
- **A READ plans at most four reads of the database**: each header is
  charged with the points it selects (every point of the type for all
  objects, the points within a range, the indexes of a list), against a
  budget of four times the points of the database plus 1024. Headers that
  are not of points (device attributes g0, file blocks g70v5, IIN bits g80,
  security statistics g121) are charged with the objects they produce,
  file blocks before the file is read. The headers beyond the budget are
  answered with IIN2.2. Event headers are not charged: each buffered event
  is reported at most once per response, so the event buffer limits bound
  them. File blocks are read once the database is no longer locked (since
  v1.28.0): a slow `Read` of a `File` holds its own master's association only.
- **Freezes and ASSIGN_CLASS have the budget of a READ** (since v1.28.0):
  the points the headers of IMMED_FREEZE, FREEZE_CLEAR and ASSIGN_CLASS
  name are counted, each header with the points it selects, against four
  times the points of the database plus 1024. A FREEZE_AT_TIME is charged
  per schedule, as each run freezes its own points, and its freezes at
  once together; a cancellation is not charged. A request beyond it is
  answered with IIN2.2 and nothing is frozen, scheduled or assigned. Up
  to `WithMaxScheduledFreezesPerAssociation` schedules of an association
  (2 by default) can each name that many points. A freeze visits the
  points its headers name, not every point of the type.
- **Pattern controls count per point**: `server.WithMaxControls` counts
  every point a pattern control block (g12v2 with its g12v3 mask) operates.
  A block whose mask names more than the limit operates those within it
  and is answered with TOO_MANY_OBJS.
- **A file status per g70v5 block**: the outstation answers a WRITE of
  several file blocks with their g70v6 statuses over as many fragments as
  `server.WithMaxFragment` needs.
- **The master's handler sets its pace**: the `client.Handler` runs on a
  goroutine of its own. While it is 64 fragments or 4 MiB behind (each
  fragment counted as at least 48 octets per decoded object and per
  decoded header), unsolicited
  responses are neither processed nor confirmed, so that the outstation
  repeats them, and every automatic task waits (time synchronization,
  restart handling, session key changes, polls); the application's own
  requests go on. The queue can go beyond the bound by one unsolicited
  fragment and one automatic response that began below it. An outstation
  that keeps NEED_TIME set is synchronized at most once per response
  timeout.
- **Directory listings up to 16 MiB**: `client.ListDirectory` counts the
  octets of the listing and 48 octets for each decoded entry, refuses a
  longer listing with `dnp3.ErrProtocol` and aborts the transfer.
- **File reads stop at the announced size**: when the answer to OPEN_FILE
  gives the file's size, `client.ReadFile` refuses data beyond it with
  `dnp3.ErrProtocol` and aborts the transfer. A size of 0 or 0xFFFFFFFF
  does not limit it.
- **Responses up to 16 MiB**: the client collects at most
  `client.WithMaxResponse` octets of one response, all its fragments
  counted, each fragment as at least 48 octets per decoded object and 48
  per decoded object header, and abandons a longer one with
  `dnp3.ErrProtocol` (since v1.14.0; the count per object since v1.15.0,
  per header since v1.28.0). A single densely packed fragment can exceed a
  small limit: 2048 octets of packed binary inputs (g1v1) count some
  780 000. An application that reads more in one request raises the limit,
  or `WithMaxResponse(math.MaxInt)` removes it.
- **Associations and their places**: the outstation keeps an
  association, with its event buffers, for every master link address it
  has heard; `CloseConnections` and a lost connection keep it.
  `server.WithMaxAssociations` (since v1.14.0) counts them: by default the
  number of `WithMasters`, else 16. Since v1.25.0 an association that a
  master's frame made gives its place to a new master once every place is
  taken (or, to a new master of its own source, once that source holds its
  share) and it has had no live connection for `WithAssociationIdleAge`,
  and its buffered events are dropped (counted, and reported as
  `EventAssociationReclaimed`); while none may, a frame of another master
  address is dropped. Since v1.26.0 an association in the application's
  code (a `Handler` or `FileServer` method, a `File`'s `Read`, `Write` or
  `Close`, a decision hook), abandoned or not, or with an open file (until
  the master closes it or `WithFileTimeout`, 5 min by default), counts as
  live and keeps its place: code that hangs keeps its master's association, and can keep
  out new masters. A handler call that starts in the few microseconds
  between the reclaim's check and the association's end is not counted. Each source makes at most its share of them
  (`WithMaxAssociationsPerSource`). A master whose events must be kept
  however long it is away is named with `WithMasters`: those associations
  end only at `Close`. `WithMaxAssociations(65520)` removes the total
  limit, not the share.
- **Shares per source**: since v1.25.0 the connections and associations
  of one IPv4 address, or one IPv6 /64, are limited to a share of the
  total (an eighth by default), and so are the streams of `ServeConn`
  without an IP address, which are one source. A share bounds a source,
  not a host: a host with several IPv4 addresses, or IPv6 addresses in
  several /64 prefixes (a delegated /56 holds 256), holds a share in
  each, and by default 8 sources can hold every place. Masters behind
  one NAT address, or one NAT64 /64, share one share; an outstation that
  serves several masters from one address raises
  `WithMaxConnectionsPerSource` and
  `WithMaxAssociationsPerSource`, up to one below the total. No option
  lifts the share. Over UDP the source of a datagram is its sender
  address, which UDP does not authenticate: a sender that can forge it
  is charged to the source it names. Where that matters, serve the
  masters over TCP or TLS, or limit the senders (`WithMasterIPs`,
  `ServeUDPFixed`) and filter forged addresses in the network. A charge
  that followed a master to another source moves back only when the
  master's own source has room for it and for its FREEZE_AT_TIME
  schedules (`WithMaxScheduledFreezesPerAssociation`): schedules added
  meanwhile can keep it where it is, and it then gives its place once that
  source is idle, also while its master polls. Over UDP an association
  remembers the 16 other sources its master was heard from most recently,
  and its charge follows the most recent of them that has room in its
  share of the associations and of the FREEZE_AT_TIME schedules, or that
  is given room when its own association that may be idle first follows
  its master elsewhere; one such association per source is tried. A party
  with 16 sources that names the master from each after its polls, and
  leaves each of them without room in one of those shares when a place is
  needed, can keep the charge from following: the master's association
  then gives its place once its own source has been idle for the idle
  age, also while the master polls from another source. Name such masters
  with `WithMasters`, or serve them over TCP or TLS.
- **IPv6 link-local sources**: an IPv6 address is taken without its zone,
  so the link-local addresses (fe80::/64) of every interface are one
  source.
- **Close and application code that does not return**: `Close` of a
  client, server or `Group` waits for the goroutines that run application
  code (`Handler`, state handler, decision hooks, `Dialer`,
  `StreamOpener`, the `Close` of the application's listeners and streams,
  `tls.Config` callbacks, logger, metrics, `WithSecurityEvents`) for at
  most `WithCloseTimeout` (5 s by default, at most 1 min). One still in
  that code then is abandoned: `Close` returns without it, `Abandoned`
  counts it, `AbandonedRunning` until it ends, and it ends when the code
  returns. `Close` called from such code does not wait for its own
  goroutine, and counts it. The library knows its own goroutines only: a
  `Close` called on a goroutine that the application starts from such
  code and that code then waits for, the first `Close` or one while
  another is in progress, waits for that code, which waits for it, until
  `WithCloseTimeout`; the code's goroutine is then abandoned and both
  return. Call `Close` from that code itself, or do not wait for the
  goroutine that calls it.
- **Decision hooks are bounded**: `WithAuthorizer`, `SecureAuth.Classify`
  and the client's dual end point `allow` run on a goroutine of their own
  for at most `WithDecisionTimeout` (5 s by default, at most 1 min). A call
  that has not returned by then refuses its request or connection; until
  it returns, it keeps its place (a master's next requests are refused
  without calling the hook, the dual end point's decision place stays
  taken). The library cannot end the call.
- **Observation goroutines**: the logger and metrics of a client or
  server share one goroutine; `WithSecurityEvents` and the
  security-relevant metrics (`OnFramingError`, `OnDecodeError`,
  `OnLateResponse`) another. On each at most 1024 calls wait, one beyond
  is dropped and counted (`Observations`, the `Security` fields apart).
  Their relative order is not kept.
- **State changes wait for the `Handler`**: a client's `WithStateHandler`
  runs on the dispatcher with the measurements; a `Handler` that blocks
  holds them, and changes that follow each other while it does are
  delivered as one, the errors of the others not reported.
- **Writes without deadlines**: a stream that has no `SetWriteDeadline`
  (a serial port, an `io.ReadWriteCloser` of the application) whose
  `Write` has not returned within the channel's write timeout (10 s) is
  closed, ending the channel; the other writers on it do not wait longer.
  Since v1.26.0 a stream that has `SetWriteDeadline` and ignores it is
  closed the same way after twice the write timeout.
- **Frames for another address are dropped**: a master hears only frames
  sent to its own address (`client.WithAddresses`). An outstation whose
  unsolicited responses go to a configured destination address (some
  devices default it to 0) is not heard unless that is the master's
  address; the dropped frames are logged at debug level.
- **File commands are answered at once, one block per READ**: the client
  expects the answer to every file command in the immediate response, with
  one g70v5 block in a read: OPEN_FILE, READ, WRITE, CLOSE_FILE,
  DELETE_FILE, GET_FILE_INFO, AUTHENTICATE_FILE and ABORT_FILE. IEEE
  1815-2012 4.4.17.1.2, 4.4.17.1.3 and 5.3.4 let an outstation answer with
  a null response and report the g70v4 or g70v6 object later in an event
  or unsolicited response; the client then fails the transfer with
  `dnp3.ErrProtocol`. The references in the interop suite answer at once.
- **Associations are per master address**: a master that connects again
  while its old connection stands is rejected when the old connection
  answers a link status request (13.2.3.3); a broken old connection is
  replaced. The probe takes up to the link timeout (`Link.Timeout`, 2 s by
  default, with `Link.Retries`), during which the new connection waits:
  its requests are held, and answered once it is taken. A master on UDP
  counts as connected while it was heard (a request, a confirmation or the
  answer to the outstation's keep-alive) within the keep-alive interval
  and the link timeout of each attempt (`Link.KeepAlive`, 60 s by default
  and when disabled, plus `Link.Timeout` times `Link.Retries` + 1): a
  TCP or other stream connection with its address is closed meanwhile, and
  takes over only once the master is silent. A master that moves from UDP
  to TCP is taken after that time. On UDP the keep-alive interval runs
  from the last frame addressed to the outstation alone: broadcasts, whose
  source address anyone can give, do not postpone the keep-alive, so a
  master that polls less often than the interval is asked every interval
  and stays connected by its answers.
- **The master drops broadcast frames it receives**: clauses 4 to 6 define
  broadcast only for requests to outstations.
- **The link layer's primary role is minimal**: it resets the link with
  RESET_LINK_STATES before confirmed user data only, and never sends
  TEST_LINK_STATES (Table 9-6 allows both). Collision avoidance on shared
  serial media (9.2.10) is not implemented.
- **Keep-alive can be disabled** (`Link.KeepAlive` negative) for testing;
  13.2.3.3.1 does not allow it in service.
- **Event headers with a range or index qualifier**: the outstation selects
  events by all objects (0x06) or a count (0x07..0x09). A range or an index
  list in an event header does not select points: it is answered with all
  events of the group.
- **No periodic freeze of the outstation's own**: counters are frozen on
  request (IMMED_FREEZE, FREEZE_CLEAR, FREEZE_AT_TIME with an interval). An
  application that freezes on its own schedule updates its frozen counters
  with `Database.Update` or `Database.Batch`. A periodic FREEZE_AT_TIME
  interval below 100 ms is served as 100 ms.
- **File blocks are at most 65527 octets**: a block travels in a g70v5
  object, whose two-octet size also counts the handle and block number.
  Both ends cap the block size there, whatever the fragment size allows.
- **Files of 4 GiB or more**: the size of a file is four octets (g70v4,
  g70v7). `FSFileServer` refuses to open such a file (FILE_FATAL) and lists
  it with size 0xFFFFFFFF.
- **Output status follows the application**: a control does not change the
  binary or analog output status (g10, g40) by itself. The `Handler`
  updates the point with the value the output took, which reports its event
  (g11, g42) when the point has a class.
- **`Unsolicited.Retries` 0 means 3**: a negative value retries without
  end; there is no setting for no retries.
- **INITIALIZE_DATA reaches the `ApplicationHandler`**: the function is
  obsolete (IEEE 1815-2012 4.4.10); a handler answers it with
  `app.IINNoFuncCodeSupport`.
- **Frozen points are not checked against their running point**: a
  frozen counter or frozen analog input without the counter or analog
  input of the same index is never frozen.
- **Unsolicited reporting at startup** (`Unsolicited.Classes`) departs
  from the standard, which waits for ENABLE_UNSOLICITED; leave it empty
  for a compliant outstation.
- **DELAY_MEASURE** reports the time from the delivery of the request
  fragment.
- **Secure authentication**: a broadcast that SA discards does not set
  IIN1.0. AUTHENTICATE_REQ and AUTHENTICATE_REQ_NO_ACK sent to a broadcast
  address are discarded and counted, never answered.
- **Time stamps of the time synchronization are taken at the application
  layer.** The non-LAN procedure measures the round trip from when the
  DELAY_MEASURE request is handed to the link layer to when the reassembled
  response reaches the client; IEEE 1815-2012 10.3.3.1 takes the arrival of
  the first octet, so over a slow serial line the delay includes half of
  the response's transmission time (about 12 ms for a 23-octet response at
  9600 bit/s). The LAN procedure writes the time at which the link layer
  finished writing RECORD_CURRENT_TIME (10.3.3.2); the latency of the stack
  below that is not corrected (10.3.3.2 NOTE 3).
- **Receive fragments below 2048 octets are outside the standard.**
  `client.WithMaxFragment` accepts 249 to 2047 for testing and for peers
  known to send less; 4.3 Rule 3 requires a master to receive 2048.
- **Restart and class assignment NOTEs are left to the application.** After
  `ColdRestart` or `WarmRestart` the client does not hold requests back for
  the delay the outstation returns (4.4.9 NOTE): periodic polls and the
  application's requests go on. `AssignClass` is not followed by an event
  poll of the three classes (4.4.14 NOTE).
- **ENABLE_UNSOLICITED after a restart does not wait for the null
  unsolicited response.** 5.1.1.1.2 Rule 2 step 5 enables unsolicited
  reporting once the outstation's null unsolicited response has arrived;
  the client sends ENABLE_UNSOLICITED as the last step of its restart
  procedure whether or not that response was seen, so that a lost null
  response does not leave reporting off.
