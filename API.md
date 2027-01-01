# API Reference: otfabric/go-dnp3

The public API by package. The [Go reference](https://pkg.go.dev/github.com/otfabric/go-dnp3)
has every symbol with its documentation; this page is the map.

## Table of contents

- [Package `dnp3`](#package-dnp3)
- [Package `client`](#package-client)
- [Package `server`](#package-server)
- [Package `app`](#package-app)
- [Package `transport`](#package-transport)
- [Package `link`](#package-link)
- [Package `secauth`](#package-secauth)

## Package `dnp3`

What client and server share.

### Errors

| Symbol | Kind | Meaning |
|--------|------|---------|
| `ErrClosed` | sentinel | Operation on a closed client, server or association |
| `ErrNotConnected` | sentinel | Request on a client without a channel |
| `ErrConnectFailed` | sentinel | Dial, TLS handshake or stream opener failed |
| `ErrConnectionLost` | sentinel | The channel ended during a request |
| `ErrTimeout` | sentinel | No response, confirmation or link answer in time |
| `ErrOutcomeUnknown` | sentinel | A control was sent and got no response: it may have been executed; wraps the reason |
| `ErrProtocol` | sentinel | The peer violated the protocol |
| `ErrBusy` | sentinel | Already connected, or too many requests waiting |
| `ErrInvalidOption` | sentinel | An option or argument a client or server cannot use |
| `ErrAuthentication` | sentinel | Secure authentication failed |
| `ErrCallbackExited` | sentinel | Application code ended its goroutine (`runtime.Goexit`) instead of returning; wrapped with `ErrConnectionLost` when it closed a channel |
| `ErrRefused` | sentinel | A decision point refused: `server.WithAuthorizer`'s reasons, `client.WithAllowedFunctions` |
| `*IINError` | type | The outstation refused a request: `Function`, `IIN` |
| `IINErrorBits` | const | The IIN2 bits that make a response an `IINError` |
| `*CommandError` | type | A control was not executed: `GV`, `Index`, `Status` |
| `*FileError` | type | A file operation was refused: `Op`, `Status`, `Text` |
| `*AuthError` | type | An authentication error from the peer: `Code`, `User`, `Text`; matches `ErrAuthentication` |
| `ErrDecisionTimedOut` | sentinel | A decision made without the application's decision hook: it did not return within its bound, or was not called while a late call of it ran; the request or connection is refused |
| `*DecisionError` | type | Such a decision: `Hook`, `Timeout`, `NotCalled`; matches `ErrDecisionTimedOut` |

See [ERRORS.md](ERRORS.md).

### Decision hooks

| Symbol | Meaning |
|--------|---------|
| `DefaultDecisionTimeout` | 5 s: the bound of `server.WithAuthorizer`, `server.SecureAuth.Classify` and the client's `WithDualEndpoint` `allow` by default |
| `MaxDecisionTimeout` | 1 min: the longest bound `WithDecisionTimeout` takes |
| `DecisionStats` | `Running`, `Abandoned`, `AbandonedTotal`, `Late`, `NotCalled`: the calls of one decision hook |

### State

`State`: `StateDisconnected`, `StateConnecting`, `StateConnected`.

### Logger and Metrics

| Symbol | Meaning |
|--------|---------|
| `Logger` | `Debugf`, `Infof`, `Warnf`, `Errorf` |
| `FieldLogger` | `Logger` with key-value entries and `With` |
| `ContextLogger` | `Logger` with context-aware entries |
| `NopLogger()`, `NewStdLogger(*log.Logger)`, `NewSlogLogger(slog.Handler)`, `NewSlogFieldLogger(slog.Handler)` | Constructors |
| `Metrics` | Connections, frames, framing errors, fragments, decode errors |
| `NopMetrics` | Embed to implement only some callbacks |
| `RequestMetrics` | Client: `OnRequest`, `OnRequestDone`, `OnRetry` |
| `ClientMetrics` | Client: `OnTaskDropped`, `OnLateResponse` |
| `ServerMetrics` | Server: `OnHandled`, `OnEventsDiscarded`, `OnUnsolicited` |
| `Observations` | `Delivered`, `Dropped`, `Discarded`: the calls of the logger, metrics and security events made on a client's or server's observation goroutines, or not made; `SecurityDelivered`, `SecurityDropped`, `SecurityDiscarded`: those of them that report security-relevant facts, which wait apart: `WithSecurityEvents` (since v1.25.0), `Metrics.OnFramingError`, `Metrics.OnDecodeError` and `ClientMetrics.OnLateResponse` (since v1.26.0) |

See [OBSERVABILITY.md](OBSERVABILITY.md).

## Package `client`

The master for one outstation.

### Construction and lifecycle

| Symbol | Meaning |
|--------|---------|
| `New(addr, opts...)` | A client; not connected yet. The port defaults to 20000 |
| `Dial(ctx, addr, opts...)` | `New` and `Connect` |
| `(*Client).Connect(ctx)` | Open the channel and run the startup sequence; when the sequence fails, the channel is closed and the client is disconnected |
| `(*Client).WaitConnected(ctx)` | Wait until the client is connected and its startup sequence has ended, as after a `Connect` that returned nil; nil at once when it is. It connects nothing itself: it waits for a `Connect` in progress, the reconnects of `WithReconnect`, or the outstation's connection to the dual end point, which the client takes while idle, also after a `Connect` whose own dial failed (`dnp3.ErrConnectFailed`). A channel of `Connect`, or of the dual end point taken while idle, whose startup sequence fails is closed and does not end the wait; a reconnect of `WithReconnect` (the dual end point's connection taken by one included) whose startup sequence fails keeps its channel, as before v1.29.0, and the wait returns nil. `ctx.Err()` when ctx ends first, `dnp3.ErrClosed` once the client is closed. Since v1.29.0 |
| `(*Client).Close()` | Close, stop reconnecting and the tasks; closes the stream and the dual end point's listener on goroutines of their own; waits for the client's goroutines for at most `WithCloseTimeout`, not for the one it is called on |
| `(*Client).Abandoned()` | Goroutines `Close` returned without (still in application code at its deadline, its caller, a pending `Accept`); never decreases |
| `(*Client).AbandonedRunning()` | Those of them that have not ended yet |
| `(*Client).DecisionStats()` | The calls of the dual end point's `allow` (`dnp3.DecisionStats`) |
| `(*Client).Sync(ctx)` | Wait until the `Handler` and the state handler have returned from every response fragment and state change queued for them before the call: after `Connect`, the startup sequence's responses; after a request, its response. `dnp3.ErrClosed` once the client is closed; `dnp3.ErrBusy` from a handler, which would wait for itself |
| `(*Client).Observations()` | What became of the calls of the logger and metrics (`dnp3.Observations`); since v1.26.0 the `Security` fields count the framing errors, decode errors and late responses |
| `(*Client).State()`, `Addr()`, `Outstation()` | Accessors |
| `(*Client).SecurityStatistics()` | The master's security statistics, indexed by `secauth.Statistic` (session key changes, challenges answered, errors received, ...); all zero without secure authentication |

### Options

| Option | Default | Meaning |
|--------|---------|---------|
| `WithAddresses(local, remote)` | 1, 10 | Link addresses of master and outstation |
| `WithHandler(Handler)` | none | Receives the measurements of every response and unsolicited response |
| `WithStateHandler(func(State, error))` | none | Channel state changes; consecutive ones not yet taken coalesce to the latest |
| `WithCloseTimeout(d)` | `DefaultCloseTimeout`, 5 s | How long `Close` waits for goroutines in application code; one still there is abandoned and counted. At most `MaxCloseTimeout`, 1 min |
| `WithDecisionTimeout(d)` | `dnp3.DefaultDecisionTimeout`, 5 s | The bound of each call of the dual end point's `allow`; a call that has not returned by then refuses the connection and keeps its place until it returns. At most `dnp3.MaxDecisionTimeout`, 1 min |
| `WithLogger`, `WithMetrics` | silent | See [OBSERVABILITY.md](OBSERVABILITY.md) |
| `WithDialer(Dialer)` | `net.Dialer` with a 10 s timeout | TCP dialer of `Connect`, the reconnects and the dual end point's own dial (`DialContext(ctx, "tcp", addr)`, the address given to `New`); the TLS handshake that follows runs over its connection and is bounded to 10 s. A connection exactly when the error is nil: neither fails the dial, a connection with an error is closed; the error wraps `dnp3.ErrConnectFailed`. It must honour ctx (Connect's, or the reconnect attempt's), which also carries the 10 s dial timeout; nil keeps the default. `WithStream` openers do not use it |
| `WithStream(StreamOpener)` | TCP | Any byte stream: serial, UDP (`UDP(addr)`, `UDPFrom(local, remote)` from a fixed local port, or `UDPWithDialer(Dialer, addr)` with a caller's dialer, called with network `"udp"`), an outstation that connects (`Accept(net.Listener)`, listening only, with one Accept in progress that a later attempt takes over; the client does not close the listener), a pipe |
| `WithDualEndpoint(net.Listener, allow)` | off | The TCP dual end point (13.2.3.1.3): dial the outstation and take the connections it establishes on the listener, one at a time, the master's own first; `allow` validates the outstation's address, on a goroutine of its own per connection, at most 8 at once (calls may overlap), one at a time for one source (one IPv4 address, or one IPv6 /64 prefix), the last place kept for the outstation's own address (the IP address given to `New`, or that of the last connection the client dialled). Over TLS (`tls.NewListener`) a connection's handshake completes in its place, within 10 s, before it is offered. `Close` closes the listener and waits for the decisions in progress; excludes `WithStream` |
| `WithTLS(*tls.Config)` | off | TLS client configuration of every TCP connection the client dials: `Connect`, the reconnects and the dual end point's own dial. A clone is used; an empty `ServerName` becomes the host of the address given to `New`. The handshake runs over the `WithDialer` connection, bounded by 10 s and the attempt's context; a failed one fails the attempt with `dnp3.ErrConnectFailed`. An address without a port takes `DefaultTLSPort` (19999). Not applied to `WithStream` streams, nor to the connections the outstation establishes on the dual end point (give a `tls.NewListener` listener); nil connects without TLS |
| `WithReconnect(Reconnect)` | off | Reconnect with exponential backoff (`MinDelay`, `MaxDelay`); `Jitter` (0 to 1, default 0) draws each delay d from [(1-Jitter)·d, d] |
| `WithRetry(Retry)` | off | Retries of idempotent requests (`Attempts`, `Backoff`, `MaxBackoff`, and `Jitter`, 0 to 1, default 0, which draws each pause d from [(1-Jitter)·d, d]); each repeat is a new request with the next SEQ, and a time synchronization starts again with fresh times |
| `WithResponseTimeout(d)` | 5 s | Per response fragment; a repeated fragment or a challenge restarts it at most 3 times between two new fragments |
| `WithMaxFragment(n)` | 2048 | Largest fragment reassembled; below 2048 is outside 4.3 Rule 3 |
| `WithMaxResponse(n)` | 16 MiB (`DefaultMaxResponse`) | Octets collected of one response, all its fragments counted, each as the larger of its octets and 48 octets per decoded object and per decoded header (one dense fragment can exceed a small limit); at least 249. A response beyond it is abandoned with `dnp3.ErrProtocol` at the fragment that crosses the limit, which is not confirmed (Table 6-2); the `Result` holds the fragments before it. `math.MaxInt` puts no limit |
| `WithMaxRequestFragment(n)` | unlimited | Largest request sent, at least 249 (4.3 Rule 4); a larger one fails with `ErrInvalidOption`; a critical request that fits only without the aggressive mode objects is sent challenged; `WriteFile` sizes blocks to fit |
| `WithLink(Link)` | unconfirmed | `Confirmed` (serial only: 13.2.1.1 forbids it over IP), `Timeout` (2 s), `Retries`, `KeepAlive` (60 s, any positive duration; negative disables it, for testing only); time synchronization messages always unconfirmed (10.3.4.1) |
| `WithStartup(Startup)` | `Integrity` | `DisableUnsolicited`, `Integrity`, `EnableUnsolicited` on each connect; `EnableUnsolicited` also sets the other two (5.1.1.2 Rule 1); `Startup{}` runs nothing; `EnableUnsolicited` is sent again after an outstation restart |
| `WithTimeSync(TimeSync)` | LAN over a `net.Conn`, non-LAN otherwise, with a fallback to non-LAN | What NEED_TIME triggers: `TimeSyncLAN`, `TimeSyncNonLAN`, `TimeSyncClearNeedTime` (WRITE g80v1 index 4), `TimeSyncNone` (nothing) |
| `WithAutoClearRestart(bool)` | on | Clear DEVICE_RESTART when reported |
| `WithAutoIntegrity(bool)` | on | Integrity poll on restart (restart procedure), overflow, and a same-SEQ new unsolicited response |
| `WithAutoEventPoll(bool)` | off | Poll the classes the IIN reports events for; after a poll that brought none while they are still reported, the next waits a response timeout |
| `WithSolicitedConfirm(bool)` | on | Confirm solicited responses that ask for it. Off is for tests and diagnostics only: the outstation keeps the events it sent, and a multi-fragment response stalls after its first fragment |
| `WithUnsolicitedConfirm(bool)` | on | Confirm unsolicited responses that ask for it. Off is for tests and diagnostics only: the outstation repeats them; a repeat reaches the `Handler` once |
| `WithPoll(Poll)` | none | A periodic READ (`Interval`, `Headers`); repeatable. Of `app.ClassHeaders(1, 2, 3, 0)` it is an integrity poll: one queued for a restart or an overflow is skipped once it completed |
| `WithQueueLimit(n)` | 64 | Requests that may wait for their turn |
| `WithSecureAuthentication(secauth.User)` | off | Secure Authentication: session key change with an update key (on connect, at the interval, after the key change count, after an outstation restart, and again soon after an authentication failure, at most 3 times until a change succeeds; while there are no keys a backoff from 1 s, at most 3 retries, then the interval), challenge replies, the key status authenticated with the last monitoring key |
| `WithKeyChangeInterval(d)` | 15 min | How often the session keys are changed; 0 turns the interval off, leaving the count |
| `WithKeyChangeCount(n)` | 1000 (`DefaultKeyChangeCount`) | The session keys are also changed after n authentication messages sent or received, and the change is tried again until one succeeds; 1..`MaxKeyChangeCount` (2^31) |
| `WithChallengeMACs(algs...)` | all but HMAC-SHA-1/4, and over TCP/UDP the 8-octet truncations | The MAC algorithms an outstation's challenge may ask for; the reply and the aggressive mode requests use the challenge's algorithm. The MACs of a key status and of a key change confirmation are accepted by the same rule, or with the algorithm of `secauth.User` |
| `WithAggressiveMode(fcs...)` | off | Send these function codes (`secauth.DefaultCritical` when none) in aggressive mode, once a challenge was answered since the last key change; a refused request makes the next one challenged, error 4 turns it off for the connection; `New` refuses it without `WithSecureAuthentication` |
| `WithAllowedFunctions(fcs...)` | all | A decision point for what the application sends: a request of another function code, an automatic one included, is refused with `dnp3.ErrRefused` before anything is sent, a procedure (select-before-operate, time synchronization) before its first request; confirmations and AUTHENTICATE_REQ are always sent; empty means unrestricted |

Constants: `DefaultPort` (20000), the port `Dial` uses when the address has none;
`DefaultTLSPort` (19999), the port with `WithTLS`;
`DefaultKeyChangeCount` (1000) and `MaxKeyChangeCount` (2^31), the default and
the largest session key change count; `DefaultMaxResponse` (16 MiB), the limit
of `WithMaxResponse`.

Application code the client calls that does not return normally is logged
with its stack (`callback did not return normally`, see
[OBSERVABILITY.md](OBSERVABILITY.md)), and the client goes on: a metrics
callback or the logger as if it had returned; a `Dialer`, `StreamOpener`,
the listener of `Accept` or `WithDualEndpoint`, or a `tls.Config` callback
as an attempt to connect that failed (`dnp3.ErrConnectFailed`); `allow` as
a connection refused; the `io.Writer` of `ReadFile` or the `io.Reader` of
`WriteFile` as a transfer that failed, which is aborted.

### Requests

Every request takes a `context.Context` and returns a `*Result` (its fields
`Fragments` and `IIN`, the IIN of all fragments; `Measurements()`,
`Headers()`) where there is one.

| Method | Function codes |
|--------|----------------|
| `Read(ctx, headers...)` | READ |
| `IntegrityPoll(ctx)` | READ class 1, 2, 3, 0 |
| `EventPoll(ctx, classes...)` | READ class 1..3 |
| `Operate(ctx, mode, cmds...)` | SELECT + OPERATE, DIRECT_OPERATE, DIRECT_OPERATE_NR; returns the statuses |
| `WriteTime(ctx, t)` | WRITE g50v1 |
| `SyncTime(ctx, procedure)` | RECORD_CURRENT_TIME + WRITE g50v3, or DELAY_MEASURE + WRITE g50v1 |
| `DelayMeasure(ctx)` | DELAY_MEASURE |
| `ColdRestart(ctx)`, `WarmRestart(ctx)` | COLD_RESTART, WARM_RESTART; return the delay |
| `ActivateConfig(ctx, headers...)` | ACTIVATE_CONFIG with file specifications (g70v8) or octet strings (g110); returns the `app.ActivateConfigStatus` of each g91v1 object of the response, `ErrProtocol` without one; never retried |
| `EnableUnsolicited(ctx, classes...)`, `DisableUnsolicited` | ENABLE_UNSOLICITED, DISABLE_UNSOLICITED |
| `AssignClass(ctx, class, headers...)` | ASSIGN_CLASS |
| `Freeze(ctx, clear, noAck, headers...)` | IMMED_FREEZE, FREEZE_CLEAR and their `_NR` forms |
| `FreezeAtTime(ctx, at, interval, headers...)` | FREEZE_AT_TIME; an interval below 0 or of 2^32 ms or more is an `ErrInvalidOption` |
| `ClearRestart(ctx)` | WRITE g80v1 index 7 |
| `ClearNeedTime(ctx)` | WRITE g80v1 index 4 |
| `ReadAttributes(ctx, variation)`, `WriteAttribute(ctx, variation, a)` | READ / WRITE g0, set 0 |
| `ReadAttributeSet(ctx, set, variation)`, `WriteAttributeSet(ctx, set, variation, a)` | The same for another set |
| `Write(ctx, headers...)` | WRITE |
| `Request(ctx, fc, headers...)` | Any function code |
| `ReadFile`, `WriteFile`, `ListDirectory`, `FileInfo`, `DeleteFile`, `AuthenticateFile` | The file functions (group 70); `ReadFile`, `WriteFile`, `ListDirectory` and `DeleteFile` take `FileOptions` (`MaxBlockSize`, `AuthKey`, `Permissions`, `Append`, `Created`); a directory listing longer than 16 MiB (each decoded entry counted with 48 octets) is refused with `dnp3.ErrProtocol`; `ReadFile` refuses data beyond the size announced in the OPEN_FILE answer with `dnp3.ErrProtocol` (a size of 0 or 0xFFFFFFFF does not limit it) |
| `Broadcast(ctx, dest, fc, headers...)` | A request to a broadcast address (`link.BroadcastNoConfirm` 0xFFFD, `BroadcastConfirm` 0xFFFE, `BroadcastOptionalConfirm` 0xFFFF); no answer, IIN1.0 in the next response |

Commands: `Command{Index, Value, GV}`, built with `CROB(index, op, on, off)`
and `SetPoint(index, value)`; `CommandMode`: `SelectBeforeOperate`,
`DirectOperate`, `DirectOperateNoAck`.

### Measurements

`Handler` (`HandleMeasurements(ResponseInfo, []Measurement)`) and
`HandlerFunc`; `Measurement{GV, Index, Value, Event}`; `ResponseInfo{Unsolicited,
IIN, Seq, FIR, FIN, Missed}`; `Measurements(*app.Fragment)` extracts them from any
fragment. A measurement is indexed point data; its `Value` is one of
`app.Binary`, `DoubleBitBinary`, `BinaryCommandEvent`, `Counter`, `Analog`,
`AnalogDeadband`, `AnalogCommandEvent`, `AbsoluteTime` (g50v4), `BCD`
(g101), `UnsignedInteger` (g102), `OctetString` or `SecurityStatistic`.
[OBJECTS.md](OBJECTS.md) lists the objects.

A `Handler` that also implements `FragmentHandler`
(`HandleFragment(ResponseInfo, *app.Fragment)`) gets every response fragment
whole, before its measurements: null responses (their IIN) and objects that
are not point data, such as virtual terminal event data (g113), too. The
fragment is shared: read it, do not change or keep it.

The handler runs on a goroutine of its own, in order. While it is 64
fragments behind, unsolicited responses are neither processed nor
confirmed (the outstation repeats them) and the automatic polls wait; a
handler that does not return normally is logged with its stack, and the
fragment is lost. While it is 64 fragments behind, the responses to the
application's own requests are not handed to it (their `Result` has them):
the next fragment counts them in `ResponseInfo.Missed`. It may call
`Close`, which does not wait for its own goroutine.

## Package `server`

The outstation.

### Server

| Symbol | Meaning |
|--------|---------|
| `New(opts...)` | An outstation |
| `(*Server).ListenAndServe(addr)` | TCP (with `WithTLS`, TLS) on addr; when empty `:20000`, or `:19999` with TLS |
| `(*Server).ListenAddr()`, `(*Group).ListenAddr()` | The address `ListenAndServe` listens on (the port chosen for port 0), from when it listens until it returns; the first one's when several run; nil when none does. Listeners given to `Serve` are left out. Since v1.29.0 |
| `(*Server).Serve(net.Listener)` | Accept on any listener; an Accept that returns neither a connection nor an error, or a connection whose `RemoteAddr` does not return normally, is an Accept error (the same for `Group.Serve` and `ServeByMasterIP`) |
| `(*Server).ServeConn(io.ReadWriteCloser, net.Addr)` | Serve one stream: serial, a pipe. Since v1.25.0 it counts against `WithMaxConnections` and the share of its source; beyond either the stream is closed and the error matches `dnp3.ErrRefused` |
| `(*Server).ServeUDP(net.PacketConn)` | DNP3 over UDP; answers the address that sent last |
| `(*Server).ServeUDPTo(net.PacketConn, net.Addr)` | The same, with the master's address known from the start |
| `(*Server).ServeUDPFixed(net.PacketConn, net.Addr)` | DNP3 over UDP answering one fixed master port (Table 13-1 case 1); datagrams from other IP addresses are ignored |
| `ServeByMasterIP(net.Listener, routes...)` | Multiple masters, method 1 (13.2.3.5.1): each connection goes to the first `Route{Masters, Server or Group}` whose prefix holds the master's IP address; others are closed |
| `NewGroup(servers...)` | Several outstations, each a `Server` at its own address, on the same connections (multi-drop); `(*Group).ListenAndServe`, `ListenAddr`, `Serve`, `ServeConn`, `ServeUDP`, `Servers`, `Close` |
| `(*Server).DialAndServe(ctx, addr, Redial)` | The dual end point: connect to the master (with the dialer of `WithDialer`), serve, reconnect (`Redial{MinDelay, MaxDelay, Jitter}`, 1 s, 1 min and 0; `Jitter`, 0 to 1, draws each delay d from [(1-Jitter)·d, d], outside it `dnp3.ErrInvalidOption`); `ctx.Err()` when ctx ends, `nil` after `Close`. It does not connect while a master has been heard on a stream connection of the server (since v1.28.0; before, any open stream counted) |
| `(*Server).Address()` | The outstation's link address |
| `(*Server).Database()` | The points |
| `(*Server).SetIndications(bits, on)` | LOCAL_CONTROL, DEVICE_TROUBLE, CONFIG_CORRUPT |
| `(*Server).Restart()` | Behave as after a restart |
| `(*Server).Now()` | The outstation's clock, set by time synchronization |
| `(*Server).CloseConnections()` | Drop the connections, keep serving |
| `(*Server).SetUser(User)` | Add or replace a secure authentication user: `User{Number, Role, UpdateKey}` (number 1..65 535, a role of Table 7-12, an update key of 16 or 32 octets, copied; a reserved or private role, number 0 or another key length: `dnp3.ErrInvalidOption`). A replaced user's session keys are invalid from the return (key status NOT_INIT). Reported as `EventUserSet`. See [SECURITY.md](SECURITY.md#user-roles) |
| `(*Server).RemoveUser(number)` | Remove a user, `SecureAuth.User` included, and report whether there was one; its keys are invalid from the return (key status AUTH_FAIL). Reported as `EventUserRemoved` |
| `(*Server).Close()` | Stop everything, the TLS handshakes in progress too; closes the listeners and the streams of `ServeConn` on goroutines of their own; waits for the goroutines for at most `WithCloseTimeout`, not for the one it is called on |
| `(*Server).Abandoned()` | Goroutines `Close` returned without (still in application code at its deadline, its caller); never decreases |
| `(*Server).AbandonedRunning()` | Those of them that have not ended yet |
| `(*Server).DecisionStats()` | The calls of `WithAuthorizer` and `SecureAuth.Classify` (`ServerDecisionStats`: `Authorizer`, `Classify`) |
| `(*Group).Abandoned()`, `(*Group).AbandonedRunning()` | The same for the group's accepted connections (TLS handshakes, serving); its servers count their own |
| `(*Server).Observations()` | What became of the calls of the logger, metrics and `WithSecurityEvents` (`dnp3.Observations`) |
| `(*Server).LimitStats()`, `(*Group).LimitStats()` | What the limits refused and the associations that gave their place, since `New` (`LimitStats`: `ConnectionsRefused`, `ConnectionsRefusedPerSource`, `AssociationsRefused`, `AssociationsRefusedPerSource`, `AssociationsReclaimed`, `EventsDropped`); a group counts its connections, its servers their associations. Since v1.25.0 |

### Options

| Option | Default | Meaning |
|--------|---------|---------|
| `WithAddress(a)` | 10 | Outstation link address |
| `WithMasters(addrs...)` | any | Masters answered; their associations exist from the start |
| `WithSelfAddress(bool)` | off | Accept the self address 0xFFFC |
| `WithMasterIPs(prefixes...)` | any | Masters by IP address: other TCP connections are closed at accept, other UDP datagrams ignored |
| `WithHandler(Handler)` | `NopHandler` | Controls, and the optional handler interfaces |
| `WithLogger`, `WithMetrics` | silent | See [OBSERVABILITY.md](OBSERVABILITY.md) |
| `WithTLS(*tls.Config)` | off | TLS for `ListenAndServe`, and the TLS client configuration of `DialAndServe` |
| `WithDialer(Dialer)` | `net.Dialer` with a 10 s timeout | TCP dialer of `DialAndServe` (`DialContext(ctx, "tcp", addr)`; ctx carries the 10 s dial timeout and the cancel of `DialAndServe`'s context and `Close`, and a custom dialer must honour it); with `WithTLS` the handshake runs over its connection. A connection exactly when the error is nil: neither fails the attempt, a connection with an error is closed; failed attempts are logged wrapping `dnp3.ErrConnectFailed`. nil keeps the default. `server.Dialer` has the shape of `client.Dialer` |
| `WithCloseTimeout(d)` | `DefaultCloseTimeout`, 5 s | How long `Close` waits for goroutines in application code (associations, the observation goroutine); one still there is abandoned and counted. At most `MaxCloseTimeout`, 1 min |
| `WithDecisionTimeout(d)` | `dnp3.DefaultDecisionTimeout`, 5 s | The bound of each call of `WithAuthorizer` and `SecureAuth.Classify`; a call that has not returned by then refuses the request (`dnp3.ErrDecisionTimedOut`), and the master's next requests until it returns. At most `dnp3.MaxDecisionTimeout`, 1 min |
| `WithMaxConnections(n)` | 16 | Concurrent connections, counted from accept (during a TLS handshake too), and since v1.25.0 the streams of `ServeConn`; a connection beyond the limit is closed |
| `WithMaxConnectionsPerSource(n)` | an eighth of `WithMaxConnections`, at least 1 (2) | The connections one source holds at once: an IPv4 address, an IPv6 /64, or one source for every stream without an IP address. Beyond it a connection is closed at accept, before its TLS handshake, whatever its master, TLS session or secure authentication. n below `WithMaxConnections` (1 when that is 1). Since v1.25.0 |
| `WithMaxAssociations(n)` | the number of `WithMasters`, else 16 | Associations, one per master link address, each with its event buffers; a frame of another master address beyond them is dropped, logged at debug level and reported to `OnDecodeError`. Since v1.25.0 an association a master's frame made gives its place to a new master once every place is taken (or, to a new master of its own source, once that source holds its share) and it has had no live connection of its source for `WithAssociationIdleAge`, least recently live first; its buffered events are dropped and counted. The associations of `WithMasters` end only at `Close`. `New` refuses n below the number of `WithMasters`; `WithMaxAssociations(65520)` puts no limit on them in all, not on the share of a source |
| `WithMaxAssociationsPerSource(n)` | an eighth of `WithMaxAssociations`, at least 1 (2) | The associations a source's frames make (the connection's source, or the datagram's over UDP); beyond it a new master's frame is dropped. Not the associations of `WithMasters`. n below `WithMaxAssociations` (1 when that is 1); with `WithMasters`, where no frame makes an association, any positive n. Since v1.25.0 |
| `WithAssociationIdleAge(d)` | 1 min, or twice `Link.KeepAlive` when longer (2 min) | How long an association a master's frame made has had no live connection before it may give its place. At least `MinAssociationIdleAge` (1 s), at most `MaxAssociationIdleAge` (24 h); no value turns the reclaim off. Since v1.25.0 |
| `WithMaxScheduledFreezesPerAssociation(n)` | 2 | The FREEZE_AT_TIME schedules one association, and one source, holds of `MaxScheduledFreezes`; beyond it a request is refused (IIN2.2). 1..15. Since v1.25.0 |
| `WithMaxFragment(tx, rx)` | 2048, 2048 | Largest response sent, request reassembled |
| `WithConfirmTimeout(d)` | 5 s | Wait for an application confirmation |
| `WithSelectTimeout(d)` | 10 s | A SELECT's validity |
| `WithMaxControls(n)` | 16 | Controls per request, each point of a pattern control block counted; more get TOO_MANY_OBJS |
| `WithUnsolicited(Unsolicited)` | disabled | `Enabled`, `Classes`, `HoldTime`, `HoldCount`, `Retries`, `RetryDelay` |
| `WithLink(Link)` | unconfirmed | As for the client. A TCP connection on which no master sends a frame within `KeepAlive` and `Timeout` is closed |
| `WithEventLimits(map[PointType]int)` | 100 each | Events buffered per type and master |
| `WithTimeSync(interval)` | never | NEED_TIME at start and after the interval |
| `WithDeadbandIntegerOnly(bool)` | off | Analog input deadbands (g34) in variations 1 and 2 only; a READ of g34v3 gets IIN2.1 |
| `WithAttributes(map[uint8]app.Attribute)` | none | Device attributes of set 0 |
| `WithAttributeSet(set, attrs, writable...)` | none | Device attributes of another set; the writable variations take a value of the same type. An index-prefixed g0 WRITE writes each object to the set named by its own index |
| `WithFileServer(FileServer)` | none | File transfer |
| `WithFileTimeout(d, class)` | 5 min, class 1 | An open file no request names for `d` is closed and reported with a g70v6 HANDLE_EXPIRED event in `class` |
| `WithAuthorizer(Authorizer)` | none | A supplemental decision point asked before every request of a served function code is carried out, by the handlers or by the outstation itself (READ, WRITE, freezes, class assignment, unsolicited control, delay measurement, files): `func(ctx, Request) error`, nil allows. `Request` describes it: `Function`, `Headers` (a copy), `Seq`, `Broadcast`, `Master` (claimed), `Remote` (an address), `TLS` (verified when `VerifiedChains` is set), `Authenticated` and `User` (verified by secure authentication), `HasRole` and `Role` (the user's role, already checked), `Outstation` (the outstation's address), `Connection`, `Number`. Refusals, exemptions, the events that end a pending decision (`Close`, the end of the request's connection: `ErrDecisionEnded`) and what a decision grants are in its doc comment and [SECURITY.md](SECURITY.md#decision-points) |
| `WithSecurityEvents(func(SecurityEvent))` | none | Typed security facts (`SecurityEventKind`): connections refused, opened and closed, failed TLS handshakes, refused master addresses, secure authentication results, key changes, role decisions, users set and removed, decisions, callbacks that ended their goroutine, associations that gave their place (since v1.25.0); keyed by `Connection`, `Master`, `Request`, `User`. Delivered on a goroutine of their own (since v1.25.0); refusals of one reason are counted into the one that waits (`Count`). See [OBSERVABILITY.md](OBSERVABILITY.md#security-events) |
| `WithSecureAuthentication(SecureAuth)` | off | Challenge critical requests, accept aggressive mode, keep the security statistics: `User` (a user without a role; its `MAC` is the algorithm of every challenge; may be left without keys when `Users` is set), `Users` (users with a role, `[]User`), `RequireRole` (refuse the users without a role), `Classify` (`PermissionClassifier`: the permissions of Table 7-12 a request needs beyond what the outstation requires; unclassified requests are refused for every role but SINGLEUSER), `Critical` (default `DefaultCritical`, the same as `secauth.DefaultCritical`; always completed with `secauth.MandatoryCritical`), `ReplyTimeout` (default `DefaultReplyTimeout`, 2 s), `StatisticsClass` (default 1), `StatisticsThreshold` (all statistics; unset: the defaults of Table 7-6), `Thresholds` (per statistic, 1..65 535), `NoAggressiveMode`, `ExpectedKeyChangeInterval` (default 30 min, negative: off), `ExpectedKeyChangeCount` (default 2000), `MaxKeyStatusRequests` (default 5, 2..255) |

Constants: `DefaultPort` (20000), `DefaultTLSPort` (19999), `DefaultEventLimit` (100),
`DefaultFileTimeout` (5 min), `DefaultReplyTimeout` (2 s), `DefaultExpectedKeyChangeInterval` (30 min),
`DefaultExpectedKeyChangeCount` (2000), `DefaultMaxKeyStatusRequests` (5), `MaxScheduledFreezes` (16: the FREEZE_AT_TIME
requests the server keeps waiting at once, counted across all associations,
each association and source holding a share, `WithMaxScheduledFreezesPerAssociation`;
a periodic one keeps its place until `Close` or until its association gives its place, and an interval below 100 ms
is served as 100 ms); `MinAssociationIdleAge` (1 s) and `MaxAssociationIdleAge` (24 h), the shortest and longest `WithAssociationIdleAge`; `MaxConcurrentBatches` (32: the `Database.Batch` functions that run at once on one database), `MaxBatchUpdates` (16384: the updates one `Batch` stages); the variable `DefaultCritical`. Errors of `Database.Batch`: `ErrBatchBusy`, `ErrBatchFull`, `ErrBatchConflict`, `ErrBatchInvalidated`. `Class` is an event class
(1..3) as `PointConfig`, `Unsolicited` and `SecureAuth` take it.

### Database

| Symbol | Meaning |
|--------|---------|
| `PointType` | `BinaryInput`, `DoubleBitInput`, `BinaryOutput`, `Counter`, `FrozenCounter`, `AnalogInput`, `FrozenAnalogInput`, `AnalogOutput`, `OctetString`, `TimeAndInterval` (g50v4, no class); and, kept by the outstation and refused by `Add`, `SecurityStatistic` (per master, with secure authentication), `BinaryOutputCommand`, `AnalogOutputCommand` (command events) |
| `PointConfig` | `Class`, `StaticVariation`, `EventVariation`, `Deadband` (a finite number ≥ 0), `ExcludeFromClass0`; for outputs `CommandEventClass`, `CommandEventVariation` (g13v2, g43v3) |
| `(*Database).Add`, `Remove`, `Get`, `Len` | Points |
| `(*Database).Update(t, index, value, mode)` | `EventMode`: `EventOnChange`, `EventForce`, `EventSuppress` |
| `(*Database).Batch(func(*Batch) error)` | Updates whose events are reported together. The function runs without the database locked and stages them with `Batch.Update`; they are applied at one commit when it returns nil, or not at all. The commit is refused with `ErrBatchInvalidated` (a point removed or replaced meanwhile) or `ErrBatchConflict` (a point another commit updated meanwhile); the function is never called again. At most `MaxConcurrentBatches` functions run at once (`ErrBatchBusy` beyond) and a Batch stages at most `MaxBatchUpdates` updates (`ErrBatchFull`). A function that returns an error, panics or ends its goroutine applies nothing; a panic is logged and counts as an error, which `Batch` returns |
| `(*Database).BatchStats()` | `BatchStats`: `Committed`, `Failed`, `Refused`, `Overflowed`, `Conflicted`, `Invalidated` |
| `AddBinaryInput` ... `AddOctetString`, `UpdateBinaryInput` ... `UpdateOctetString` | Typed forms |

### Handlers

| Interface | Called for |
|-----------|-----------|
| `Handler` | `Select(ctx, Command)`, `Operate(ctx, Command, OperateType)` return the status |
| `RestartHandler` | COLD_RESTART, WARM_RESTART |
| `TimeHandler` | Every time synchronization |
| `ApplicationHandler` | INITIALIZE_DATA, the application functions, SAVE_CONFIG, ACTIVATE_CONFIG; returns IIN2 bits only |
| `ActivateConfigHandler` | ACTIVATE_CONFIG, instead of `ApplicationHandler`: `ActivateConfig(ctx, headers)` returns an `app.ActivateConfigStatus` and IIN2 bits; without an error bit the response carries the status in one g91v1 object, qualifier 0x07 |
| `WriteHandler` | WRITE of device attributes of set 0 and octet strings; an octet string is stored only when `WriteOctetString` accepts it |
| `AttributeSetWriteHandler` | WRITE of a writable attribute of a `WithAttributeSet` set, before it is stored |

`RefusalError{IIN, Err}` selects the IIN2 bits of a refusal by the authorizer.

`NopHandler`, `HandlerFunc`; `Command{GV, Index, Value, Master}`;
`OperateType`: `SelectBeforeOperate`, `DirectOperate`, `DirectOperateNoAck`.

A handler, `FileServer` or `File` that does not return normally is logged
with its stack, and the request goes unanswered, as one lost on the line
would; the association goes on. Since v1.28.0 a `FileServer.Open`, or a
`File`'s `Size`, `Read` or `Write`, that does not return normally fails
the file operation in hand with FILE_FATAL instead: the open is refused,
or the file closed, and its handle released. So does one that calls `runtime.Goexit`:
the association goes on on a new goroutine (`EventCallbackExited`). The other application code the server calls (metrics,
the logger, a stream, a listener, a `Dialer`, a `tls.Config` callback, the
function of `Database.Batch`) is logged alike, and the server goes on as
after an error of it.

### File server

`FileServer` (`Open`, `Delete`, `Info`), `FileAuthenticator`, `File`
(`io.Reader`, `io.Writer`, `Size`, `Close(abort)`), `FileRequest`, and
`FSFileServer{FS}`: a read-only server over any `fs.FS` that also lists
directories. It follows symbolic links when its `fs.FS` does (`os.DirFS`
does, also out of its directory); the `FS` method of an `os.Root` from
`os.OpenRoot` does not. A `File` returned with a refused OPEN_FILE is
closed; DELETE_FILE and OPEN_FILE of the same file (names compared
cleaned) in different associations exclude each other (FILE_LOCKED). A
`File.Close` that does not return normally is logged as `File.Close`, and
CLOSE_FILE is answered FATAL (CANNOT_ABORT for an abort) without text.

## Package `app`

| Symbol | Meaning |
|--------|---------|
| `Fragment{Control, Function, IIN, Headers}` | `Encode`, `AppendEncode`, `HeaderLen`, `String`; `Decode(b)`; `AppendObjectValue(b, gv, v)` encodes one object without header, as a free-format object carries it; a response refuses qualifier 0x06, group 60, request-only variations (Table 4-8) and a header whose objects carry no value (`ErrInvalidValue`) |
| `Header{GV, Qualifier, Start, Stop, Count, Objects}` | `EncodedLen`, `String` |
| `Object{Index, Value}`, `Value` | The closed set of value types |
| `GroupVariation`, `GV(g, v)`, `G1V0` ... `G122V2`, `OctetStringGV(g, n)` (variation 0 for n outside 1..255) | `Group`, `Variation`, `Name`, `Known`, `IsEvent`, `Size`; [OBJECTS.md](OBJECTS.md) lists them all |
| `FunctionCode`, `Func*` | `String`, `Defined`, `IsResponse`, `NoAck` |
| `IIN`, `IIN*` | `Has`, `IIN1`, `IIN2`, `String`; `IINBit` |
| `Control{FIR, FIN, CON, UNS, Seq}`, `SingleControl`, `ParseControl`, `NextSeq` | The application control octet (`Byte`, `String`) |
| `Qualifier`, `Qual*`, `RangeQualifier`, `CountQualifier`, `IndexQualifier` | Qualifier codes (`IsRange`, `IsCount`, `IsIndexed`, `IsFreeFormat`, `Prefix`, `Range`, `Valid`); `IndexQualifier` picks 0x17 or 0x28 while the count and indexes fit, else 0x29, 0x37, 0x38 or 0x39 (Table 4-7, 4.2.2.7.3.4) |
| `AllObjects`, `ClassHeaders`, `IndexRange`, `IndexList`, `CountOf`, `Ranged`, `Indexed`, `Counted`, `FreeFormat` | Header constructors |
| `Timestamp`, `TimestampOf`, `Now`, `MaxTimestamp` | DNP3 time (`Time`, `String`) |
| Point values | `Binary`, `DoubleBitBinary`, `BinaryCommandEvent`, `CROB`, `Counter`, `Analog`, `AnalogDeadband`, `AnalogOutput`, `AnalogCommandEvent`, `AbsoluteTime`, `CTO`, `TimeDelay`, `OctetString`, `BCD` (`Value`, `Negative`), `UnsignedInteger`, `DataSetCharacteristics` (g86v2, `Flags DataSetFlags`), `BufferFillStatus` (g81v1, `Fill`, `Overflow`, `Buffer`), `SecurityStatistic`, `Raw` |
| Enumerations | `Flags`, `DoubleBit`, `CommandStatus`, `OpType`, `TripClose`, `IntervalUnit`, `DataSetFlags` (`DataSetReadable` ... `DataSetMasterDefined`) |
| Attributes | `Attribute`, `AttrType`, `Attr*` variations, `StringAttribute`, `UintAttribute`, `IntAttribute`, `FloatAttribute`, `TimeAttribute`, `ListAttribute`, `AttributeListEntry`; read with `Text`, `Uint`, `Int`, `Float`, `List` |
| Activation status (g91v1) | `ActivateConfigStatus{Delay, Results}`, `ActivateConfigResult{Code, Text}`; `ParseActivateConfigStatus(data)` reads the data of the `Raw` that `Decode` returns for g91v1, `ActivateConfigStatus.Raw()` makes one. g91v1 decodes with a count, range or free-format qualifier |
| Files | `FileAuthentication`, `FileCommand`, `FileCommandStatus`, `FileTransport`, `FileTransportStatus`, `FileDescriptor`, `FileSpecification`, `FileMode`, `FileStatus`, `FileType`, `Permissions`, `AppendFileDescriptor`, `DecodeFileDescriptors` |
| Authentication | `AuthChallenge` ... `AuthUpdateKeyChangeConfirmation`, `MACAlgorithm`, `KeyWrap`, `KeyStatus`, `AuthErrorCode`, `ChallengeReason` |
| Errors | `ErrMalformed`, `ErrUnknownObject`, `ErrInvalidQualifier`, `ErrInvalidValue`, `ErrUnknownFunction` |

## Package `transport`

`Header` (`NewHeader`, `FIR`, `FIN`, `Seq`), `Segmenter` (`Segment`,
`Seq`), `Reassembler` (`NewReassembler`, `Add`, `Reset`, `Pending`),
`MaxSegment`, `MaxSegmentData`, `DefaultMaxFragment`; errors `ErrEmpty`, `ErrNoFirst`,
`ErrSequence`, `ErrTooLarge`, `ErrDuplicate`, `ErrNoData`.

## Package `link`

`Frame` (`Encode`, `AppendEncode`, `Control`, `Validate`, `String`),
`Decode`, `FrameLength`, `EncodedLen`, `CRC`, `Reader` (`NewReader`,
`ReadFrame`), `Function` (the `Primary*` and `Secondary*` codes; `Primary`,
`Code`, `Defined`, `HasData` for the user data functions, `UsesFCB` for the
functions whose frames set FCV, `String`), `Address` (`BroadcastConfirm`,
`BroadcastNoConfirm`, `BroadcastOptionalConfirm`, `SelfAddress`,
`MaxStationAddress`; `Broadcast`, `Reserved` for 0xFFF0–0xFFFB); errors `ErrFraming` (wrapped by all),
`ErrInvalidStart`, `ErrInvalidLength`, `ErrCRC`, `ErrInvalidFunction`,
`ErrShortBuffer`.

## Package `secauth`

`MAC(alg, key, data)`, `Equal(a, b)`, `AuthData(challenge, critical)`,
`KeyWrap(kek, plaintext)`, `KeyUnwrap(kek, wrapped)` (RFC 3394, `ErrKeyWrap`),
`KeyChangeData(control, monitoring, keyStatus)`, `ParseKeyChangeData(plain, keyStatus...)`,
`User{Number, UpdateKey, Key, MAC}` (`Algorithm`, `KeyWrapAlgorithm`, `SessionKeyLen`, `Validate`).
`Role` (`RoleViewer` 0 ... `RoleRBACMnt` 6, `RoleSingleUser` 32 768; `Permissions`, `Reserved`, `Private`,
`String`; `ErrRoleNotSupported` for a reserved or private role) and `Permissions` (`PermMonitorData`,
`PermOperateControls`, `PermFileRead`, `PermFileWrite`, `PermFileDelete`, `PermChangeConfig`,
`PermChangeSecurityConfig`, `PermChangeSecurityRoles`, `PermChangeCode`, `PermLocalLogin`, `PermAll`;
`Has`, `String`): the user roles of IEEE 1815-2012 Table 7-12, as EPRI 3002003736 Table 2-2 reproduces it.
`Statistic` (`StatUnexpectedMessages` ... `StatRekeysDueToRestarts`, `NumStatistics`, `String`,
`DefaultThreshold`): the security statistics as g121 indexes, with the default event thresholds
of Table 7-6. `DefaultCritical`: the function codes challenged by default and sent in aggressive
mode. `MandatoryCritical`: the codes Table 7-7 marks MANDATORY, which package server always
challenges. `AggressiveOverhead`: what aggressive mode adds to a request.

