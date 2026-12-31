# Observability: otfabric/go-dnp3

Logging, metrics and state notifications of the client and the server.

## Contents

- [Logging](#logging)
- [Metrics](#metrics)
- [Security events](#security-events)
- [Security-event capacity](#security-event-capacity)
- [Connection state](#connection-state)
- [Known limitations](#known-limitations)

## Logging

Logging is silent by default. Give a `dnp3.Logger` with `WithLogger`; the
library has four adapters:

| Constructor | Result |
|-------------|--------|
| `dnp3.NopLogger()` | discards everything |
| `dnp3.NewStdLogger(*log.Logger)` | one formatted line per entry, prefixed with the level |
| `dnp3.NewSlogLogger(slog.Handler)` | structured entries through `log/slog` |
| `dnp3.NewSlogFieldLogger(slog.Handler)` | the same, typed as a `FieldLogger` to add fields with `With` |

### Structured logging

When the logger also implements `dnp3.FieldLogger`, every entry is a
constant message plus fields, never one formatted string, so it can be
filtered and counted:

```go
logger := dnp3.NewSlogLogger(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
c, err := client.Dial(ctx, addr, client.WithLogger(logger))
```

Every entry carries `component` (`dnp3.client` or `dnp3.server`) and the
fields of its context: `remote` and `outstation` for a client; for a
server `outstation`, with `remote` on the entries of a connection and
`master` on those of a master's association. With a plain `Logger` the
same fields are a prefix of the formatted line.

Debug entries are built only when the logger says it takes them: a logger
with a `DebugEnabled() bool` method is asked, and the slog adapters ask
their handler, so the per-frame and per-fragment entries cost nothing at
info level. Any other logger, `NewStdLogger` and `NopLogger` included,
receives every debug entry, one per frame and fragment; leave `WithLogger`
out to log nothing.

### Accept loops

The accept loops call no logger and no other application code but the
listener and its connections: the outstation's (`Server.Serve`,
`Group.Serve`, `server.ServeByMasterIP`) and that of the master's dual end
point (`client.WithDualEndpoint`). What they report, the connections they
refuse and an `Accept` that fails, does not return normally or ends its
goroutine, is written by a goroutine of its own (one per `Server`, `Group`
or `Client`), so that a logger that stalls delays these entries, not the
next connection. While the logger is busy, what waits is bounded: one entry
per kind, which carries the details of the latest occurrence and `count`,
the number of occurrences since the last entry of its kind. The goroutine
runs only while there is something to write; `Close` waits for it, and
after `Server.Close` or `Group.Close` nothing more is written. When the
logger ends that goroutine (`runtime.Goexit`), the entries in hand are lost
and the later ones are written. The security events of the connections the
outstation refuses are handed by the accept loop to the goroutine of the
security events, which waits for nothing ([Security events](#security-events)).

### Context

When the logger implements `dnp3.ContextLogger`, entries that belong to a
request (a retry, the request itself and a broadcast at debug level) are logged with the
request's context, so that a handler can attach trace and span
identifiers.

### Entries

| Level | Message | Fields |
|-------|---------|--------|
| info | `connected`, `connection opened`, `connection closed` | `remote_addr`, `remote`, `error` |
| info | `listening` | `address` |
| info | `request refused by the authorizer` (`server.WithAuthorizer`) | `function`, `error` |
| info | `time synchronized` | `time` |
| info | `master reconnected, closing its previous connection` | |
| info | `unsolicited response given up` | `seq`, `events` |
| info | `session keys changed` | `user` |
| info | `connection to the master lost, reconnecting` (`DialAndServe`, also after a failed dial) | `address`, `error` (after a failed dial or TLS handshake, wrapping `dnp3.ErrConnectFailed`), `delay` (the delay before the next attempt, with `Redial.Jitter` applied) |
| warn | `connection lost`, `reconnect failed` | `error`, `retry_in` (the delay before the next attempt, with `Reconnect.Jitter` applied) |
| warn | `request failed, retrying` | `function`, `attempt`, `retry_in` (the pause, with `Retry.Jitter` applied), `error` |
| warn | `automatic task failed` | `task`, `error` |
| warn | `startup sequence failed` | `error` |
| warn | `startup step rejected` (the outstation answered a startup step with an error IIN; the sequence goes on) | `step`, `error` |
| warn | `event buffer overflow` | `master`, `class`, `discarded` |
| warn | `keep-alive failed` | `remote_addr`, `error` |
| warn | `authentication failed`, `challenge reply too late`, `aggressive mode request refused` | `user`, `csq` |
| warn | `session key change refused` | `user`, `ksq` |
| warn | `session key change failed` | `user`, `error` |
| warn | `authentication error received` | `user`, `code` |
| warn | `objects too large for a fragment left out` | `count` |
| warn | `activation status does not encode`, `activation status too large for a fragment` (the `ActivateConfigHandler`'s status; answered with PARAMETER_ERROR) | `error`, `size` |
| warn | `connection refused: limit reached` (`WithMaxConnections`), `connection refused: limit per source reached` (`WithMaxConnectionsPerSource`, since v1.25.0), `connection refused: address not among WithMasterIPs`. Written off the accept loop, combined while the logger is busy (see [Accept loops](#accept-loops)); also for a stream of `ServeConn` | `remote` (the latest), `limit`, `count` |
| warn | `outstation connection refused: too many decisions of allow in progress` (dual end point; the place kept for the outstation's address counts only for it), `outstation connection refused: too many decisions of allow in progress for its address` (one IPv4 address or IPv6 /64 has a decision in progress); `outstation connection refused: already connected`. Written off the accept loop, combined while the logger is busy (see [Accept loops](#accept-loops)) | `remote_addr` (the latest), `limit`, `count` |
| warn | `accept failed` (the outstation's listener; it keeps accepting after a pause). Written off the accept loop, combined as above | `error` (the latest), `count` |
| warn | `dual end point accept failed` (the master's dual end point; it keeps accepting after a pause). Written off the accept loop, combined as above | `error` (the latest), `count` |
| warn | `TLS handshake failed` (also when it took longer than 10 s) | `remote`, `error` |
| warn | `outstation connection refused: TLS handshake failed` (the master's dual end point and `client.Accept` over a TLS listener, since v1.27.1: the connection is closed before it is offered; also when it took longer than 10 s) | `remote_addr`, `error` |
| warn | `fragment dropped` | `error` |
| warn | `unsolicited response dropped` (the client's handler has 64 fragments it has not taken; the response is not confirmed, and the outstation repeats it) | `error` |
| warn | `multi-fragment request ignored` | `control` |
| warn | `frame with invalid FCV bit ignored` | `frame` |
| warn | `unauthenticated critical broadcast discarded` | `function` |
| info | `confirmed user data while the link is not reset ignored` | |
| info | `association ended to give its place to a new master` (`server.WithAssociationIdleAge`, since v1.25.0) | `master`, `events_dropped`, `idle_age` |
| error | `no random challenge data`, `key status MAC` | `error` |
| error | `response does not encode` | `fragment`, `error` |
| error | `panic while serving a request`, `panic while receiving a fragment`, `panic while delivering` (the server's handlers and `FileServer`, or the client's `Handler` or state handler, did not return normally; the request, fragment or notification is lost; the association, client and process go on) | `panic`, `stack` |
| error | `callback did not return normally` (other application code the library calls: metrics, the logger, a stream, a listener, a dialer, a `StreamOpener`, a `tls.Config` callback, `WithDualEndpoint`'s `allow`, the state handler called by `Close`, the function of `Database.Batch`, the reader or writer of a file transfer; the library goes on as after an error of it, or as if a metrics callback or the logger had returned) | `callback` (what was called, such as `Metrics.OnFrameSent`, `Dialer.DialContext`, `net.Listener.Accept`, `TLS handshake`), `value`, `stack` |
| error | `callback ended its goroutine: ...` (application code called `runtime.Goexit`: on an association, the request in hand is lost and the association goes on; during a TLS handshake, the connection is closed; on a channel, also in the stream's `Write`, the channel is closed; in the master's handler, the notice is lost; in the dual end point's listener, accepting goes on; in its `allow`, the connection is refused; in a reconnection, the client is disconnected; in a listener's `Close`, `Server.Close` or `Group.Close` closes the rest and ends the goroutine; in the function of `Database.Batch`, nothing it staged is applied) | `goroutine` or `callback`, `remote`, `error` |
| debug | `challenge answered` | `csq`, `user` |
| debug | `metrics configured` (at `New`, when `WithMetrics` was given: which optional interfaces were found) | `server_metrics`; `request_metrics`, `client_metrics` |
| debug | `frame sent`, `frame received` | `frame` |
| debug | `request sent`, `request received`, `response sent`, `fragment received` | `fragment` |
| debug | `broadcast sent` | `fragment`, `dest` |
| debug | `response not confirmed (WithSolicitedConfirm)`, `unsolicited response not confirmed (WithUnsolicitedConfirm)` | `seq` |
| debug | `frame of a new master dropped: association limit reached` (`server.WithMaxAssociations`, or the source's `WithMaxAssociationsPerSource` since v1.25.0) | `master`, `limit`, `error` |
| debug | framing, transport and decode errors; ignored frames and fragments | `error`, ... |

## Metrics

`WithMetrics` takes a `dnp3.Metrics`. Embed `dnp3.NopMetrics` to
implement only what you need.

Since v1.22.0 a client or server calls its metrics, `dnp3.RequestMetrics`,
`dnp3.ClientMetrics` and `dnp3.ServerMetrics` included, and its logger on a
goroutine of its own (the observation goroutine), one call at a time, in
the order the protocol made them. A server's `WithSecurityEvents` (since
v1.25.0) and `OnFramingError`, `OnDecodeError` and `OnLateResponse` (since
v1.26.0) are called on a second one ([Security-event
capacity](#security-event-capacity)), at the same time as the others: a
`Metrics` that keeps state across those and its other methods
synchronizes it. Neither is ever
on a goroutine of the protocol (a channel's reader, a session, an
association, an accept or reconnect loop, a timer) and holding none of its
locks. A method may call into the client or the server, and a request it
makes is answered. One that blocks delays the observations after it, not
the protocol: at most 1024 wait, one beyond is dropped and counted.
Their order relative to the `Handler` and the other handlers, which run on
the protocol's goroutines, is not kept: a `Handler` may run before the
metrics of the request it handles. Of a client's request (since v1.24.0),
`OnRequest`, the request's `OnFragmentSent`, the `OnFragmentReceived` of
each fragment of its response and `OnRequestDone` come in that order;
before, a response's `OnFragmentReceived` could follow its request's
`OnRequestDone`. Frames and fragments are copies, the
method's to keep. `Close` waits for
what waits for at most `WithCloseTimeout`; what is left then is discarded
and counted, and an observation goroutine still in a method is abandoned
and counted (`Abandoned`). `(*Client).Observations()` and
`(*Server).Observations()` return the counts (`dnp3.Observations`:
`Delivered`, `Dropped`, `Discarded`; of a server, since v1.25.0, also
`SecurityDelivered`, `SecurityDropped` and `SecurityDiscarded`: those of
them of `WithSecurityEvents`, which wait apart, see
[Security events](#security-events)).

`Abandoned()` of a client, a server and (since v1.24.0) a `Group` never
decreases; `AbandonedRunning()` counts the abandoned goroutines that have
not left the application's code yet, and is 0 once every one has ended.
`Close` called from the application's code counts its caller among them.

`(*Server).DecisionStats()` (`Authorizer`, `Classify`) and
`(*Client).DecisionStats()` (the dual end point's `allow`) count the calls
of the decision hooks (`dnp3.DecisionStats`, since v1.24.0): `Running`
(calls that have not returned), `Abandoned` (of those, the ones the
library stopped waiting for), `AbandonedTotal`, `Late` (calls that
returned after the bound: their answer was discarded) and `NotCalled`
(decisions refused without calling the hook while a late call of it ran).
A decision that timed out is logged at warn level with the hook and its
bound.

`(*Database).BatchStats()` counts the outcomes of `Database.Batch`
(`server.BatchStats`): `Committed`; `Failed` (the function returned an
error, panicked or ended its goroutine); `Refused` (`ErrBatchBusy`, at
`MaxConcurrentBatches`); `Overflowed` (`ErrBatchFull`, beyond
`MaxBatchUpdates`); `Conflicted` (`ErrBatchConflict`) and `Invalidated`
(`ErrBatchInvalidated`). They are counters the application reads, with no
callback.

| Callback | When |
|----------|------|
| `OnConnect(remote)` | A channel started |
| `OnDisconnect(remote, err)` | A channel ended; `err` nil when closed by the application, or by `Connect` after a failed startup sequence (`Connect` returns that error) |
| `OnFrameSent(remote, frame, size)`, `OnFrameReceived` | Every link frame |
| `OnFramingError(remote, err)` | Octets skipped or a frame discarded: start, length, CRC |
| `OnFragmentSent(remote, fragment, size)`, `OnFragmentReceived` | Every application fragment |
| `OnDecodeError(remote, err)` | A segment or fragment that could not be decoded, a full receive queue, an unsolicited response the client did not take while its handler's queue was full, or a frame of a new master address the server dropped at `WithMaxAssociations` |

Frames and fragments passed to the callbacks must not be kept or modified.
A callback that does not return normally is logged with its stack
(`callback did not return normally`) and the protocol goes on as if it had
returned. A logger that does not return normally loses that entry; the
library reports it through the same logger, once per entry, when it can.

### Request and server metrics

A value that also implements `dnp3.RequestMetrics` (client) receives one
`OnRequest` before the first attempt, one `OnRequestDone` with the final
outcome and the total duration, retries and their pauses included, and an
`OnRetry` for each attempt that is repeated. Requests of automatic tasks and
periodic polls are reported the same way.

A value that also implements `dnp3.ClientMetrics` (client) receives
`OnTaskDropped(name)` for each automatic task that was not queued because
the task queue (8 tasks) was full (`restart`, `time-sync`, `integrity`,
`event-poll`, `key-change`, or `poll-<n>` for the n-th `WithPoll`), and
`OnLateResponse(remote, function)` for each response fragment the client
discarded because no request waited for it (its request timed out, was
canceled or abandoned, also when the fragment reached it before it ended)
or because it was not the first fragment the request in progress awaited
(Table 6-2 rows 1, 3 and 5). Both were logged at debug level only before v1.14.0.

A value that also implements `dnp3.ServerMetrics` (server) receives
`OnHandled(remote, function, duration)` after each request,
`OnEventsDiscarded(class, n)` on buffer overflow and `OnUnsolicited(remote,
events, err)` when an unsolicited response was confirmed or given up.

Secure Authentication has no metrics callback: the outstation's security
statistics are its counters. Any master reads them as g121v1 (indexes in
`secauth.Statistic`), and `SecureAuth.StatisticsThreshold` turns them into
g122 events; the warnings above name each failure. The results of single
authentications are security events (below).

The optional interfaces are found by type assertion on the value given to
`WithMetrics`. A value that wraps another, for example a struct that embeds
`dnp3.Metrics`, satisfies none of them unless it forwards them itself, and
the client and server then do not call them. Assert them at compile time
(`var _ dnp3.ServerMetrics = (*myMetrics)(nil)`, as
`examples/observability` does). `New` logs, at debug level, which it found:
`metrics configured` with `server_metrics`, or `request_metrics` and
`client_metrics`.

```go
type counters struct {
    dnp3.NopMetrics
    timeouts atomic.Int64
}

func (m *counters) OnRequest(net.Addr, uint16, app.FunctionCode) {}
func (m *counters) OnRetry(net.Addr, uint16, app.FunctionCode, int, error) {}
func (m *counters) OnRequestDone(_ net.Addr, _ uint16, _ app.FunctionCode, _ time.Duration, err error) {
    if errors.Is(err, dnp3.ErrTimeout) {
        m.timeouts.Add(1)
    }
}
```

## Security events

`server.WithSecurityEvents(func(server.SecurityEvent))` reports the
security facts the outstation detects as typed values, an explicit option
that no wrapper can hide. Each event names one stage, no later one:

| Kind | Reported | Keys |
|------|----------|------|
| `EventConnectionRefused` | an accepted connection, or a stream of `ServeConn` (since v1.25.0), closed by `WithMasterIPs`, `WithMaxConnections` or `WithMaxConnectionsPerSource` (`Err` says which, wraps `dnp3.ErrRefused`); `Count` the refusals it stands for | `Remote` |
| `EventHandshakeFailed` | the TLS handshake of an accepted connection failed and the connection was closed | `Remote` |
| `EventConnectionOpened`, `EventConnectionClosed` | the outstation starts serving a connection; the connection ended, after its stream was closed (`Err` why, nil for a close by the server) | `Connection`, `Remote` |
| `EventMasterRefused` | a frame of a link address not among `WithMasters`, beyond `WithMaxAssociations` with no association that may give its place, or beyond its source's `WithMaxAssociationsPerSource`, dropped (`Err` says which); `Count` the frames it stands for | `Connection`, `Remote`, `Master` |
| `EventAssociationReclaimed` | an association a master's frame made ended to give its place to a new master: every place was taken, or the new master's source held its share and this association was its own, and it had had no live connection of its source for `WithAssociationIdleAge`. `DroppedEvents` its buffered events, dropped; its FREEZE_AT_TIME schedules ended (since v1.25.0) | `Master` |
| `EventAuthentication` | secure authentication's verdict on a challenge reply or an aggressive mode request (`Aggressive`): `Err` nil verified, else wraps `dnp3.ErrAuthentication`. Not the request carried out | `Connection`, `Master`, `Request`, `Function`, `User` (the user the reply or request names) |
| `EventKeyChange` | a session key change succeeded (`Err` nil) or was refused (wraps `dnp3.ErrAuthentication`) | as above, `User` the user it names |
| `EventRoleDecision` | the role of the user secure authentication verified a request for (IEEE 1815-2012 Table 7-12) permitted it (`Err` nil) or not (wraps `server.ErrRoleRefused`): `Role`, `HasRole`, `Permissions` (what the request needs). Before the request is refused, carried out or handed to `WithAuthorizer`; not reported for a user without a role unless `SecureAuth.RequireRole` | as above |
| `EventUserSet`, `EventUserRemoved` | `Server.SetUser` added or replaced a user, `Server.RemoveUser` removed one: its session keys are invalid from then on | `User`, `Role`, `HasRole`; reported on the caller's goroutine, `Connection` and `Master` 0 |
| `EventDecision` | `WithAuthorizer` decided: `Err` nil allowed, else the reason (`server.ErrDecisionEnded` for a decision that came too late). Not the answer, which is decided and written after it | as above |
| `EventCallbackExited` | application code on an association's goroutine called `runtime.Goexit`; the request in hand is not answered | as above, `Err` is `dnp3.ErrCallbackExited` |

- **Keys.** `Connection` numbers the connections the servers of the
  process serve, from 1, for the life of the process; 0 before a
  connection is served. `Master` with `Request` (the request's number in
  its association, from 1, also `server.Request.Number`) identifies a
  request for the life of the server, so that its authentication, its
  decision and the close of its connection can be joined. They are keys,
  not metric labels.
- **Delivery.** Every event, `EventConnectionRefused` of an accept loop
  included, is delivered on a goroutine of the server's, in the order they
  happened, save that a refusal counted into one of its reason that waits
  takes that one's place: never on a channel's reader, an association, an
  accept loop or a timer, so a function that blocks delays the events
  after it, not a master. Since v1.25.0 that goroutine is the security events' own, not
  the one of the log entries and metrics calls ([Metrics](#metrics)), and
  at most 1024 events wait on it apart from those: a logger or metrics
  that does not keep up neither delays the events nor has them dropped.
  Since v1.26.0 the framing errors, decode errors and late responses of
  the metrics share that goroutine, at most 256 of them at once, so a
  consumer of those that blocks delays the events, and a flood of them
  leaves the events at least 768 places.
  One beyond is dropped and counted (`Server.Observations`,
  `SecurityDropped`). `EventConnectionRefused` and `EventMasterRefused`
  take one place per reason (`Err`): while one waits, the next refusals
  of that reason are counted into it (`Count`, with the latest one's
  `Connection`, `Remote` and `Master`), so refusals, however many, do not
  take the places of the other events. `Close` waits for those that wait
  for at most `WithCloseTimeout`; after it nothing more is delivered, and
  what was left is counted as discarded. A panic in the function is
  logged and changes nothing; the event is a copy.
- **Cost.** With no observer and no authorizer, a READ allocates what it
  did before (`TestDispatch_AllocationBudgetUnset` pins 9 allocations per
  class 0 READ of one point, measured on go1.27.4 darwin/arm64).
- **Audit before execution.** An application that must record a
  state-changing request before it runs writes the record in its
  `WithAuthorizer` and refuses when the write fails, then records the
  outcome where it is known, in the `Handler` for a control; an
  `EventDecision` is not an execution, and `ServerMetrics.OnHandled` carries
  no request key.

## Security-event capacity

A client and a server deliver their observations on two goroutines of
their own, each behind a queue of at most 1024 calls (otfabric/engineering
OBS-R03):

| Lane | Carries | Counted in `Observations` |
|---|---|---|
| ordinary | the logger; every metrics call not listed below | `Delivered`, `Dropped`, `Discarded` |
| security | a server's `WithSecurityEvents` (since v1.25.0); `Metrics.OnFramingError` and `Metrics.OnDecodeError`, input that breaks framing or structure, on a client and a server; `ClientMetrics.OnLateResponse`, a response outside the sequence of a request (since v1.26.0). These three, one per frame a peer can send at will, take at most 256 of its places at once | `SecurityDelivered`, `SecurityDropped`, `SecurityDiscarded`, and in the totals |

- **Admission.** A security call is queued on its own lane: ordinary calls,
  however many and however slow their consumer, take none of its places.
  A server's refusals (`EventConnectionRefused`, `EventMasterRefused`) take
  one place per kind and reason: refusals that come while one waits are
  counted into it (`Count`).
- **Saturation.** Beyond 1024 waiting on a lane, a call is dropped at once
  and counted on that lane: the protocol never waits for a consumer. A
  flood of security calls fills only the security lane; a flood of
  framing errors, decode errors or late responses, beyond 256, is dropped
  and leaves the other security events their places.
- **Delivery.** Each lane makes its calls one at a time, in the order the
  protocol made them; the two lanes run at the same time, so a `Metrics`
  method of one may run while one of the other does. A consumer that
  blocks delays only the calls of its own lane. The order between a security call and an ordinary one is not
  kept: a log entry and the `OnDecodeError` of the same frame may arrive
  either way round.
- **Shutdown.** `Close` waits for both lanes within `WithCloseTimeout`;
  what still waits then is discarded and counted, each refusal counted
  into a discarded event included (since v1.26.0). A call after `Close` is
  discarded and counted.
- **Counted without a consumer.** `Server.Observations`,
  `Client.Observations`, `Server.LimitStats`, `DecisionStats`,
  `Client.SecurityStatistics` and the group 121 counters are read by the
  application and do not depend on any consumer.

The `Handler` and `WithStateHandler` of a client are not observations: they
run on the client's dispatcher (below).

## Connection state

`client.WithStateHandler` is called with each change of the channel state
(`StateConnecting`, `StateConnected`, `StateDisconnected`) and the error
that caused it, nil when the application closed the client, and again with
`StateConnecting` for each failed reconnect attempt. Notifications are
delivered in order, on the client's dispatcher goroutine together with the
measurements; changes that follow each other while the handler has not
taken the first are delivered as one, the latest state with its error
(since v1.22.0), so a reconnect loop that keeps failing while the handler
is slow holds one notification; the errors of the changes it replaced are
not reported or counted. A `Handler` that blocks holds the state changes,
a TLS failure or a lost connection's error included, until it returns.
The last one (`StateDisconnected` from `Close`) is called on the
dispatcher too, after every earlier one: `Close` waits for it within
`WithCloseTimeout` (since v1.24.0); when the dispatcher was abandoned at
`Close`'s deadline it is not called. `(*Client).State()` returns the
current state at any time.

## Known limitations

- A logger or metrics method that blocks delays every ordinary observation after it, and a `WithSecurityEvents` function or security-relevant metrics method (OnFramingError, OnDecodeError, OnLateResponse) that blocks delays every security observation after it (two observation goroutines per client or server, [Security-event capacity](#security-event-capacity)): beyond 1024 waiting on one they are dropped and counted, not delivered. The level a logger's `DebugEnabled` reports is read on that goroutine, after each entry and at most once a second otherwise: a change takes effect within about a second.
