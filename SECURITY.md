# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `go-dnp3`, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please email **security@otfabric.io**, or open a private advisory on GitHub (the [Security](https://github.com/otfabric/go-dnp3/security) tab → **Advisories** → **Report a vulnerability**), with:

- A description of the vulnerability
- Steps to reproduce the issue, ideally a minimal program or test
- The affected version(s)
- Any potential impact you've identified

We will acknowledge your report within 48 hours and aim to provide a fix or mitigation within 7 days for critical issues.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.25.x | Yes |
| 1.24.x | Yes |
| 1.4.x – 1.23.x | No: upgrade to 1.25.x |
| 1.0.x – 1.3.x | No: upgrade to 1.25.x. These versions crash the outstation on a malformed READ of g70v5 that any master able to reach it can send (fixed in v1.4.0) |
| 0.x | No |

## Security Considerations

### DNP3 Without Protection

Plain DNP3 carries no authentication and no encryption: anyone who can reach an outstation on port 20000 can read it and send it controls, and anyone on the path can read or alter the traffic. The controls operate physical equipment.

- **Keep plain DNP3 traffic on isolated, trusted networks**; never expose port 20000 to the Internet
- **Use TLS across untrusted networks** (`client.WithTLS`, `server.WithTLS`), or put a VPN or secured gateway in front of the outstation
- **Restrict the masters** an outstation answers with `server.WithMasters`. A link address is not an authentication: it only keeps a misconfigured master out
- **A master on UDP keeps its association while it is heard.** When an outstation serves TCP and UDP, a stream connection with the link address of a master that was heard on its UDP socket within the keep-alive interval and the link timeout (`server.Link`) is closed; it takes over the association only once that master is silent. Broadcasts do not count as heard and do not postpone the keep-alive on UDP, so broadcasts with a master's source address neither keep it connected nor stop the outstation from asking it. On the UDP socket itself a datagram from another address still takes over: `server.WithMasterIPs` and `ServeUDPFixed` limit who may send

### Restricting the addresses a station connects to

The client (`client.WithDialer`, `client.UDPWithDialer`) and the outstation's dial-out (`server.WithDialer` for `DialAndServe`) open their connections through a dialer the application can supply.

- **Put an address allowlist in the dialer**, for example in `net.Dialer.Control`, which sees the resolved IP address right before the connection is made, and return a sentinel error for a refused address: it reaches the caller wrapped in `dnp3.ErrConnectFailed`, and `errors.Is` finds it
- **Do not check the host name before dialling**: the name can resolve to another address when the dialer resolves it again (DNS rebinding), so a check of the name leaves that gap
- `client.UDP`, `client.UDPFrom` and a `StreamOpener` of `WithStream` do not use `client.WithDialer`: use `client.UDPWithDialer` or apply the allowlist in the opener

### TLS

- `server.WithTLS` and `client.WithTLS` take a standard `*tls.Config`; the library does not weaken or override it. Set `MinVersion` to TLS 1.2 or later
- For mutual authentication set `ClientAuth: tls.RequireAndVerifyClientCert` and `ClientCAs` on the server and `Certificates` on the client. Without it a TLS outstation still accepts controls from any master
- Keep private keys out of source control and give key files restrictive permissions (`chmod 600`)

### Decision points

The application enforces its own admission and access rules at the library's boundary through decision points: callbacks and tables it supplies. Each is supplemental: it runs after the checks IEEE 1815-2012 mandates and the limits the library enforces, secure authentication and the role of its user among them, and can only refuse what they allow. One is delegated, `server.SecureAuth.Classify`: which permissions of Table 7-12 a request needs where the table does not say (see [User roles](#user-roles)); it can only add to what the outstation requires.

| Decision point | Decides | Called on | What the peer holds meanwhile | Grants |
|---|---|---|---|---|
| `server.WithMasterIPs` (table) | admission of a TCP connection by address, at accept; of a UDP datagram | the accept loop | nothing | the connection |
| `server.WithMaxConnections`, `WithMaxAssociations` (limits) | admission by count | the accept loop; the connection's reader | nothing | a place |
| `server.WithMasters` (table) | the master link addresses the outstation answers; an address is claimed, not authenticated | the connection's reader | nothing | an association |
| `tls.Config` of `server.WithTLS` (`VerifyConnection`, `ClientCAs`) | admission of a TLS peer, in the handshake | the connection's goroutine | its `WithMaxConnections` place | the connection, for its life |
| The user's role (`server.SecureAuth.Users`, `Server.SetUser`; the library's, not a callback) | a request secure authentication verified, against the permissions of Table 7-12, before `WithAuthorizer` | the master's association | as for `WithAuthorizer` | one request |
| `server.SecureAuth.Classify` (delegated) | which permissions of Table 7-12 such a request needs, beyond what the outstation requires | a goroutine of its own, which the master's association waits for at most `WithDecisionTimeout` | as for `WithAuthorizer` | nothing by itself: the role decides |
| `server.WithAuthorizer` | every request of a function code the outstation serves, before anything of it is carried out | a goroutine of its own, which the master's association waits for at most `WithDecisionTimeout` (5 s by default): that master's requests, confirmations and unsolicited responses wait, the other masters go on | its association and its connection's place, for the bound; a call that has not returned by then refuses its request, and that master's requests until it returns | one request |
| `Handler.Select`, `Handler.Operate`, `RestartHandler.Restart`, `ApplicationHandler`, `WriteHandler`, `AttributeSetWriteHandler`, `FileServer` | the operation itself, with the status or IIN bits the standard defines for it | the master's association | as above | the operation |
| `client.WithAllowedFunctions` (table) | the function codes the master sends, automatic requests included | the caller's goroutine | nothing | each request |
| `client.WithDualEndpoint`'s `allow` | admission of an outstation's connection to the master, by address (clause 13.2.3.1.4 b) | a goroutine of its own per connection, at most 8 at once, one at a time for one source (one IPv4 address, or one IPv6 /64 prefix), the last place kept for the outstation's own address; beyond that a connection is closed without a decision. Each call is bounded by `client.WithDecisionTimeout` (5 s by default): one that has not returned by then refuses the connection | one of the 8 places, and its source's one, until the call returns | the connection |

`WithAuthorizer` in detail (its doc comment has the full contract):

- **Input.** `server.Request` is a description, a copy: changing it changes nothing the outstation does. It carries the function code and the headers, with the values a WRITE or a control would write. Its identity fields say how they were established: `Master` is claimed by the peer, `Remote` is a network address, `TLS` is verified when `VerifiedChains` is not empty (`tls.RequireAndVerifyClientCert`), `Authenticated` and `User` are verified by secure authentication's MAC; `HasRole` and `Role` are the role the outstation has for that user when the request is decided (provisioned by the application), already checked; `Outstation` is the outstation's own address.
- **Context and bound.** Its `ctx` is canceled by `Server.Close`, and its deadline is `WithDecisionTimeout` (5 s by default, at most 1 min; since v1.24.0). A decision that blocks grants nothing: at the bound the request is refused with an error matching `dnp3.ErrDecisionTimedOut`, and until the call returns that master's further requests are refused without calling it (`Server.DecisionStats`). The library cannot end the callback earlier. `Close` waits for it within `WithCloseTimeout`, and counts it as abandoned when it has not returned.
- **Ending events.** `Server.Close` and the end of the connection the request arrived on end a pending decision: a nil error returned after either refuses (`server.ErrDecisionEnded`), the request is not carried out and not answered. An error, a panic, `runtime.Goexit` (since v1.24.0; before, the request was left unanswered) and no return within `WithDecisionTimeout` refuse as well.
- **Refusal.** Without secure authentication IEEE 1815-2012 has no answer of its own for a refused request: controls are echoed with status NOT_AUTHORIZED (9), other requests answered with IIN2.0 and no objects, or the IIN2 bits of a `*server.RefusalError`; broadcasts and the `_NR` function codes are not answered. A request secure authentication verified is answered with authentication error 7, AUTHORIZATION_FAILED, and counted as an authorization failure (g121). Nothing beyond the request is refused: the association and the connection go on. The error text stays in the application.
- **Exemptions.** What the outstation answers whoever asks: confirmations, secure authentication's own messages (g120), the link layer, a repeated request answered with its previous response (Table 6-1), requests that do not decode, and function codes the outstation does not serve.
- **Grant.** One request. A SELECT and its OPERATE are asked each. A FREEZE_AT_TIME is asked when it is scheduled, not when it fires: the schedule lasts until `Close`. ENABLE_UNSOLICITED is asked once; the unsolicited responses it enabled are sent until DISABLE_UNSOLICITED or a restart. To end what a master was granted, call `Server.CloseConnections` (its connections) or `Server.Restart` (its associations' state).
- **In flight on `Close`.** The authorizer, as a handler, may call `Server.Close`, which does not wait for the call it is made from and counts it as abandoned; a request it allowed before `Close` is carried out, one it allows after is not.

`WithAllowedFunctions` refuses with an error wrapping `dnp3.ErrRefused` before anything is sent; empty, it allows every function code. Confirmations and AUTHENTICATE_REQ are the protocol's and always sent.

### Secure Authentication v5

`WithSecureAuthentication` on both ends makes the outstation execute critical requests (controls, writes, restarts, freezes, file operations, ...) only after the master proved knowledge of the control direction session key with an HMAC over the challenge and the request.

- **Use an update key.** With `secauth.User.UpdateKey` (16 or 32 random octets) the master generates fresh session keys on every connection and at the key change interval, and sends them wrapped with the update key (AES key wrap, RFC 3394); the outstation drops them when the connection ends. The pre-shared session key mode (`secauth.User.Key` without an update key) never changes its key and is meant for testing. A device whose manual speaks of a "pre-shared key", one per device, means the update key: configure it as `UpdateKey`, with the user number the device uses (1, the default user, unless it says otherwise; 0 is taken as 1)
- **The outstation chooses the MAC algorithm** of a challenge's reply. The master accepts every algorithm it computes except the obsolete HMAC-SHA-1/4 and, over TCP and UDP, the 8-octet truncations (clause 7.6.1.1); `client.WithChallengeMACs` narrows the list, for example to the HMAC-SHA-256 variants where HMAC-SHA-1 is not allowed. The MACs of a key status and of the confirmation of a key change follow the same rule
- **A key change the key change count asks for stays due** until one succeeds: a failed one is tried again
- **HMAC-SHA-1 can be turned off.** Every device must implement it and provide a means to disable it by configuration (clause 7.6.1.1.1), which is why `secauth` imports `crypto/sha1`. The outstation uses it only when `secauth.User.MAC` names it (the default is HMAC-SHA-256 truncated to 16); `client.WithChallengeMACs` without the SHA-1 variants makes the master refuse it
- **Update keys are provisioned by the application.** On the outstation `SecureAuth.User`, `SecureAuth.Users` and `Server.SetUser` add users and replace their update keys, `Server.RemoveUser` removes them, at any time; on the master `client.WithSecureAuthentication`. The update key change procedures of the standard (symmetric and asymmetric, g120v8 and g120v10 to g120v15), with which an authority changes keys and users remotely, are not implemented, nor is AES-GMAC: keep update keys out of source control and rotate them by reconfiguring both ends. Update keys are never used as session keys: the session keys are negotiated under them, per user and master
- **Aggressive mode** (`client.WithAggressiveMode`) saves the challenge round trip: the MAC is bound to the last challenge and the outstation checks that the challenge sequence numbers follow each other, so a request cannot be replayed. It still trusts one challenge for several requests; enable it only where the latency matters. An outstation turns it off with `SecureAuth.NoAggressiveMode`. The MAC follows IEEE 1815-2012 Table A-9; aggressive mode needs both ends at this release or later
- **A critical broadcast is carried out only in aggressive mode.** A broadcast cannot be challenged: with secure authentication the outstation discards a critical one without a valid aggressive mode MAC, counts it as discarded and answers nothing. A valid one is carried out also when it arrives on another session than the master's current one (its datagram socket while it is connected over TCP); a refused one from such a session is discarded without counting as an authentication failure
- **Secure authentication messages are not broadcast.** AUTHENTICATE_REQ and AUTHENTICATE_REQ_NO_ACK sent to a broadcast address are discarded and counted, never answered, and change no authentication state
- **A held critical request expires.** `SecureAuth.ReplyTimeout` (2 s by default) bounds how long the outstation waits for the reply to its challenge; meanwhile it discards other requests
- **Session keys expire.** The master changes them at the interval (15 min), after 1000 authentication messages, after an outstation restart and after a refused authentication; the outstation stops accepting them after 30 min or 2000 messages without a change, and after repeated authentication failures or reply timeouts
- **Error messages are rate-limited.** The outstation stops answering failed authentications with error messages past Max Error Messages Sent (3) until the next key change, and closes a TCP connection that keeps failing after the keys were invalidated three times
- **The key status is authenticated.** The master checks the key status MAC with the last monitoring key before it changes the keys, and counts a status that fails as an authentication failure (possible attack, logged)
- **Watch the security statistics.** The outstation counts authentication failures, refused key changes, reply timeouts and more per master (g121, readable by any master); `StatisticsThreshold` and `StatisticsClass` make them events (g122) a SCADA system can alarm on
- **Only the control direction is authenticated.** Responses and unsolicited data from the outstation are not authenticated; use TLS to protect them
- **Non-critical requests (READ) are not challenged.** They disclose data without authentication; use TLS where that matters
- Secure Authentication is verified against DSC go-dnp3 and cB-Sigma dnp3 in both roles (dnp3-interop v0.12.3; file authentication since contract 1.3); aggressive mode only between go-dnp3's ends, as no reference implements it; user roles of go-dnp3's outstation against both references' masters acting for one user each (see [INTEROPERABILITY.md](INTEROPERABILITY.md))

#### User roles

The outstation enforces the user roles of IEEE 1815-2012 Table 7-12 for the users the application provisions with one. The table was taken from its reproduction in EPRI report 3002003736 (Table 2-2), not from the normative text: see [LIMITATIONS.md](LIMITATIONS.md#secure-authentication-user-roles).

- **Users and roles.** A `server.User` has a user number (1..65 535; 1 is the default user, 0 is refused), a role (`secauth.Role`) and an update key. `secauth.Role.Permissions` returns the permissions of the table: VIEWER monitors data; OPERATOR also operates controls; ENGINEER, INSTALLER, SECADM, SECAUD and RBACMNT have the columns of the table; SINGLEUSER has every permission. The zero role is VIEWER (value 0). A reserved role (7..32 767) or a private one (32 769..65 535, "defined by external agreement") is refused when the user is provisioned: the library knows no permissions for it.
- **SINGLEUSER is never implicit.** Only a `server.User` with `Role: secauth.RoleSingleUser` has it. `SecureAuth.User`, the one user before roles existed, has no role: the requests verified for it are not checked against the table, as before v1.18.0, and `Request.HasRole` is false for it. That is the single-user configuration in which the master enforces the roles of its users (EPRI 3002003736, 2.5 and 3.1). `SecureAuth.RequireRole` refuses every request of a user without a role; `Server.SetUser` with its number gives it one.
- **What the role permits.** The table names permissions, not function codes; the 2011 draft of SAv5 calls their interpretation a local issue (Table A-11). The outstation requires by itself "Operate controls" for SELECT, OPERATE, DIRECT_OPERATE and DIRECT_OPERATE_NR, and "Transfer data files" R for OPEN_FILE in read mode, W for OPEN_FILE in write or append mode and for a WRITE of file transport objects (g70v5) only, and D for DELETE_FILE. Every other request a user with a role sends is classified by `SecureAuth.Classify`, which returns the permissions it needs: it adds to what the outstation requires and never removes it, so it cannot make a VIEWER an OPERATOR. A request neither classifies is refused for every role but SINGLEUSER, which has every permission there is. A `Classify` that panics refuses. Classify, for example, CLOSE_FILE, ABORT_FILE and GET_FILE_INFO for the file roles, the WRITE of time (g50) and of IIN1.7 (g80) that masters send automatically, COLD_RESTART and WARM_RESTART, and what else your roles' masters send that is critical.
- **Only what secure authentication verified.** Roles apply to the requests secure authentication verified: critical requests (`SecureAuth.Critical`) and aggressive mode requests. A request that is not critical names no user and is not checked against a role: "Monitor data" is not enforced for READ, which is not challenged by default. Make every function code your roles restrict critical.
- **Refusal.** Authentication error 7, AUTHORIZATION_FAILED (A.45.7), counted as an authorization failure (g121, Table 7-6) also when nothing is answered (a broadcast, an `_NR` function code), within Max Error Messages Sent as every error message is. A refused SELECT or OPERATE ends the selection. Reported as `server.EventRoleDecision` with the user, its role and the permissions the request needs (OBSERVABILITY.md).
- **Then the application's policy.** `WithAuthorizer` is asked only for what the role permitted, with the role in `Request`: it restricts further by outstation (`Request.Outstation`), point range and object group (`Request.Headers`) and operation (`Request.Function`). The intersection of both is carried out.
- **Replacing or removing a user** (`Server.SetUser`, `Server.RemoveUser`) invalidates its session keys with every master from when the call returns: no request is verified with them again, the user's key status is NOT_INIT after a replacement (the master must change the session keys under the new update key) and AUTH_FAIL after a removal (unknown user), as the 2011 draft requires when the authority deletes a user (7.5.5.5, 7.5.5.7). A request verified before is decided with the role the user has when it is decided. Each association drops the old session keys when it next handles a message of the user; the library does not overwrite update keys in memory, which Go cannot guarantee.
- **Roles do not expire.** The Expiry Interval of a role belongs to the remote user status change, which is not implemented: remove or replace a user when its access ends.

### Static analysis

Gosec and Opengrep scans run on a maintainer's machine before each release, with `cd ../engineering && make sast REPO=go-dnp3`, from a checkout of otfabric/engineering beside this one ([ADR-0011](https://github.com/otfabric/engineering/blob/main/docs/adr/0011-shared-sast.md)), never in a GitHub workflow, so that a public CI log does not publish a finding before it is fixed. Gosec findings are fixed in code: no `//nolint` or `#nosec`. The one accepted finding is G505, the `crypto/sha1` import above, which IEEE 1815-2012 7.6.1.1.1 requires; it is recorded in the organisation's private triage, not in this repository. Jitter of retries and redials draws from `crypto/rand`. A clean scan is not a proof that no weakness is left.

### Resource Limits

The library bounds what a peer can make it hold:

- Frames are at most 292 octets; fragments are reassembled up to `WithMaxFragment` (2048 by default)
- Every count and range in a request is checked against the octets that carry it before anything is allocated for it; the allocation-budget tests (`budget_test.go` in `link`, `transport`, `app` and `internal/channel`) and the fuzz targets check this
- Received fragments wait in bounded queues; a peer that floods them loses fragments, not memory
- Event buffers have a limit per point type (`server.WithEventLimits`)
- The outstation limits connections (`server.WithMaxConnections`, 16 by default, counted from accept, during a TLS handshake too, and since v1.25.0 the streams of `ServeConn`), associations (`server.WithMaxAssociations`: one per master link address, the number of `WithMasters` by default, else 16; a frame of another master address beyond them is dropped before anything is kept for it), controls per request (`WithMaxControls`, each point of a pattern control block counted), open files per master (16) and scheduled FREEZE_AT_TIME requests (`server.MaxScheduledFreezes`, 16, counted across all associations; a periodic interval below 100 ms is served as 100 ms), and the application's own `Database.Batch` functions running at once (`server.MaxConcurrentBatches`, 32) and the updates each stages (`server.MaxBatchUpdates`, 16384)
- A READ plans at most four times the points of the database, plus 1024: each header is charged with the points it selects, headers that are not of points (device attributes g0, file blocks g70v5, IIN bits g80, statistics g121) with the objects they produce, file blocks before the file is read, and a request beyond that is answered with IIN2.2. Event headers are bounded by the event buffer limits: each event is reported at most once per response. Splitting a response into fragments costs time in proportion to its objects
- Since v1.25.0 each source holds a share of the connections and of the associations: an IPv4 address, an IPv6 /64, and one source for every stream without an IP address (a serial line, a pipe). `server.WithMaxConnectionsPerSource` and `WithMaxAssociationsPerSource` are an eighth of their total by default, at least 1, and always below the total when the total is above 1: no value lifts the share. A connection beyond its source's share is closed at accept, before its TLS handshake, in `Server.Serve`, `Group.Serve`, `ServeByMasterIP` and `ServeConn`, whatever its master address, TLS session or secure authentication. An association is charged to the source of the connection, or the datagram (`ServeUDP`), whose frame made it. Each association, and each source, holds at most `WithMaxScheduledFreezesPerAssociation` (2) of the FREEZE_AT_TIME schedules. What the limits refuse is counted (`Server.LimitStats`, `Group.LimitStats`) and reported (`EventConnectionRefused`, `EventMasterRefused`)
- Since v1.25.0 an association that a master's frame made gives its place to a new master when every place is taken and it has had no live connection for `server.WithAssociationIdleAge` (a minute, or twice the link keep-alive interval when longer; at most a day; no value turns this off): the one live least recently, never one with a live connection or one younger than the idle age, so a source that keeps reconnecting cannot end another master's association sooner. Its buffered events are dropped and counted, its FREEZE_AT_TIME schedules end, and `EventAssociationReclaimed` reports it. While no association may give its place, the new master's frame is dropped at once. The associations of `WithMasters` are never ended this way: name the masters whose events must be kept across a long outage
- `server.Close` ends the TLS handshakes in progress
- The master's dual end point (`client.WithDualEndpoint`) has at most 8 decisions of `allow` in progress, and each source a share of them: one decision at a time for connections from one IPv4 address, or from one IPv6 /64 prefix, whose addresses share one budget. The last place is kept for the outstation's own address: the IP address given to `New`, or else that of the last connection the client dialled; a connection from exactly that address may take any free place. Connections from one source whose decisions stall therefore hold one place, and the outstation's own connection is still decided. Until the client has dialled once (`New` given a host name), or when the outstation connects from another address, 7 sources with stalled decisions can fill the places; give the dual end point a listener that only the outstation's network reaches. Its accept loop calls no logger: the connections it refuses and its `Accept` errors are logged by a goroutine of its own, one entry per kind with a `count` while the logger is busy, so that a logger that stalls does not keep the outstation's connection from being accepted (OBSERVABILITY.md)
- The outstation's accept loops (`Server.Serve`, `Group.Serve`, `ServeByMasterIP`) call no application code but the listener and its connections: the connections refused by `WithMasterIPs`, `WithMaxConnections` or `WithMaxConnectionsPerSource` are logged, one entry per kind with a `count` while the logger is busy, and reported as `EventConnectionRefused`, one event per reason with a `Count` while one waits, on the goroutine of the security events. A logger or `WithSecurityEvents` function that stalls while connections are refused delays these reports, not a master's connection (OBSERVABILITY.md)
- The master holds at most 64 fragments or 4 MiB (each fragment counted as at least 48 octets per decoded object) for a `Handler` that falls behind: beyond them it does not take unsolicited responses (the outstation repeats them) and every automatic task waits (time synchronization, restart handling, key changes, polls). The bound is exceeded by at most one unsolicited fragment and one automatic response that began below it
- A directory listing (`client.ListDirectory`) is collected up to 16 MiB, each decoded entry counted with 48 octets; a longer one is refused with `dnp3.ErrProtocol`
- `client.ReadFile` refuses file data beyond the size the outstation announced in its OPEN_FILE answer
- A response is collected up to `client.WithMaxResponse` octets over all its fragments (16 MiB by default), each fragment counted as the larger of its octets and 48 octets per decoded object; a longer one is abandoned with `dnp3.ErrProtocol`
- Writes are bounded by a deadline on streams that support one (TCP, TLS, UDP: 10 s), so a peer that stops reading closes its connection instead of blocking the station

### Application code

Application code the library calls (handlers, the file server, metrics, the logger, streams, listeners, dialers, stream openers, `tls.Config` callbacks, the function of `Database.Batch`, the readers and writers of file transfers) that does not return normally is recovered where the library calls it and logged with its stack (`callback did not return normally`, or the error entries of the handlers in [OBSERVABILITY.md](OBSERVABILITY.md)). The request, connection attempt or transfer in hand fails or goes unanswered; the other associations and channels, and the process, go on. The logged `value` is what the code ended with: keep secrets out of it.

Code that calls `runtime.Goexit`, which `recover` does not see, is handled by deferred cleanup on the goroutines the library owns: on an association's goroutine the request in hand goes unanswered and the association goes on (`EventCallbackExited`); in `WithAuthorizer` or `SecureAuth.Classify`, which run on a goroutine of their own, the request is refused, with `dnp3.ErrCallbackExited` in its `EventDecision` or `EventRoleDecision` (since v1.24.0); in a `tls.Config` callback of an accepted connection's handshake the connection is closed and its `WithMaxConnections` place given back; on a channel's reader or session goroutine (a stream, metrics) the connection is closed with `dnp3.ErrCallbackExited`; in the master's `Handler` the notice in hand is lost and delivery goes on; in the dual end point's `allow` the connection is refused and its place among the 8 decisions (and its source's) given back, in its listener the connection in hand is closed and accepting goes on; in a `Dialer` or `StreamOpener` during a reconnection the client is left disconnected with `dnp3.ErrCallbackExited`; in a listener's `Close` called by `Server.Close` or `Group.Close`, which runs on a goroutine of its own, that goroutine ends and `Close` returns (since v1.24.0; from v1.21.1 the goroutine of `Close` ended once the rest was closed; before, the server's or group's lock stayed held). A `Goexit` on a goroutine of the application's (the caller of `Serve`, `DialAndServe` or a request method) ends that goroutine, as it would anywhere; in the stream's `Write`, on any goroutine, the channel's write lock is released and the connection closed with `dnp3.ErrCallbackExited` (since v1.19.0; before, every later write of the connection waited for ever).

### File Transfer

- `server.FSFileServer` is read-only and serves only what its `fs.FS` contains; file names are cleaned and must be valid `fs.FS` paths, so `..` cannot leave it
- `FSFileServer` follows symbolic links when its `fs.FS` does: `os.DirFS` follows them, also out of its directory. Serve a directory with the `FS` method of an `os.Root` (`os.OpenRoot`), which does not follow links out of it
- A `File` the `FileServer` returns with a refused OPEN_FILE is closed. Open and delete compare cleaned file names, and DELETE_FILE and OPEN_FILE of the same file in different associations exclude each other (FILE_LOCKED)
- A writable `FileServer` is the application's code: validate names, sizes and the authentication key, and never map names onto the file system unchecked
- `AUTHENTICATE_FILE` credentials travel in clear text unless the link is protected with TLS

### Dependencies

- `go-dnp3` has **zero third-party dependencies**: only the Go standard library
- `make vuln` runs `govulncheck`; CI runs it on every pull request
