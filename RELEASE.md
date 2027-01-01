# go-dnp3 Releases

## v1.29.0

**Date:** 2027-01-01
**Previous release:** v1.28.2

Three additions to the exported API, found missing in a review of the documentation; nothing existing changes.

### Added

- `client.(*Client).WaitConnected(ctx)` waits until the client is connected and the startup sequence of its channel has ended, as after a `Connect` that returned nil. With the dual end point (`WithDualEndpoint`, IEEE 1815-2012 clause 13.2.3.1.3) a `Connect` whose own dial fails returns `dnp3.ErrConnectFailed` without waiting for the outstation, whose connection the client takes later by itself; `WaitConnected` is the way to wait for that connection, and for a reconnect of `WithReconnect`, without polling `State`. It returns the context's error when the context ends first and `dnp3.ErrClosed` when the client is closed; a channel of `Connect`, or of the dual end point taken while the client is idle, whose startup sequence fails is closed and does not end it. A reconnect of `WithReconnect` whose startup sequence fails keeps its channel, as before, and `WaitConnected` then returns nil.
- `server.(*Server).ListenAddr()` and `server.(*Group).ListenAddr()` return the address a `ListenAndServe` listens on, for example the port the system chose for `":0"`, from when it listens until it returns; nil when none is in progress. The listeners given to `Serve` are the application's and are left out.

### Changed

- The documentation of `client.WithTLS` says what it applies to: the TCP connections of `Connect`, the reconnects and the dual end point's own dial, over the `WithDialer` connection, with a clone of the configuration whose empty `ServerName` becomes the host of the address, a handshake bounded by 10 seconds, and `DefaultTLSPort` for an address without a port; not the streams of `WithStream` nor the connections the outstation establishes on the dual end point. The behaviour is unchanged; `TestWithTLSDocumented` pins it.

---

## v1.28.2

**Date:** 2027-01-01
**Previous release:** v1.28.1

### Fixed

- The master takes the reports of a restart (IIN1.7) received after the outstation's latest response without it as one restart: IIN1.7 stays set until the master clears it (IEEE 1815-2012 clause 5.1.1.1.2 Rule 2), and the restart procedure now works from its first report, in the order the fragments were received. Before, each later report moved the restart on, so a startup step answered with IIN1.7 still set, such as the ENABLE_UNSOLICITED after the startup integrity poll, made the restart procedure clear IIN1.7 twice and repeat the integrity poll and the ENABLE_UNSOLICITED. Whether a restart is new, and with secure authentication calls for a session key change (IEEE 1815-2012 clause 7.5.4.2: IIN1.7 set after a response without it), is decided in that order too: a response without IIN1.7 handled after a later report of it (the answer to the clear, handled after the unsolicited response of a new restart) queues the restart procedure again for that restart, with its session key change. Before, the key change followed the order the responses were handled in and could be missed, or made for a report of a restart already answered. Who notices: an application with `WithAutoIntegrity` and `Startup.EnableUnsolicited` connecting to an outstation that has just started, which is now polled once.
- After a reconnect, the master no longer takes anything from the previous connection for the new one: a fragment the old channel still hands on is dropped before a request of the new connection can take it, and the internal indications of a response received before the reconnect and handled after it, such as the last fragment of a response whose request ended as the connection was lost, neither count as the new connection's latest nor queue a restart procedure, time synchronization or poll on it. The new connection's startup sequence learns the outstation's state afresh. A dropped fragment is not counted in the master's Total Messages Received (`SecurityStatistics`) or reported to `Metrics.OnFragmentReceived`, and an unsolicited response of the previous connection is not remembered for the recognition of repeats (clause 4.6.6 Rule 7).
### Changed

- `make conformance` under Docker Desktop (macOS, Windows) runs the conformance outstation in a container beside dnp3c, so that both read the VM's clock: dnp3c checks event times against its own clock, and the VM's clock is not the host's. On Linux nothing changes.

---

## v1.28.1

**Date:** 2026-12-31
**Previous release:** v1.28.0

### Fixed

- The master orders what an outstation's responses report by when the fragments were received, not by when they were handled. A solicited response is handled on its request's goroutine, an unsolicited one on the session's goroutine as it arrives, so an answer could be handled after an unsolicited response that arrived later. An outstation that restarted right after answering the startup ENABLE_UNSOLICITED then had its restart (IIN1.7, reported unsolicited) overwritten by the older answer, and the ENABLE_UNSOLICITED counted as done after the restart: IIN1.7 was not cleared and unsolicited responses were not enabled again, against the restart procedure of IEEE 1815-2012 clause 5.1.1.1.2 Rule 2 (the restart disables them, clause 5.1.1.1.1 Rule 3). The same held for NEED_TIME (IIN1.4), whose time synchronization was skipped, and for the integrity poll and ENABLE_UNSOLICITED that the restart procedure skips when one completed after the restart: each now counts from when its response was received: from its first fragment, so that a response that itself first reports the restart counts as answering it, and an outstation that has just started is polled once at connect, as before. Who notices: an application whose outstation restarts, or asks for the time, just as the master's startup sequence ends.

---

## v1.28.0

**Date:** 2026-12-31
**Previous release:** v1.27.0

Hardening: security fixes on both sides, tests on more platforms, interop evidence that names its versions, and self-checking examples. A minor release because of six new example programs (packages under `examples/`); the exported API of the library is unchanged. Behaviour changes are listed under Fixed.

### Fixed

- The interop suite's waivers of known bugs of a reference are versioned: each names the reference, the role that has the bug, its upstream version as the image's `print-capabilities` reports it, and an upstream issue. Against another version the behaviour is checked as for every reference, and a waiver whose bug no longer shows fails the test as stale, as dnp3-interop's own runs do. Before, a waiver applied to every version and either logged the deviation or skipped the scenario without running it, so a fixed bug stayed hidden. The three nfm-dnp3 1.0.1 waivers now run their scenarios and count the deviation as a known difference.
- A scenario skipped because the reference lacks a role or feature is reported as unsupported, with the reason its image gives, apart from a known difference and from a scenario not run for another reason.
- `Client.Close`, `Server.Close` and `Group.Close` called while another `Close` of the same client, server or group is in progress return once that one has returned, so the connections are closed by then. Before, the later call saw it closed and returned at once, while the first one could still be closing the stream (`TestCloseDuringCloseWaitsForTheFirst` in `client` and `server`). Called from a `Handler`, a decision hook, the state handler, the logger, metrics or `WithSecurityEvents`, a later `Close` still returns at once.
- The interop suite's workaround for nfm-dnp3's master, which go-dnp3's outstation serves without unsolicited responses, is a versioned waiver like the others (`nfmdnp3-confirm-link-service`, nfm-dnp3 1.0.1, fxodell/dnp3py commit a89228a): it applies only while the image reports 1.0.1, and `TestServerUnsolicited` serves that master the baseline with its unsolicited responses, a known difference while the bug shows and a stale waiver, which fails, once it does not. Before, the workaround applied to every version and the test was not run against nfm-dnp3.
- The master's dual end point (`client.WithDualEndpoint`) over a TLS listener completes the TLS handshake of an incoming connection before it offers the connection, on the goroutine of its decision, within 10 s, with `allow` nil as well. Before, a connection was queued before its handshake and taken by the next connection attempt, which marked the end point in use and then ran the handshake: a TCP connection that never completed it delayed the master's own dial by up to 10 s per attempt and kept the outstation's own connection out meanwhile. A connection whose handshake fails is now closed without touching the end point. `client.Accept` over a TLS listener likewise returns only a connection whose handshake completed within 10 s; one that fails it is closed and the next is accepted. Before, the stream carried a connection without a completed handshake, with no bound on it. Who notices: nobody with a working outstation; a handshake now fails before the client sees the connection.
- `client.WithMaxResponse` and the `Handler`'s queue count 48 octets for each decoded object header as well as for each decoded object. Before, a fragment of headers without objects counted only its octets while its decoded headers kept some 13 times as much memory. Who notices: an application with a small `WithMaxResponse` that reads responses of many headers, which now reach the limit sooner.
- With `client.WithChallengeMACs`, the MACs of the outstation's key status and of its confirmation of a session key change are accepted only with a listed algorithm or that of `secauth.User`, as SECURITY.md describes (IEEE 1815-2012 clause 7.6.1.1.1 requires a means to disable HMAC-SHA-1). Before, they were accepted with every default algorithm, HMAC-SHA-1/10 included, whatever the list. Who notices: a master whose list leaves out the algorithm its outstation uses for the key status; the session key change now fails with `dnp3.ErrAuthentication`. Add the outstation's algorithm to the list, or name it in `secauth.User.MAC`.
- The IIN2 error bits (2.0, 2.1, 2.2 and 2.4) of every fragment of a response reject the request, not only those of the last. With select-before-operate, a SELECT response with one of them in an earlier fragment no longer leads to the OPERATE (clause 4.4.4.3 Rule 8): `Operate` fails with a `*dnp3.IINError`. Other requests whose response sets one in an earlier fragment return their `Result` with a `*dnp3.IINError`, as when the last fragment sets it; `IINError.IIN` holds the IIN of the last fragment with the error bits of every fragment.
- A repeat of the last fragment accepted (Table 6-2 rows 8 and 14) and a secure authentication challenge restart the response timeout at most 3 times between two new fragments of a response; further ones are still confirmed or answered. Before, each restarted it, so repeats kept a request pending without end (more than 60 s with a 5 s timeout). An outstation does not retry a solicited response (clause 4.3 Rule 17).
- A READ of file blocks (g70v5) reads them once the outstation's database is no longer locked. Before, `File.Read` (and the `File.Close` of a failed read) ran with the database locked for reading, so a slow or blocked read held up the application's `Database` updates and every other master's READ, against LIMITATIONS.md, which says such code holds its own master's association only. The blocks are still charged against the READ budget before they are read. They keep their place among the request's file block and device attribute headers, ahead of the events and point data of the response, as before.
- Freezes are charged against the request budget of a READ: the points the headers of IMMED_FREEZE and FREEZE_CLEAR (and their `_NR` forms) name are counted against four times the points of the database plus 1024, and a request beyond it is answered with IIN2.2 (IEEE 1815-2012 4.5.11) before anything is frozen or scheduled. A FREEZE_AT_TIME is charged per schedule, as each run freezes its own points, and its freezes at once together; a cancellation (the time all ones) freezes nothing and is not charged. The cap of schedules per association bounds the rest. A freeze visits the points its headers name, not every point of the type. Before, a request repeating headers that name every point froze them once per header, with the database locked, and a periodic schedule repeated that at every interval.
- ASSIGN_CLASS is charged against the same budget and refused with IIN2.2 beyond it, before any class changes. Before, a request repeating headers that name every point applied each of them with the database locked for writing.
- A `FileServer.Open`, or a `File`'s `Size`, `Read` or `Write`, that does not return normally answers the file operation with FILE_FATAL, closes the file and releases its handle and the association's count of calls into the application's code. Before, the request went unanswered, an `Open` left its handle in use (a DELETE_FILE of the name answered FILE_LOCKED from then on), and a `Read` or `Write` left the association counted as inside the application's code, so that it never gave its place to a new master.
- `DialAndServe` connects to its master unless a master has been heard on a stream connection of the server, as clause 13.2.3.1.3 gives the master's own connection priority. Before, any open stream connection counted, also one on which nothing was sent or whose frames named a master `WithMasters` refuses, and with a single `WithMasters` master any connection did.
- With secure authentication, an aggressive mode request is verified before anything else: one that Table 7-8 discards (rows 20 to 23), in Security Idle or in Wait for Reply, no longer ends the selection of a SELECT (Table 4-9 applies to the next request processed) nor abandons a response that waits for its confirmation. Before, the OPERATE that followed it got NO_SELECT.
- With `SecureAuth.NoAggressiveMode`, an aggressive mode request in Wait for Reply that does not authenticate is discarded without an error message and the outstation goes on waiting for the reply (IEEE 1815-2012 Table 7-8 row 23, columns E and F); only a valid one discards the challenged request with error <4> (row 21). Before, every one did, so a request that did not authenticate ended the challenge of the master's critical request.
- Past Max Authentication Failures in Wait for Reply, the outstation discards the challenged request and returns to Security Idle (Table 7-8 rows 11 and 12, columns E and F). Before, the challenge stayed pending, and a reply that came after the failures executed the request.
- `Client.Close` ends the goroutines that watch the dial of the dual end point and the TLS handshake of a connection it takes, and waits for them with the others. Before, they were not counted among the client's goroutines, which `Close` waits for and leak checks see.
- The queue of observations (log entries and metrics calls) of a client and a server keeps at most 1024 places however long it stays full. Before, the places of delivered observations were kept while the queue never emptied, so that a queue kept full grew by one place per delivered observation.

### Notes

- Interop and conformance move to [otfabric/dnp3-interop v0.13.4](https://github.com/otfabric/dnp3-interop/releases/tag/v0.13.4), with DSC go-dnp3 v0.11.0 (from v0.9.1); the contract (1.6) and the other references are unchanged. `CONFORMANCE_COMMIT` is `1283369e`; the digests are in `interop/harness.go`, the Makefile and `.github/workflows/interop.yml`. DSC go-dnp3 v0.11.0 fixes the two bugs the suite waived for v0.9.1, FREEZE AND CLEAR of a counter without a frozen counter (dscsystems/go-dnp3#12) and the name in the GET_FILE_INFO answer (IEEE 1815-2012 4.4.18, dscsystems/go-dnp3#24): both waivers failed as stale against it and are removed, so go-dnp3's master checks both against it.
- The interop suite writes its results as interop-result-v1 (otfabric/engineering `templates/interop`) to the file `DNP3_INTEROP_RESULTS` names: one result per scenario and reference with a stable id (`client.integrity-poll.opendnp3`), its outcome (pass, fail, unsupported, not-tested, known-difference with its waiver, infra-error), the images by digest and the waivers applied. The interop workflow uploads it as the artifact `interop-results` and shows a table per reference in the job summary.
- The Self-interop workflow takes the image of go-dnp3 to test against as a required input, an exact release tag `vX.Y.Z` or a `@sha256:` digest; `latest` and other tags are refused, and the job summary records the digest tested. Before, it always pulled `dnp3-interop-otfabric:latest`.

### Docs

- OBSERVABILITY.md lists every log entry, one per row, with the side that writes it and its fields. The table named entries the code does not write (among them `challenge reply too late`, `session key change failed`, `no random challenge data`, `startup step rejected`, now `procedure step rejected`, and `multi-fragment request ignored`, now `invalid request fragment ignored`) and left out about 100 that it does. A test, `TestObservabilityEntries`, compares the table with the logging calls of the code both ways.
- README.md counts the five implementations of the interop suite; it said three.
- INTEROPERABILITY.md has a section on the four kinds of evidence. It, LIMITATIONS.md and FEATURE-STATUS state that Secure Authentication and file transfer rest on two independent peers, both in Go, and that aggressive mode, a master against an outstation with user roles, and reading deadbands back have none.
- The `Close` documentation of the client, server and group and LIMITATIONS.md: a `Close` called on a goroutine that the application starts from a `Handler`, decision hook or observation, and that code waits for, waits until `WithCloseTimeout`. LIMITATIONS.md: the dual end point keeps its place for the outstation only once the outstation's address is known, and `client.Accept` over TLS takes one connection at a time, so a silent one delays the next by up to 10 s.
- LIMITATIONS.md: an outstation with user roles refuses a master's restart clear (WRITE of g80v1) unless `SecureAuth.Classify` classifies it.
- SECURITY.md's supported versions name 1.28.x, 1.27.x and 1.26.x.
- INTEROPERABILITY.md, README.md and CONTRIBUTING.md describe the versioned waivers of the interop suite: a known bug of a reference applies to one upstream version, shows as a known difference and fails as stale once it no longer reproduces. They said known bugs were logged, not failed, named the DSC go-dnp3 v0.9.1 bugs that v0.11.0 fixed, and said that nfm-dnp3's defects skip tests. README's comparison table names DSC go-dnp3 v0.11.0, the version tested against.
- INTEROPERABILITY.md records the independent engines per role, as dnp3-interop v0.13.4 records them: five as master (opendnp3, DSC go-dnp3, cB-Sigma dnp3, dnp3py, nfm-dnp3) and four as outstation; dnp3py and nfm-dnp3 are separate code bases by different authors, with only tables of the standard in common.
- TESTING.md describes the soak test and its method (`make soak`, weekly in `Extended`), the tests on linux/386, linux/arm64 and one processor (`make test-386`, `make test-cpu1`) that CI runs on every pull request, the resource budget tests of the outstation and the master's directory listing, the no-resend end-to-end test, and `make examples`. docs/FEATURE-STATUS.md names v1.28.0 and the platforms whose tests CI runs.

### Examples

- Every example checks its own results and exits non-zero when they are not what it expects; `make examples` (CI) also runs the client example against the server example (the client's new `-for` flag).
- New self-contained examples, on loopback: `tls` (mutual authentication), `udp`, `stream` (a byte stream, as serial would be used), `group` (`server.NewGroup`), `dualendpoint` (`client.WithDualEndpoint`) and `sync` (`Client.Sync`).

---

## v1.27.0

**Date:** 2026-12-31
**Previous release:** v1.26.1

`Client.Sync` waits until the `Handler` and the state handler have returned from every response fragment and state change the client queued for them before the call. An application that keeps what its `Handler` is given can call it after `Connect` to have the startup sequence's integrity poll in hand, instead of running an integrity poll of its own (IEEE 1815-2012 clause 5.1.1.2, step 4, asks for one at master startup, which the startup sequence already runs). A `WithPoll` of classes 1, 2, 3 and 0 counts as an integrity poll, and the automatic event poll paces itself on a class bit that stays set. New exported identifier only. The three changes were contributed by @MatthewReed303 ([#99](https://github.com/otfabric/go-dnp3/pull/99), [#100](https://github.com/otfabric/go-dnp3/pull/100), [#101](https://github.com/otfabric/go-dnp3/pull/101)).

### Added

- `(*Client).Sync(ctx)`: returns nil once the notices queued before it were delivered, ctx's error when ctx ends first, an error that matches `dnp3.ErrClosed` when the client is closed first, and one that matches `dnp3.ErrBusy` when it is called from the `Handler`, the state handler or another goroutine on which the library calls the application's code.

### Changed

- A `WithPoll` of `app.ClassHeaders(1, 2, 3, 0)` is an integrity poll (IEEE 1815-2012 clause 5.1.5.2: one READ of g60v2, g60v3, g60v4 and g60v1, qualifier 6, in that order): when it completes, an integrity poll queued for a restart (IIN1.7) or an event buffer overflow (IIN2.3) is skipped, as after `Client.IntegrityPoll`. Before, it was a READ like any other, and the queued integrity poll ran after it. Who notices: an application that counts its outstation's integrity polls.
- The automatic event poll (`WithAutoEventPoll`) paces itself when an outstation goes on reporting events (IIN1.1..1.3) that an event poll does not bring, a class bit that stays set: after an event poll that brought no events while the outstation still reported some, the next automatic event poll waits until the response timeout has passed since, as the automatic time synchronization does for NEED_TIME. Before, each response queued the next event poll back to back (17,000 READs in 1.6 s against a scripted outstation on loopback). An event poll that brings any object (measurements, file or virtual terminal events, security statistics), or leaves no events reported, lifts it. Classes reported while a poll is put off are polled with it. Who notices: an application whose outstation has such a bit, which now sees one event poll per response timeout.

---

## v1.26.1

**Date:** 2026-12-15
**Previous release:** v1.26.0

A patch release with no change to the library: the code of every package is that of v1.26.0. It moves the verification evidence to dnp3-interop v0.13.2, makes the interop suite robust against an opendnp3 defect that failed it once in CI, and corrects SECURITY.md.

### Fixed

- SECURITY.md's supported versions name 1.26.x and 1.25.x; v1.26.0 left 1.26.x out.
- The interop tests that read at once after connecting (`TestClientSeveralOutstations`, `TestClientDefaults`) repeat the READ once, with a response timeout of 6 s. opendnp3 3.1.2 keeps one request received while it transmits, and a second replaces it (dnp3-interop#76). A READ followed by the CONFIRM of the startup null unsolicited response, both received while that response is still being sent, loses the READ: `TestClientSeveralOutstations/opendnp3` failed once in CI with no response within 12 s. The other order loses the CONFIRM and holds the READ for the unsolicited confirm timeout (5 s). INTEROPERABILITY.md describes both.

### Notes

- Interop and conformance move to [otfabric/dnp3-interop v0.13.2](https://github.com/otfabric/dnp3-interop/releases/tag/v0.13.2): the same contract (1.6) and adapters as v0.13.1, with the Debian security updates its base images lack installed in every image (its release scan reports no finding with a fix). `CONFORMANCE_COMMIT` is `7c0739f9`; the digests are in `interop/harness.go`, the Makefile and `.github/workflows/interop.yml`.

### Consumers

- otfabric/dnp3ctl and otfabric/dnp3-interop `own/go-dnp3` (go-dnp3 v1.26.0): not affected; they move to v1.26.1 to stay on the latest release.

---

## v1.26.0

**Date:** 2026-12-14
**Previous release:** v1.25.0

The repository moves to otfabric/engineering policy 1.11 (enforced), after two independent reviews: one of v1.25.0 against policies 1.8 to 1.11, and one of these fixes. This release fixes what they found. An association in the application's code is no longer reclaimed: before, each reclaim left one more goroutine in a `Handler`, a `File` or a decision hook and gave the next association a fresh budget of abandoned decisions, so `WithMaxAssociations` no longer bounded them. The framing errors, decode errors and late responses of a client and a server wait on the security lane, apart from the other metrics and the log, within a share that leaves the other security events their places (OBS-R03). A refusal counted into a batched event that `Close` discarded is counted as discarded. A stream that takes write deadlines and ignores them is closed after twice the write timeout.

This is a minor release under engineering ADR-0021 (a defect remedied: CONC-R02 requirements 3 and 4, the reclaim; requirement 3, the write bound) and ADR-0022 (OBS-R03, the lanes): the behaviour of v1 changes, without an option to restore it. No exported identifier is added or removed; see Upgrading.

## Upgrading

### Breaking

- An association whose goroutine is in the application's code, a `Handler` or `FileServer` method or a `File`'s `Read`, `Write` or `Close`, or with a decision hook call (`WithAuthorizer`, `SecureAuth.Classify`) that has not returned, abandoned at its bound or not, counts as live: it does not give its place to a new master while that code runs, nor while it has an open file, which `WithFileTimeout` (5 minutes by default) closes at the latest, so that `File.Close` runs for an association that still holds its place. Once the code returns, it may give its place as soon as its connection has been gone for `WithAssociationIdleAge`. When no other association may give its place, the new master's frame is dropped, counted and reported as `EventMasterRefused`, as when every place is live. Before (v1.25.0), such an association was reclaimed: its goroutine stayed in the application's code while a new association took its place, so `WithMaxAssociations` did not bound the goroutines in a hung handler, and the new association of the same master started with no abandoned decisions. Who notices: an application whose handler or hook hangs while new masters arrive; they are refused until it returns.
- `Metrics.OnFramingError` and `Metrics.OnDecodeError`, on a client and a server, and `ClientMetrics.OnLateResponse` are called on the security lane: a goroutine of their own, with at most 256 of these calls waiting (of the lane's 1024, the rest kept for a server's `WithSecurityEvents`), counted in the `Security` fields of `Observations` and in its totals. A consumer of the other metrics or of the log that blocks or falls behind no longer delays or drops them. **They run at the same time as the other `Metrics` methods**: a `Metrics` implementation that keeps state across these three and its other methods must synchronize it, or it has a data race. The order of these calls and the other metrics calls and log entries is no longer kept: the debug entry of a frame refused at the association limit and its `OnDecodeError` may arrive either way round. A `WithSecurityEvents` function that blocks now also delays them. Before, they were delivered with the other metrics and the log, one call at a time, and a client's `Security` fields were always zero. Who notices: a `Metrics` implementation with unsynchronized state in these methods, and an application that relies on their order with the other observations.
- A stream that has `SetWriteDeadline` and whose `Write` has not returned within twice the channel's write timeout (10 s, so 20 s) is closed, ending the channel, as a stream without write deadlines is after the write timeout. A stream that honours its deadline fails its write at the write timeout first, as before. Before, a stream that took deadlines and ignored them held the channel's writers until something else closed it. Who notices: an application stream whose `Write` may block longer than that.

### Changed

- `Close` of a server counts every refusal counted into a batched security event it discards (`Observations.SecurityDiscarded`), and a refusal after `Close` is discarded and counted; before, those counted into a discarded batch counted once, and later ones not at all.
- The watchdog's error names the bound it applied (`not done within`).

### Notes

- v1.25.0's per-source shares, association reclaim and FREEZE_AT_TIME shares were made for SEC-R01 ("Network servers bound connections, sessions, …"): without shares, one source holds every place. Its security lane was made under ADR-0022's Consequences, and its correction of `EventMasterRefused.Remote` over UDP, which reported the local address instead of the sender, under ADR-0021 as a fact that reported what did not happen (OBS-R02). Its notes put them together under ADR-0021.
- OBSERVABILITY.md has a [Security-event capacity](OBSERVABILITY.md#security-event-capacity) section (OBS-R03): which lane carries what, admission, saturation, delivery and shutdown. It also corrects two statements. `Close` no longer calls the last state change itself: since v1.24.0 it runs on the dispatcher. Since v1.25.0 the observations no longer share one goroutine. LIMITATIONS.md adds that a client's state changes wait for a blocked `Handler`, and TESTING.md row L7 that late responses are counted.
- Interop and conformance move to [otfabric/dnp3-interop v0.13.1](https://github.com/otfabric/dnp3-interop/releases/tag/v0.13.1) (from v0.12.3): container contract 1.6, DSC go-dnp3 v0.9.1, Go 1.27.5 images. The published images are pinned by multi-arch digest (`interop/harness.go`, Makefile, `.github/workflows/interop.yml`), and `make conformance-image` builds the dnp3c runner from that release (`CONFORMANCE_COMMIT` `fa1f3804`), which fetches Maven Central through Google's mirror of it: from CI runners Maven Central answered 429 Too Many Requests, which failed this PR's dnp3c 3.1r1 level 2 job. The two known bugs of DSC go-dnp3 that the suite logs (FREEZE AND CLEAR, the GET_FILE_INFO name) still reproduce in v0.9.1. README.md, INTEROPERABILITY.md, SECURITY.md and docs/FEATURE-STATUS.md name the new versions.

### Migration

- A `Metrics` that writes shared state in `OnFramingError`, `OnDecodeError` or `OnLateResponse`: guard it with a mutex or atomics, as for any state two goroutines touch.
- A handler or hook that may hang: bound it with the context it is given. An association in it keeps its place until it returns.
- Order between a framing, decode or late-response metric and other observations: correlate by remote address and time, not by order.

### Consumers

The published modules of the otfabric organization whose go.mod requires `github.com/otfabric/go-dnp3`:

- otfabric/dnp3ctl (go-dnp3 v1.25.0): its `Tracer` writes every line under its mutex, and its station's events under the station's, so the framing and decode error lines may now interleave with the others in another order but race with nothing. Its station serves the masters it is given; a station whose handler hangs keeps that master's association, as above.
- otfabric/dnp3-interop `own/go-dnp3` (go-dnp3 v1.25.0): its metrics implement none of the three methods moved to the security lane, and its outstation names its master with `WithMasters`, whose associations are never reclaimed. Not affected.
- Remotely initiated activity: a peer can send malformed frames at will, one framing or decode error each; they take at most 256 places of the security lane and are dropped and counted beyond, so they neither block the protocol nor push out the other security events. A peer cannot make a `Handler`, `File` or decision hook block: whether one blocks is the application's code; while one does, its association keeps its place and new masters are refused and counted, the bound `WithMaxAssociations` sets.

---

## v1.25.0

**Date:** 2026-12-06
**Previous release:** v1.24.1

The outstation gives each source a share of its places. A source is an IPv4 address, an IPv6 /64, or, for every stream without an IP address, one source of its own. Each source holds at most a share of the connections (`WithMaxConnectionsPerSource`) and makes at most a share of the associations (`WithMaxAssociationsPerSource`), an eighth of the total by default, at least 1. A connection beyond its source's share is closed at accept, before its TLS handshake, on every accept path (`Serve`, `Group.Serve`, `ServeByMasterIP`), and `ServeConn` counts its stream against both limits. An association that a master's frame made gives its place to a new master once every place is taken and it has had no live connection for `WithAssociationIdleAge` (a minute, or twice the link keep-alive interval when that is longer): the one live least recently gives it, its buffered events are dropped and counted, and `EventAssociationReclaimed` reports it. One association, and one source, holds at most 2 of the 16 FREEZE_AT_TIME schedules (`WithMaxScheduledFreezesPerAssociation`). The security events wait on a goroutine of their own, with a bound and counts of their own, and refusals of one reason are counted into the event that waits (`SecurityEvent.Count`). `LimitStats` counts what the limits refused and reclaimed.

This is a minor release under engineering ADR-0021: the behaviour of v1 changes, without an option to restore the old behaviour. New exported identifiers only; see Upgrading.

## Upgrading

### Breaking

- Each source holds at most `WithMaxConnectionsPerSource` connections of a server, 2 of the default 16 (an eighth of `WithMaxConnections`, at least 1). A connection beyond it is closed at once, before its TLS handshake, counted (`LimitStats().ConnectionsRefusedPerSource`), logged (`connection refused: limit per source reached`) and reported as `EventConnectionRefused`. This holds for `Server.Serve`, `ListenAndServe`, `Group.Serve` and `ServeByMasterIP`, whatever the connection's master address, TLS session or secure authentication. A server's share counts the connections of its own accept paths and of every `Group` it is in together. Before, one source could hold every connection up to `WithMaxConnections`. Who notices: several masters that connect from one address (behind one NAT address or gateway, or on the loopback address in tests), and a master that opens more than 2 connections at once.
- `Server.ServeConn` and `Group.ServeConn` count their stream against `WithMaxConnections` and the share of its source, as an accepted connection does; every stream whose remote address is nil or not an IP address (a serial line, a pipe) is of one and the same source. A stream beyond either is closed at once and `ServeConn` returns an error that matches `dnp3.ErrRefused`. Before, a `ServeConn` stream took a place of `WithMaxConnections`, so that accepted connections were refused while it was served, but was never refused itself. Who notices: an application that serves more than 2 serial lines or pipes on one server (raise `WithMaxConnectionsPerSource`, and `WithMaxConnections` when it is reached), and one whose `ServeConn` streams and accepted connections together reach `WithMaxConnections`: a stream is refused where only an accepted connection was before.
- Each source makes at most `WithMaxAssociationsPerSource` associations, 2 of the default 16: the frame of a new master from a source that holds its share is dropped, counted (`LimitStats().AssociationsRefusedPerSource`) and reported as `EventMasterRefused`. An association is charged to the source of the connection whose frame made it, or to the source of the datagram over `ServeUDP`, `ServeUDPTo` and `ServeUDPFixed`, until it ends. A connection or datagram of another source moves no charge while the association is live. Once it has been idle for its own source for `WithAssociationIdleAge` and its master is live from another source (a stream connection bound to it, or, over UDP, a source with room that sent a datagram for it within the idle age, the most recent first, of the 16 it remembers), it is charged to that source instead of giving its place, when that source has room in its share of the associations and of the FREEZE_AT_TIME schedules; when a place is needed, a source at its share is given that room if its association that may be idle first is idle and follows its own master elsewhere. The associations of `WithMasters` are charged to no source. Before, one source could make every association up to `WithMaxAssociations`. Who notices: more than 2 master link addresses that reach the outstation from one address without `WithMasters`.
- An association that a master's frame made no longer lasts until `Close` whatever happens. When a new master needs a place, every place is taken, and an association has had no live connection for `WithAssociationIdleAge` (over UDP: its master has not been heard for that long), the one live least recently ends and gives its place: its buffered events are dropped and counted (`EventAssociationReclaimed` with `DroppedEvents`, `LimitStats().AssociationsReclaimed` and `EventsDropped`), and its FREEZE_AT_TIME schedules end. Live means a connection of the source the association is charged to, or over UDP a datagram from that source: a connection or datagram of another source does not keep it. An association with a live connection, or one live within the idle age, never gives its place; a source that holds its share and makes a new master gives its own association that is idle longest, if one is idle; when an association gives its place, its master's sessions on every connection are removed, so that the master's next frame on a connection makes a new association or is refused and reported, never goes to the ended one; a frame in flight as it ends is lost, as one in flight when a connection breaks; when none may, the new master's frame is dropped at once, as before. While places are free nothing changes, except that a source at its share that makes a new master gives its own association that has been idle longest, if one has been idle for the idle age. The idle age is a minute, or twice `Link.KeepAlive` when longer (2 minutes with the default `Link`), at least `MinAssociationIdleAge`, a second, and at most `MaxAssociationIdleAge`, 24 hours. Before, an association lasted until `Close`, with its events, and once every place was taken every new master was dropped until `Close`. Who notices: an application without `WithMasters` whose masters stay away longer than the idle age while other masters take every place, and that expects their buffered events when they return. The associations of `WithMasters` never give their place: name the masters whose events must be kept across outages with `WithMasters`.
- One association holds at most `WithMaxScheduledFreezesPerAssociation` FREEZE_AT_TIME schedules, 2 by default, of the 16 of `MaxScheduledFreezes`, and so does one source across the associations its frames made. A request beyond either is refused with IIN2.2 (PARAMETER_ERROR), as one beyond `MaxScheduledFreezes` is. A schedule that a request of another association replaces moves to it. Before, one association could hold all 16. Who notices: a master that keeps more than 2 schedules waiting at once.
- `WithSecurityEvents` is called on a goroutine of its own, with at most 1024 events waiting apart from the log entries and metrics calls: the order of an event and a log entry or metrics call is no longer kept. `EventConnectionRefused` and `EventMasterRefused` take one place per reason: while one waits, the next refusals of the same kind and reason are counted into it (`SecurityEvent.Count`) and it carries the latest one's `Connection`, `Remote` and `Master`. Before, they were delivered with the log entries and metrics calls, one event per refusal, and dropped with them when 1024 waited. Who notices: an application that counts refusals by counting events (sum `Count`), or that relies on the order of security events and log entries.
- `EventMasterRefused` over `ServeUDP`, `ServeUDPTo` and `ServeUDPFixed` carries in `Remote` the sender of the datagram whose frame was refused, the address its source is taken from. Before, it carried the local address of the `net.PacketConn`, as the other events of that channel still do. Who notices: an application that reads `Remote` of that event over UDP.

A share bounds one source, not one host or one party: a host with addresses in several sources (several IPv4 addresses, or IPv6 addresses in several /64 prefixes) holds a share in each, and the masters behind one NAT address, or one NAT64 /64, share one.

No option restores an unshared limit: the shares are below their total whenever the total is above 1, no value of `WithAssociationIdleAge` turns the reclaim off, and none keeps an association that a master's frame made until `Close` once its place is needed. The places of a server are shared by its masters; without shares, one source can hold them all.

### Migration

- Several masters that connect from one address: raise the shares, up to one below the total:

  ```go
  srv, err := server.New(
  	server.WithMaxConnections(16), server.WithMaxConnectionsPerSource(8),
  	server.WithMaxAssociations(16), server.WithMaxAssociationsPerSource(8),
  )
  ```

- Masters whose events must be kept however long they are away: name them with `WithMasters`. Their associations exist from `New` until `Close`, are charged to no source and never give their place. For the others, `WithAssociationIdleAge` sets how long an association without a live connection keeps its place once places are needed, from `server.MinAssociationIdleAge` to `server.MaxAssociationIdleAge`.
- Serial lines or pipes served with `ServeConn`: they are one source; raise `WithMaxConnectionsPerSource` (and `WithMaxConnections`) to the number served at once, and handle the error, which matches `dnp3.ErrRefused`, of a stream beyond them.
- A master that keeps more than 2 FREEZE_AT_TIME schedules: `WithMaxScheduledFreezesPerAssociation(n)`, n below `MaxScheduledFreezes`.
- Read what the limits did with `Server.LimitStats` and `Group.LimitStats`, and from the security events: `EventConnectionRefused` and `EventMasterRefused` (sum `Count`), `EventAssociationReclaimed` (`DroppedEvents`). `Observations` counts the security events apart (`SecurityDelivered`, `SecurityDropped`, `SecurityDiscarded`), and among the totals.

### Consumers

The published modules of the otfabric organization whose go.mod requires `github.com/otfabric/go-dnp3`:

- otfabric/dnp3ctl v0.17.2 (go-dnp3 v1.23.0): builds unchanged against this release; its tests pass with `-race`. Its station serves serial ports with `ServeConn` (now counted against `WithMaxConnections` and one shared source) and passes `--max-connections` to `WithMaxConnections`, whose share per source follows from it (an eighth, at least 1). A station that several masters reach from one address at once needs a per-source option of its own; it has none yet.
- otfabric/dnp3-interop `own/go-dnp3` (go-dnp3 v1.23.0): builds unchanged against this release; its tests pass with `-race`. Its outstation names its master with `WithMasters` (charged to no source, never reclaimed) and reads only `EventAuthentication`, which is not batched. Not affected.
- In this repository: the interop suite (`-tags=interop`, against the dnp3-interop reference images) passes; the e2e suites whose masters all connect from the loopback address set `WithMaxConnectionsPerSource`.

## Changes

### Changed

- server: each source (an IPv4 address, an IPv6 /64, one for every stream without an IP address) holds a share of the connections, counted at accept before the TLS handshake on every accept path and for `ServeConn`, and of the associations, charged to the source of the connection or datagram whose frame made each.
- server: an association that a master's frame made gives its place to a new master once every place is taken, or to a new master of its own source once that source holds its share, and it has had no live connection for `WithAssociationIdleAge`, least recently live first; its buffered events are dropped and counted, its source's charge and its FREEZE_AT_TIME schedules are given back. A new master for whom no place may be given is refused at once.
- server: each association and each source holds a share of the FREEZE_AT_TIME schedules.
- server: the security events are delivered on a goroutine of their own, bounded and counted apart; refusals are counted into the event of their reason that waits.

### Added

- server: `WithMaxConnectionsPerSource`, `WithMaxAssociationsPerSource`, `WithAssociationIdleAge`, `MinAssociationIdleAge`, `MaxAssociationIdleAge`, `WithMaxScheduledFreezesPerAssociation`, `LimitStats`, `Server.LimitStats`, `Group.LimitStats`, `EventAssociationReclaimed`, `SecurityEvent.Count`, `SecurityEvent.DroppedEvents`.
- `dnp3.Observations`: `SecurityDelivered`, `SecurityDropped`, `SecurityDiscarded`.
- internal/logx: `Lane.TryAdd`.

### Tests

Fail on v1.24.0, whose server v1.24.1 left unchanged (v1.24.1 changed only the client) (run there with the new identifiers stubbed: the options do nothing, `LimitStats` is zero, one event per refusal):

- server, connections: `TestConnectionPlacesShareOfSource` (connections 3 to 16 of one source served), `TestConnectionPlacesSources` (IPv4 with and without IPv6 mapping, IPv6 /64, no address: the second connection of a source served), `TestConnectionPlacesSmallLimits` (limits 2 and 3), `TestConnectionPlacesShareOnEveryAcceptPath` (`Serve`, `Group.Serve`, `ServeByMasterIP` to a server and to a group, each plain and while a TLS handshake is pending: the connection beyond the share not closed at once), `TestGroupServeConnShare`, `TestSourceSharesAfterSecureAuthentication` (the share holds for masters that secure authentication verified).
- server, associations: `TestAssociationPlacesShareOfSource` (masters 3 and 4 of one source served), `TestGroupAssociationShareIsPerServer`, `TestDatagramAssociationsShareAndReclaim` (`ServeUDP`), `TestAssociationReclaimNotBeforeIdleAge` (a source that keeps reconnecting does not end an association younger than the idle age; a place is given after it), `TestAssociationReclaimLeastRecentlyLive`, `TestAssociationReclaimDropsEventsAndSchedules` (the new master not served; dropped events counted).
- server, FREEZE_AT_TIME: `TestFreezeSchedulesShare` (a third schedule of one association accepted), `TestFreezeSchedulesShareWithMasters`.
- server, security events: `TestSecurityEventsAdmittedPastOrdinaryObservations` (an event not delivered while the metrics are blocked), `TestSecurityLaneBoundedAndCountedApart`, `TestRefusalEventsBatchedByReason` (one event per refusal).
- server, options: `TestShareOptions`, `TestAssociationIdleAgeOption`, `TestSourceOf`.

Added for behaviour that an earlier revision of this change got wrong; each failed on that revision when it was added (a test that uses an identifier its fix added is given with a measurement instead):

- server, associations: `TestAssociationsNotKeptLiveByAnotherSource` and `TestDatagramAssociationsNotKeptLiveByAnotherSender` (a connection or datagram of another source does not keep an association live), `TestAssociationChargeFollowsMasterToNewSource`, `TestSourceAtShareGivesItsOwnIdlePlace`, `TestDatagramMasterHeardKeepsPlaceWhateverOtherSendersSend` and `TestDatagramChargeNotMovedByAnotherSource` (a master heard over UDP keeps its place whatever another source sends or binds for it), `TestReclaimedAssociationLeavesNoSession`, `TestDefaultIdleAgeBounded`, `TestFreezeNotOwnedByEndedAssociation`, `TestGroupConnectionsCountInServerShare`, `TestFollowKeepsSourceWithinShare` (a charge that follows a master to the source of a new master leaves that source within its share), `TestDatagramChargeFollowsMasterBackDespiteSourceAtShare`, `TestDatagramHistoryKeptWhenChannelEnds`, `TestSourceGivenRoomByFollowKeepsItsOther`, `TestDatagramFollowsAnyRecentSourceWithRoom`, `TestDatagramFollowsSourceThatGainedRoom` (a source at its share when the master was heard is followed once it has room), `TestRefusedMasterCostBounded` (past the idle age, a master refused per source or for the total visits none of the associations that a stream connection of their source keeps live), `TestReclaimAfterEachConnectionEndVisitsFew` (when the connections of a full server end one after another, each new master that takes the place of the one idle for the idle age visits at most 2 associations), `TestStreamLiveAssociationsNotVisited` (an association live again by a stream of its source, after its master reconnected or its charge followed it, is visited at most once), `TestShareOptions` (with `WithMasters`, where no share applies, `WithMaxAssociationsPerSource` is not checked against the total), `TestFollowMakesRoomInTargetSource` (an idle association whose master is live from a source at its share follows it there once that source's idle association follows its own master elsewhere, instead of giving its place). Measured with `associate` called directly, at `WithMaxAssociations(65000)` and `WithAssociationIdleAge(server.MinAssociationIdleAge)`, every place taken by an association that a stream connection of its source keeps live, after the idle age (darwin/arm64, Go 1.27.4): a refused frame of a new master took 1.6 to 11 µs, averaged over 50 (two runs), with the default share (8125) or a share of 64, refused per source or for the total; the previous revision of this change took 7 µs to 1.1 ms. Once 1000 of those connections had ended and the idle age passed, each of 1000 new masters that took a place took 15 µs; the previous revision took 10.9 ms. Earlier revisions, measured before the idle age passed, took up to 10.7 ms per refused frame, and one up to 38 s at 32768 associations.

Added to cover a check that had no test; each fails when the check it covers is removed:

- server, associations: `TestChargeDoesNotFollowBeyondSourceFreezeShare` (a charge does not follow its master to a source whose share of FREEZE_AT_TIME schedules it would exceed), `TestDatagramChargeMovesWhenHeardWhileIdle` (an association idle by its source moves at once to the source its master is heard from, and gives its place there once idle), `TestConnectionEndAfterRefusalGivesPlace` and `TestSourceConnectionEndAfterRefusalGivesPlace` (after a refusal past the idle age, the end of a connection lets a new master have its place after the idle age), `TestNewMasterRefusedAfterPlacePasses` (a new master that a follow leaves without room is refused once the bound of passes is spent, and no association ends), `TestHeardSourcesIgnoredAndBounded` (16 other sources remembered, the least recently heard forgotten first; none for a frame of the association's own source or of one that ended), `TestSessionAttachedAfterReclaim` and `TestSessionAttachedAfterChannelEnded` (a session made as its association or its channel ends is removed, or not recorded), `TestGroupConnectionRefusedByLaterServerGivesPlacesBack` (a group connection refused by one of its servers gives back the places the others took).

Pass on v1.24.0 as well, and keep what it did: `TestAssociationsOfWithMastersNeverReclaimed` (the associations of `WithMasters` keep their place and their events; no association ever gave its place before), `TestAssociationsKeptWhilePlacesFree` (while places are free, an association whose master left long ago keeps its place and its events).

Changed: the tests and e2e suites whose masters share one source (the loopback address, a pipe) set `WithMaxConnectionsPerSource`, `WithMaxAssociationsPerSource` or distinct sources; the FREEZE_AT_TIME tests that hold many schedules set `WithMaxScheduledFreezesPerAssociation(15)`; the accept-loop refusal tests sum `SecurityEvent.Count`.

### Docs

- `WithMaxConnections`, `WithMaxAssociations`, `MaxScheduledFreezes`, `ServeConn`, `Group.ServeConn`, `ServeUDP`, `WithSecurityEvents`, `EventConnectionRefused`, `EventMasterRefused`: the shares and the reclaim.
- API.md, ARCHITECTURE.md, ERRORS.md, LIMITATIONS.md, OBSERVABILITY.md, SECURITY.md, TESTING.md, docs/api.
- SECURITY.md: 1.25.x and 1.24.x are the supported versions.

---

## v1.24.1

**Date:** 2026-12-06
**Previous release:** v1.24.0

`Client.Close` abandons the pending `Accept` of an opener of `client.Accept` whatever ended the client's last attempt, and a connection that `Accept` returns once no attempt will take it is closed. In v1.24.0 this held only when an attempt was in progress at `Close`: when the last attempt had ended by its own context (a `Connect` whose context expired before the outstation connected), a connection the pending `Accept` returned stayed open after `Close`, and one it had returned before `Close` was not counted.

## Upgrading

### Changed

- After `Client.Close`, a connection the pending `Accept` of an opener of `client.Accept` returns is closed, also when the client's last attempt ended by its own context. Before, that connection stayed open.
- A connection the pending `Accept` returned while no attempt was waiting is held by the `Accept`'s goroutine until the next attempt takes it. At `Close` that goroutine is counted as abandoned (`Abandoned` 1 more; `AbandonedRunning` until it has closed the connection), and the connection is closed. Before, the goroutine had ended, uncounted, and the connection stayed open. Who notices: an application that checks `Abandoned() == 0` after `Close` with an `Accept` opener; `AbandonedRunning()` comes down to 0 once the connection is closed.

No option restores the old behaviour: a connection left open after `Close` is the defect, and ADR-0021 Decision 3 does not permit an option that brings it back. No exported identifier changes.

### Migration

- None for most applications. One that counts on `Abandoned() == 0` after `Close` with an `Accept` opener checks `AbandonedRunning() == 0` instead, once the application has closed its listener.

### Consumers

The published modules of the otfabric organization whose go.mod requires `github.com/otfabric/go-dnp3`:

- otfabric/dnp3ctl v0.17.2 (go-dnp3 v1.23.0; v1.24.0 in its open PR #68): builds unchanged against this release; its tests and e2e suite pass with `-race`. Its `--listen` opener (`internal/dnp/conn.go`) wraps `client.Accept` and passes the attempt's context on; `Session.Close` closes its listener right after `Client.Close`, and it does not read `Abandoned`. A connection that arrives after a `--listen` attempt timed out is now closed at `Close`. Not otherwise affected.
- otfabric/dnp3-interop `own/go-dnp3` (go-dnp3 v1.21.1 on main; v1.24.0 in its open PR #103): does not use `client.Accept`. Not affected.
- In this repository: the interop fixture, the conformance device and the examples are unchanged.

Correction to v1.24.0: its notes (Upgrading, Breaking; Changes, Fixed) and the documentation of `client.Accept` said that `Client.Close` counts the pending `Accept` as abandoned and that a connection it returns after `Close` is closed. When the client's last attempt had ended by its own context, the connection was not closed, and one returned before `Close` was not counted. Fixed in this release.

## Changes

### Fixed

- client: the pending `Accept` of an opener of `client.Accept` holds the connection it returns until an attempt takes it; once the client is closed it closes the connection instead, whatever ended the last attempt (`client/udp.go`). Its goroutine is counted in the client's `Abandoned` and `AbandonedRunning` until it ends.

### Tests

- client: `TestAcceptConnClosedWhateverEndedTheLastAttempt` (C11): the last attempt ends by its own context; a connection the `Accept` returns after `Close`, or returned before `Close`, is closed, `Abandoned` is 1 and `AbandonedRunning` comes down to 0. At v1.24.0 the connection is open 2 s after `Close` in both cases.
- internal/workers: `TestDetached` also checks `Closed`.

### Docs

- `client.Accept`, `Client.Close` (docs/api/client.md): the pending `Accept` is abandoned whatever ended the last attempt.
- TESTING.md: row C11.

---

## v1.24.0

**Date:** 2026-12-05
**Previous release:** v1.23.0

`Close` of a client, a server or a `Group` no longer runs the application's code on its caller's goroutine without a bound: the `Close` of the application's listeners and streams, and the client's last state change, run on goroutines of their own that `Close` waits for within `WithCloseTimeout`, and one that blocks is counted as abandoned. The decision hooks, the server's `WithAuthorizer` and `SecureAuth.Classify` and the client's dual end point `allow`, run on a goroutine of their own within a bound of the library's (`WithDecisionTimeout`, 5 s by default): a hook that does not return by then fails closed. `Close` called from the application's code recognises that code by the function the library entered it through, not by goroutine IDs, and counts the caller as abandoned until it returns. `AbandonedRunning` counts the abandoned goroutines that have not ended. `Database.Add` of a point invalidates a `Batch` whose function started before it, and a commit that changes only the time of a point (such as `FREEZE_CLEAR` of a counter at 0) no longer refuses a `Batch`. A client's metrics of a request and its response come in the order the protocol made them: a response's `OnFragmentReceived` before its request's `OnRequestDone`.

This is a minor release under engineering ADR-0021: the behaviour of v1 changes to fix demonstrated concurrency defects, without an option to restore the old behaviour. New exported identifiers only; see Upgrading.

## Upgrading

### Breaking

- `Server.Close` calls the `Close` of the application's listeners (`Serve`, `Group.Serve`) and of the streams given to `ServeConn` on goroutines of their own, and waits for them within `WithCloseTimeout`, while it closes the rest. One that has not returned by then is abandoned and counted. The same holds for `Client.Close` and the stream of a `StreamOpener` or the dual end point's listener (`WithDualEndpoint`). Before, they were called on `Close`'s goroutine, one after the other and without a bound. Who notices: an application whose listener or stream `Close` blocks (`Close` now returns, and `Abandoned` counts it), and one that relied on the order of the closes.
- `Group.Close` waits for the goroutines of its accepted connections, their TLS handshakes (the callbacks of the application's `tls.Config`) and serving them, within the longest `WithCloseTimeout` of its servers, and counts those it leaves in the new `Group.Abandoned`. Before, it waited for them without a bound. Who notices: an application whose `tls.Config` callback blocks.
- `Close` called from the application's code (a `Handler` method, a decision hook, the state handler, the logger, metrics, `WithSecurityEvents`) counts the goroutine it is called on as abandoned: `Abandoned` is 1 more, and `AbandonedRunning` counts it until that code returns. Called from such code of another client or server, `Close` likewise does not wait for a goroutine of its own that is in the application's code once the others have ended, and counts it. Before, it did not wait for its own goroutine, recognised by goroutine ID, and did not count it. Who notices: an application that checks `Abandoned() == 0` after a `Close` from a callback.
- The client's last state change, `StateDisconnected` on `Close`, is delivered by the goroutine that delivers every notice, after the earlier ones, and `Close` waits for it within `WithCloseTimeout`. Called from the `Handler` or the state handler, `Close` returns first and the change follows once the handler returns. Before, the state handler's last call ran on `Close`'s goroutine without a bound. Who notices: a state handler that blocks on `Close` (it is now abandoned and counted), and one that relied on being called on `Close`'s goroutine.
- `WithAuthorizer` and `SecureAuth.Classify` are called on a goroutine of their own, which the master's association waits for at most `server.WithDecisionTimeout` (default `dnp3.DefaultDecisionTimeout`, 5 s; at most `dnp3.MaxDecisionTimeout`, 1 min). A call that has not returned by then refuses the request as a refusal of the hook does, with an error that matches `dnp3.ErrDecisionTimedOut` (a `*dnp3.DecisionError`): in the `EventDecision` of `WithSecurityEvents` for the `Authorizer`, in the `EventRoleDecision`, wrapped in `ErrRoleRefused`, for `Classify`. Until that call returns, the same master's next requests are refused without calling the hook. A late answer is discarded and counted (`Server.DecisionStats`). The `Authorizer`'s context has a deadline at that bound. Before, both ran on the association's goroutine without a bound, and the context had no deadline. Who notices: an `Authorizer` or `Classify` that takes longer than 5 s, such as one that asks a remote policy service.
- The client's `WithDualEndpoint` `allow` is bounded by `client.WithDecisionTimeout` alike: a call that has not returned by then refuses and closes the connection, and keeps its place among the 8 decisions in progress, and its source's, until it returns. Before, the connection waited for `allow` without a bound. Who notices: an `allow` that takes longer than 5 s.
- An `Authorizer` that calls `runtime.Goexit` refuses its request: the request is answered as refused (`NOT_AUTHORIZED` for a control), and the `EventDecision` carries `dnp3.ErrCallbackExited`. Before, the request was left unanswered and `EventCallbackExited` was reported. Who notices: a test whose `Authorizer` calls `t.FailNow`.
- A listener `Close` that calls `runtime.Goexit` ends the goroutine `Close` started for it, not the caller's: `Server.Close` and `Group.Close` return. Before (since v1.21.1), the goroutine of `Close` ended once the rest was closed.
- `client.WithCloseTimeout` and `server.WithCloseTimeout` take at most `MaxCloseTimeout`, 1 minute: a longer duration makes `New` fail with `dnp3.ErrInvalidOption`. Before, any positive duration was taken. Who notices: an application that passes a longer duration, such as `time.Hour` to have `Close` wait for its handlers.
- `Client.Close` no longer waits for the pending `Accept` of an opener of `client.Accept` on the application's listener: it counts its goroutine as abandoned at once (`Abandoned`; `AbandonedRunning` until the application closes the listener). Before, that goroutine outlived `Close` without being counted. Who notices: an application that checks `Abandoned() == 0` after `Close` with an `Accept` opener.
- `Server.Close` waits, within `WithCloseTimeout`, for a `FREEZE_AT_TIME` whose time came before `Close`, and no freeze commits after `Close` returns. Before, a freeze that had passed its check could commit after `Close` returned.
- `Database.Add` of a point (a new index, or one that replaces a point) invalidates a `Batch` whose function started before it and that updates that point: the commit is refused with `ErrBatchInvalidated`, also when the function staged its update after the `Add`. Before, only an `Add` after the update was staged was detected, and the commit applied a value computed from the replaced point. Who notices: an application that replaces points while `Batch` functions update them.
- A commit refuses a `Batch` with `ErrBatchConflict` only when it changed the value or the flags of a point the `Batch` updates since its function started: what the function could have read of the point. A commit that changes only the time of a value does not, such as a `FREEZE_CLEAR` of a counter at 0 or a `Database.Update` with the same value and flags. Before, every commit that updated the point refused the `Batch`. A `Batch` that updates a counter a master may clear (`FREEZE_CLEAR`) is still refused at each clear that changes the counter: update such a counter with `Database.Update`, or with a short function run again on `ErrBatchConflict`. Who notices: an application that counted on `ErrBatchConflict` for a commit that changed only the time.
- A client hands each call of its metrics to the observation goroutine when the protocol makes it. Of a request, `RequestMetrics.OnRequest`, the request's `OnFragmentSent`, the `OnFragmentReceived` of each fragment of its response and `RequestMetrics.OnRequestDone` come in that order. Before, the calls of a request waited until it released its turn and send lock, and those of a received fragment until the receiving goroutine had finished with it: a response's `OnFragmentReceived` could come after its request's `OnRequestDone`, and before the request's `OnFragmentSent`. Who notices: an application that matches a response to its request by the order of these calls, such as one that reads a control's response IIN from `OnFragmentReceived`; it no longer needs to wait for a later call.

No option restores the old behaviour: application code that runs on `Close`'s goroutine or on an association's goroutine without a bound is the defect (CONC-R01, CONC-R02), and ADR-0021 Decision 3 does not permit an option, value or zero value that brings it back. `WithCloseTimeout` and `WithDecisionTimeout` have an upper bound, and no value makes either unbounded.

### Migration

- An `Authorizer`, `Classify` or `allow` that needs more than 5 s: raise the bound, up to 1 minute, and read the counts:

  ```go
  srv, err := server.New(server.WithAuthorizer(auth), server.WithDecisionTimeout(20*time.Second))
  // ...
  st := srv.DecisionStats().Authorizer // Running, Abandoned, AbandonedTotal, Late, NotCalled
  ```

- An error of a decision made without the hook matches `dnp3.ErrDecisionTimedOut`; `errors.As` gives the `*dnp3.DecisionError` with the hook's name, its bound, and `NotCalled` when the hook was not called because a late call of it still ran.
- An application that passed `WithCloseTimeout` above 1 minute passes `server.MaxCloseTimeout` or `client.MaxCloseTimeout`, and handles what `Close` abandons: `AbandonedRunning()` is 0 once every abandoned goroutine has left the application's code.
- An application that checks `Abandoned() == 0` after a `Close` from a callback expects 1, or checks `AbandonedRunning() == 0` once the callback has returned.
- A `Batch` that updates a counter a master clears with `FREEZE_CLEAR`: use `Database.Update` for that counter, or keep the function short and run it again on `ErrBatchConflict`, a bounded number of times.
- An application that replaces points (`Database.Add` of an existing index) while `Batch` functions update them handles `ErrBatchInvalidated`: it reads the new point, and runs the function again if it should.

### Consumers

The published modules of the otfabric organization whose go.mod requires `github.com/otfabric/go-dnp3`:

- otfabric/dnp3ctl v0.17.2 (go-dnp3 v1.23.0): builds unchanged against this release; its tests pass with `-race`. Its `--dual-endpoint-allow` check (`internal/dnp/monitor.go`) compares the address with prefixes and returns at once, far within the decision bound. It does not use `WithAuthorizer`, `SecureAuth.Classify`, `WithCloseTimeout` or `Batch`, and does not read `Abandoned`. Its serial ports (`ServeConn`) and the listeners of `client.Accept` are now closed off `Close`'s goroutine, within the bound. Not affected.
- otfabric/dnp3-interop `own/go-dnp3` (go-dnp3 v1.21.1 on main; v1.23.0 in its open PR #100): builds unchanged against this release; its tests pass with `-race`. It does not use `WithAuthorizer`, `Classify`, `WithDualEndpoint`, `WithCloseTimeout` or `Batch`. It reads a control's response from the metrics; dnp3-interop #102 makes it accept either order of the response's `OnFragmentReceived` and the request's `OnRequestDone`. Not otherwise affected.
- In this repository: the interop fixture, the conformance device and the examples are unchanged.

Correction to v1.22.0: its Consumers entry said that the tests and e2e suite of dnp3ctl v0.17.1 pass with `-race`. They did not: `TestOneShotSendsOnlyItsRequest` (and, with a slower delivery, `TestClearNeedTime`) read the station's events before the observation goroutine delivered them. dnp3ctl v0.17.2 (#67) waits for them (`stationtest.Station.Sync`). Also, otfabric/dnp3-interop `own/go-dnp3` read a control's response IIN from the metrics as soon as the control returned, and could miss a refusal; that is fixed in dnp3-interop #100.

## Changes

### Fixed

- server, client: `Close` calls the `Close` of the application's listeners and streams on goroutines of its own, within `WithCloseTimeout`, and counts one that blocks as abandoned; `Group.Close` bounds its wait for the TLS handshakes of its accepted connections.
- client: the last state change on `Close` is delivered by the goroutine that delivers every notice, within `WithCloseTimeout`.
- server, client: `WithAuthorizer`, `SecureAuth.Classify` and the dual end point's `allow` are bounded by `WithDecisionTimeout` and fail closed at the bound, on timeout, panic, `runtime.Goexit` or refusal; a late answer is discarded and counted; a hook's call keeps its capacity until it returns.
- server, client, internal/logx: `Close` from the application's code is recognised by the frame of the function the library entered that code through (internal/appframe), not by goroutine IDs parsed from `runtime.Stack`, and its caller is counted as abandoned.
- client: the goroutine of a pending `Accept` of an opener of `client.Accept` is counted as abandoned at `Close`.
- server: a `FREEZE_AT_TIME` that is due commits before `Close` returns, or not at all.
- client: the metrics of a request and of its response are handed to the observation goroutine when the protocol makes them, in that order, instead of after the turn, the send lock or the receiving goroutine is released; the application's methods still run only on the observation goroutine, and the hand-over waits for nothing.
- server: `Database.Add` numbers the point it adds as a commit, so that a `Batch` whose function started before it is invalidated; a commit that changes only the time of a point refuses no `Batch`.

### Added

- `dnp3.DefaultDecisionTimeout`, `dnp3.MaxDecisionTimeout`, `dnp3.ErrDecisionTimedOut`, `dnp3.DecisionError`, `dnp3.DecisionStats`.
- server: `WithDecisionTimeout`, `MaxCloseTimeout`, `Server.DecisionStats`, `ServerDecisionStats`, `Server.AbandonedRunning`, `Group.Abandoned`, `Group.AbandonedRunning`.
- client: `WithDecisionTimeout`, `MaxCloseTimeout`, `Client.DecisionStats`, `Client.AbandonedRunning`.
- internal/appframe: the functions through which the library enters the application's code, recognised by their frames; internal/decision: the bounded call of a decision hook; internal/workers: `Detached`, and `Group.WaitUntil`, `Group.Left` and the count of goroutines in the application's code.

### Tests

Fail on v1.23.0 (run there with the new identifiers stubbed):

- `TestNoGoroutineIdentity` (root; library code recognises goroutines by goroutine IDs parsed from `runtime.Stack`, 9 sites).
- server: `TestBatchReplacedPointInvalidated` (C8; the Batch returns nil and the value is 8, computed from the replaced point), `TestBatchFreezeClearOfZeroCounterNoConflict` (C8; refused with `ErrBatchConflict`), `TestBatchRepeatedFreezeClearsLeaveCounterBatches` (C8; 50 of 50 Batches refused), `TestCloseBoundedWhileStreamCloseBlocks`, `TestCloseBoundedWhileListenerCloseBlocks` (C11; `Close` waits in the application's `Close`), `TestGroupCloseBoundedWhileTLSCallbackBlocks` (C11; `Group.Close` does not return while a TLS callback blocks), `TestCloseWaitsForScheduledFreeze` (C11; `Close` returns while a due freeze waits to commit), `TestAuthorizerBoundedByDecisionTimeout`, `TestClassifyBoundedByDecisionTimeout` (C11; the request is not answered while the hook blocks), `TestCloseTimeoutOption` (`WithCloseTimeout` above 1 minute accepted), `TestCloseFromHandler`, `TestGroupCloseFromMember`, `TestCloseFromAuthorizer` (C4; `Abandoned` 0), `TestAuthorizer_FailuresRefuse` (C10; the request of an `Authorizer` that calls `runtime.Goexit` is not answered), `TestListenerCloseGoexit` (C10; `Close` does not return).
- client: `TestCloseBoundedWhileStateHandlerBlocks`, `TestCloseBoundedWhileStreamCloseBlocks`, `TestCloseBoundedWhileDualListenerCloseBlocks` (C11; `Close` does not return), `TestAcceptCountedAtClose` (C11; the `Accept` goroutine outlives `Close`, `Abandoned` 0), `TestDualAllowBoundedByDecisionTimeout` (C11; the connection is held while `allow` blocks), `TestCloseAndDecisionTimeoutOptions` (`WithCloseTimeout` above 1 minute accepted), `TestCloseFromHandler` (C4; `Abandoned` 0), `TestCloseFromDualAllow` (C4; `Close` from `allow` waits for its own decision), `TestMetricsInProtocolOrder` (C8; with the receiving goroutine held after handing the response to its request, the metrics are `sent READ`, `done READ`: the response's `OnFragmentReceived` comes after the request ended; run at v1.23.0 with the same test hook added).

Also: `TestBatchFreezeClearOfNonzeroCounterConflicts` (server: a clear that changes a counter still refuses a Batch that spans it; passes on v1.23.0 as well), `TestRestartFromRestartHandler` (server, C2), `TestSameReading`, `TestDecisionTimeoutOption` (server), `TestAcceptConnAfterCloseIsClosed` (client), `TestDecide`, `TestDecisionErrorText` (internal/decision), `TestInside`, `TestFramesNotInlined` (internal/appframe), the tests of `WaitUntil`, `Left` and `Detached` (internal/workers); `TestLaneCloseFromObservation` (internal/logx) now expects its caller counted as abandoned. `TestBatchConflictOneCommits` makes each commit change the binary's value, so that it still conflicts; `TestCloseBoundedWhileHandlerBlocks`, `TestObservationsBoundedAndCounted` (server) and `TestCloseAbandonsBlockedMetrics` (client) also check `AbandonedRunning`.

### Docs

- `dnp3.Metrics`, `ClientMetrics.OnTaskDropped`, `ClientMetrics.OnLateResponse`: the order of a request's metrics; when the client metrics are called.
- `Close`, `Abandoned`, `WithCloseTimeout`, `WithStateHandler`, `Handler`, `WithAuthorizer`, `SecureAuth.Classify`, `WithDualEndpoint`, `Accept`, `Database.Add`, `Database.Batch`, `ErrBatchConflict`, `ErrBatchInvalidated`, `ErrDecisionEnded`: the bounds, the counts and the conflict rule.
- API.md, ARCHITECTURE.md, ERRORS.md, LIMITATIONS.md, OBSERVABILITY.md, SECURITY.md, docs/api; TESTING.md rows L10, C2, C4, C8, C10, C11.
- SECURITY.md: 1.24.x and 1.23.x are the supported versions.

---

## v1.23.0

**Date:** 2026-12-05
**Previous release:** v1.22.0

The function of `server.Database.Batch` runs without the database locked. Before, it ran with the database's write lock held: a function that blocked held every master's READ and every other update, and one that called `Database.Get`, `Update` or `Batch` deadlocked the outstation. The function now stages its updates; when it returns nil they are checked and applied at one commit, or not at all. A commit is refused when a point it updates was removed or replaced, or updated by another commit, while the function ran. A function that fails applies nothing. The functions that run at once and the updates each stages are bounded; what is refused is counted (`Database.BatchStats`).

This is a minor release under engineering ADR-0021: the behaviour of v1 changes to fix a demonstrated concurrency defect, without an option to restore the old behaviour. New exported identifiers only; see Upgrading.

## Upgrading

### Breaking

- `Database.Batch` calls its function without the database locked, on the caller's goroutine. Masters are served and other updates are applied while it runs, and it may call the `Database`. Before, it ran with the write lock held. Who notices: an application whose function relied on no other update happening while it ran (it now gets `ErrBatchConflict` instead, below), and one that called `Batch` from a `Handler` and saw other masters wait.
- `Batch.Update` stages the update: it checks the point type, the value and that the point exists, and returns, without changing the point. `Database.Get` returns the committed value until the commit. Whether an update produces an event (`EventOnChange`, the deadband) is decided at the commit, against the value then. Before, the update was applied at once. Who notices: a function that expected its own updates in `Get` (before, calling `Get` there deadlocked).
- When the function returns an error, panics or ends its goroutine (`runtime.Goexit`), nothing it staged is applied. Before, the updates made before the failure were kept, without events, and the master read values for which it never got an event. Who notices: an application that returned an error after some updates and relied on those updates being kept.
- A commit is refused, nothing of it applied and no event reported, when a point it updates was updated by another commit (another `Batch`, `Database.Update`, the typed `Update...` methods, a freeze of a master) since `Batch` started: `ErrBatchConflict`. It is refused with `ErrBatchInvalidated` when such a point was removed (`Remove`) or replaced (`Add` of an existing index). The function is not called again: the application decides whether to run it again. Before, the lock serialized the functions and every one was applied. Who notices: an application that updates one point from more than one goroutine with `Batch`, such as a `Handler` and a polling loop.
- At most `MaxConcurrentBatches` (32) functions run at once on one database: one more `Batch` returns `ErrBatchBusy` at once, without calling its function. Before, it waited for the lock without a bound. Who notices: an application with more than 32 goroutines in `Batch` functions at the same time.
- A `Batch` stages at most `MaxBatchUpdates` (16384) updates: `Batch.Update` beyond returns `ErrBatchFull`, and `Batch` then applies nothing and returns `ErrBatchFull`, also when the function returned nil. Before, there was no bound. Who notices: an application that updates more than 16384 points, or one point that often, in one `Batch`.
- `Batch.Update` on a `Batch` whose function has returned returns `ErrBatchInvalidated`. Before, it changed the point without the lock.
- The error entry of a function that ends its goroutine reads `callback ended its goroutine: nothing of the batch applied, no events reported` (it read `... database unlocked, no events reported`).
- `Database.Update` and the typed `Update...` methods are unchanged: they run no application code and are applied at once with the database locked. They count as commits for the `Batch`es whose functions are running.

No option restores the old behaviour: running the function with the database locked is the defect (CONC-R02: application code never runs under an internal lock), and ADR-0021 Decision 3 does not permit an option, value or zero value that brings it back. The bounds are constants, not options: no value makes staging or execution unbounded.

### Migration

- A function that may meet a concurrent update of its points handles `ErrBatchConflict`, and runs again if it should, a bounded number of times:

  ```go
  for range 3 {
      err := db.Batch(func(b *server.Batch) error {
          return b.Update(server.AnalogInput, 0, app.Analog{Value: v, Flags: app.FlagOnline}, server.EventOnChange)
      })
      if !errors.Is(err, server.ErrBatchConflict) {
          return err
      }
  }
  ```

- A function that read values with `Get` to compute updates (a read-modify-write) may now do so: a concurrent commit of a point it updates makes the commit fail with `ErrBatchConflict`, so it never overwrites a value it did not see. A point it reads but does not update is not checked.
- Updates that must be kept when a later step fails are committed in their own `Batch`, or with `Database.Update`, before that step.
- A single update needs no `Batch`: `Database.Update` (or the typed form) is never refused for a conflict or capacity.
- More than `MaxBatchUpdates` updates are split into several `Batch`es; their events are then reported in separate responses, or together if the master reads them later.
- `ErrBatchBusy` means 32 functions are running at once on the database: the application waits for its own functions or reduces their number, and calls `Batch` again.
- `Database.BatchStats()` returns the counts: `Committed`, `Failed`, `Refused`, `Overflowed`, `Conflicted`, `Invalidated`.

### Consumers

The published modules of the otfabric organization whose go.mod requires `github.com/otfabric/go-dnp3`:

- otfabric/dnp3ctl (go-dnp3 v1.21.1): does not call `Batch`. Its station updates points with `Database.Update` (`internal/station/station.go`: a reset of the values, the targets of controls from its `Handler`, the simulated points), which is unchanged. Not affected.
- otfabric/dnp3-interop `own/go-dnp3` (go-dnp3 v1.21.1): does not call `Batch`; it updates points with `Database.Update` (`server.go`, `control.go`). Not affected.
- In this repository: the interop fixture's outstation (`interop/fixture.go`), whose `Handler` updates an output and its target in one `Batch`, runs it again on `ErrBatchConflict`, at most 3 times; the conformance device (`internal/cmd/conformance`) returns the error of its `Batch`; the examples are unchanged.

## Changes

### Fixed

- server: the function of `Database.Batch` runs without the database locked; its updates are staged, checked and applied at one commit, or not at all. A function that fails applies nothing.

### Added

- server: `ErrBatchBusy`, `ErrBatchFull`, `ErrBatchConflict`, `ErrBatchInvalidated`; `MaxConcurrentBatches`, `MaxBatchUpdates`; `BatchStats` and `Database.BatchStats`.

### Tests

Fail on v1.22.0 (run there with the new identifiers stubbed):

- server: `TestBatchFunctionHoldsNoRead` (C1; master 1's READ not answered while a `Batch` function runs), `TestBatchFunctionCallsDatabase` (C2, C3; a function that calls `Get`, `Update` and `Batch` does not return), `TestBatchCapacityBounded` (C5, C6; 32 functions do not run at once), `TestBatchFailureAppliesNothing` (C8, C10; the updates of a function that returns an error, panics or ends its goroutine are applied), `TestBatchConflictOneCommits` (C8; a second function does not run while the first runs), `TestBatchInvalidated` (C8; `Remove` waits for the function, then the `Batch` returns nil), `TestBatchNotRetried` (C7; `Database.Update` waits for the function, then the `Batch` returns nil), `TestBatchGoexitUnlocksDatabase` (C10; now asserts that nothing of the function is applied: the staged value was kept).

Also: `TestBatchUpdateChecksAtOnce` (server: `Batch.Update` still refuses a missing point or a value of another type when it is called).

### Docs

- `Database.Batch`, `Batch`, `Batch.Update`, `Database.Update`: the staged commit, the errors and the bounds.
- API.md, ARCHITECTURE.md, ERRORS.md, OBSERVABILITY.md, SECURITY.md, docs/api; TESTING.md rows C1, C2, C3, C5, C6, C7, C8, C10.
- SECURITY.md: 1.23.x and 1.22.x are the supported versions.

---

## v1.22.0

**Date:** 2026-12-05
**Previous release:** v1.21.1

A client and a server no longer run the application's logger, metrics or `WithSecurityEvents` on a goroutine of the protocol. Each calls them on a goroutine of its own (the observation goroutine), one call at a time and in the order the protocol made them, holding none of its locks: never on a channel's reader, which every master on a multi-drop line, a `ServeUDP` socket or a `Group` stream shares, nor on a session, an association, an accept or reconnect loop or a timer. A metric or a security event that blocks delays the observations after it, not a master. At most 1024 wait; one beyond is dropped and counted (`Observations`).

`Close` of a client, a server or a `Group` waits for the goroutines that run application code for at most `WithCloseTimeout` (5 s by default) and returns: one still in that code is abandoned and counted (`Abandoned`), and `Close` called from such code does not wait for its own goroutine. `Server.Restart` and a master's new connection no longer wait for that master's association, which may be in a `Handler`. A server's events reach every master in the order of the commits that made them. A master holds a bounded number of responses for a slow `Handler`, with the gap reported in `ResponseInfo.Missed`, and coalesces state changes for a slow state handler. A control sent without a response is reported as possibly executed (`dnp3.ErrOutcomeUnknown`). A write of a stream without write deadlines no longer holds the other writers of its channel beyond the write timeout.

This is a minor release under engineering ADR-0021: the behaviour of v1 changes to fix demonstrated concurrency defects, without an option to restore the old behaviour. New exported identifiers only; see Upgrading.

## Upgrading

### Breaking

- Logger, metrics (`dnp3.Metrics`, `RequestMetrics`, `ClientMetrics`, `ServerMetrics`) and `server.WithSecurityEvents` are called on the observation goroutine of the client or server, after the protocol made them, not synchronously on the goroutine that made them. An application that read a counter or an event right after the call that caused it may not see it yet; `Close` delivers what waits (within `WithCloseTimeout`). They keep their order among themselves, but not relative to the `Handler` and the other handlers: a `Handler` that reads what a metric recorded about the request it handles may run before that metric. Before, each was called on the protocol's goroutine, which waited for it.
- At most 1024 observations wait for a logger, metrics method or `WithSecurityEvents` function that has not returned; one beyond is dropped and counted in `Observations().Dropped`. Those still waiting when `Close` returns, and those made after it, are not made and are counted in `Observations().Discarded`. Before, none was dropped, and the protocol waited. The security events of refused connections (`EventConnectionRefused`) are handed to the observation goroutine by the accept loop itself, which waits for nothing: they share its bound and count instead of a bound of 64 of their own (v1.21.0), and the entry `security events of refused connections dropped: WithSecurityEvents did not keep up` is no longer written.
- Frames and fragments given to metrics are copies, made when the call is queued: they may be kept. A fragment that cannot be encoded is given with its header only.
- A `FieldLogger`'s `With` is called on the observation goroutine, when the first entry of that logger is written, not when the library derives the logger (for a master's association, on the channel's reader).
- `DebugEnabled` of the application's logger is read on the observation goroutine, after each entry and at most once a second otherwise: a change of level takes effect within about a second.
- `Client.Close`, `Server.Close` and `Group.Close` wait for the goroutines in application code (`Handler`, `FileServer`, `Authorizer`, state handler, `Dialer`, `StreamOpener`, logger, metrics, `WithSecurityEvents`) for at most `WithCloseTimeout`, 5 s by default, and then return; one still in that code is abandoned: it ends when the code returns and serves nothing more. `Abandoned()` counts them, and the entry `close: goroutines abandoned in the application's code` (warn, `count`, `timeout`) is written. Called from such code, `Close` does not wait for its own goroutine. Before, `Close` waited for ever and deadlocked when called from a `Handler`. `Group.Close` closes its servers at once, not one after the other.
- When `Close` abandons the client's dispatcher (the `Handler` or the state handler has not returned), the last state change (`StateDisconnected`) is not delivered.
- `Server.Restart` returns at once: each association restarts on its own goroutine before it handles anything else. Before, it waited until every association's queue took the restart, which a master whose `Handler` blocked could hold for ever.
- A master's new connection no longer waits for that master's association: the session is taken by the association before it handles anything else. Before, the channel's reader waited for room in the association's queue, holding every other master on that stream.
- The client's state handler gets consecutive changes that it has not taken yet as one, the latest state with its error. A reconnect loop that keeps failing while the handler is slow holds one notice, not one per attempt.
- While the `Handler` is 64 fragments (or 4 MiB) behind, the responses to the application's own requests are not handed to it: their `Result` has them, and the next fragment handed to the `Handler` counts them in the new `ResponseInfo.Missed`. Before, every one was queued without bound. Unsolicited and automatic responses are bounded as before.
- `Operate` (`DirectOperate`, `SelectBeforeOperate`'s OPERATE, `DirectOperateNoAck`) whose request was handed to the link layer and got no response fails with an error that wraps `dnp3.ErrOutcomeUnknown` as well as the reason (`dnp3.ErrTimeout`, `dnp3.ErrConnectionLost`, the context's error, `dnp3.ErrClosed`). `errors.Is(err, dnp3.ErrTimeout)` still holds; an error message that was matched as text changes. An unanswered SELECT, and a control that was not sent, do not wrap it.
- A channel over a stream without `SetWriteDeadline` (a serial port, an application's `io.ReadWriteCloser`) is closed, with an error that wraps `dnp3.ErrConnectionLost` and `dnp3.ErrTimeout`, when a `Write` has not returned within the write timeout (10 s); the stream is closed with it. Before, the other writers of the channel waited for that `Write` without bound. A writer waiting for another's write returns once the channel closes.
- Server: the events of two commits of the database reach every association in the order of the commits.

### Migration

- Code that read metrics counters or security events synchronously, such as a test, reads them after `Close`, or waits for them:

  ```go
  _ = c.Close() // delivers the observations that wait, within WithCloseTimeout
  if got := m.frames.Load(); got != want { ... }
  ```

- Code that started `Close` on a goroutine of its own from a `Handler` may keep doing so, or call `Close` directly.
- Code that tells an unanswered control from a lost connection:

  ```go
  _, err := c.Operate(ctx, client.DirectOperate, cmd)
  switch {
  case errors.Is(err, dnp3.ErrOutcomeUnknown):
      // sent, no response: read the output back before repeating it
  case err != nil:
      // not executed, or the outstation's response says why
  }
  ```

- A `Handler` that must see every response to the application's requests reads them from the `Result`s, or returns before it falls 64 fragments behind; `ResponseInfo.Missed` tells it how many it did not get.
- A longer or shorter `Close` bound: `client.WithCloseTimeout(d)`, `server.WithCloseTimeout(d)`.

### Consumers

- otfabric/dnp3ctl v0.17.1: builds unchanged against this release; its tests and e2e suite pass with `-race`. Its `--trace` output (`Tracer` metrics and `DebugLogger`) is written by the observation goroutine: complete once `Close` returns, but may interleave differently with the command's own output. Its station's metrics (`eventMetrics`) arrive after the update that caused them.
- otfabric/dnp3-interop `own/go-dnp3` (at go-dnp3 v1.21.1): builds unchanged, but needs a change before it takes this release. Its outstation derives the `auth` event from metrics (challenge sent, reply received) and settles it from its `Handler`; with metrics on the observation goroutine the `Handler` can run between the two and the event is lost (`TestSecureAuthentication`: 5 of 15 runs fail with `-race`; 0 of 15 on v1.21.1). The change takes `auth` from `server.WithSecurityEvents` (`EventAuthentication` with a nil `Err`) and drops the inference; it passes on v1.21.1 and on this release, so it can land first. The `auth` event may then follow the `command` event of its request; the harness scripts wait for events without regard to order.

## Changes

### Fixed

- server: the channel's reader, shared by every master on a stream, no longer calls metrics (`OnFrameReceived`, `OnFramingError`, `OnDecodeError`, `OnFrameSent` of link answers), the logger, `FieldLogger.With`, or `WithSecurityEvents` (`EventMasterRefused` for a frame from a master the outstation does not serve, or beyond `WithMaxAssociations`): a slow one delayed every other master on that stream.
- server: `association.attach` and `Server.Restart` no longer wait for room in the association's queue, which a master's own requests fill while its `Handler` blocks.
- server: events are handed to the associations in the order of the commits (`Database.Batch` hands its events on before the next commit can).
- server: `FREEZE_AT_TIME` timers call no application code; after `Close` none runs it.
- server, client: `Close` is bounded by `WithCloseTimeout` and counts what it abandons; it does not wait for the goroutine it is called on.
- client: the channel's reader, the session goroutine, the request path, the dispatcher's queue and the reconnect loop no longer call metrics or the logger; a request made from a metric is answered.
- client: the responses to the application's requests held for a slow `Handler` are bounded, with the gap in `ResponseInfo.Missed`; state changes for a slow state handler are coalesced.
- client: an unanswered control reports `dnp3.ErrOutcomeUnknown`.
- server: an `EventConnectionRefused` that does not reach `WithSecurityEvents` is counted in `Observations().Dropped` of the server (of a `Group`, its first server); before, the accept loop's own bound of 64 dropped it without that count while the goroutine writing its log entries had not run yet.
- internal/channel: writes are serialized by a semaphore that a writer waits for only while the channel stands; a write of a stream without write deadlines that exceeds the write timeout closes the channel.

### Added

- `dnp3.Observations` (`Delivered`, `Dropped`, `Discarded`); `Client.Observations`, `Server.Observations`.
- `Client.Abandoned`, `Server.Abandoned`; `client.WithCloseTimeout`, `server.WithCloseTimeout`, `client.DefaultCloseTimeout`, `server.DefaultCloseTimeout`.
- `dnp3.ErrOutcomeUnknown`; `client.ResponseInfo.Missed`.
- `app.FileCommand` has `String`, `GoString` and `LogValue`, which leave out its key, as `app.FileAuthentication`'s leave out its password and key. Before, `%v` printed the key.
- internal/logx: `Fragment` and `Frame` describe a fragment or a frame for a log entry from an allowlist of header fields (function, control, IIN and number of object headers; function, bits, addresses and length of user data), the same text as their `String`. Every entry of a fragment or a frame (`request sent`, `fragment received`, `request received`, `response sent`, `response does not encode`, `broadcast sent`, `frame sent`, `frame received` and the frames a session ignores) uses them: no object of a fragment and no octet of a frame's user data, which may hold a file password or key, is handed to the logger, also not through `String`.
- internal/logx: `Lane`, the observation goroutine (bounded, ordered, drops and discards counted, restarted after `runtime.Goexit`, `Close` within a bound); internal/workers: `Group`, a wait group that `Close` can stop waiting for at a deadline.

### Tests

Fail on v1.21.1 (run there with the new options removed):

- server: `TestReaderMetricsHoldNoMaster` (C1; master 2 not answered while a metric of master 1's frame runs), `TestRefusedMasterEventHoldsNoReader` (C1, C8; the configured master not answered while `EventMasterRefused` for an unknown master's frame is delivered), `TestLoggerWithHoldsNoReader` (C1; hangs: the reader waits in `FieldLogger.With`), `TestRestartAndReconnectWaitForNoAssociation` (C1; `Restart` waits for the association), `TestEventsInCommitOrder` (C8; the update waits for the logger), `TestCloseBoundedWhileHandlerBlocks` (C11; `Close` does not return), `TestCloseFromHandler` (C4; `Close` waits for its own goroutine), `TestFreezeTimersAfterClose` (C11; `Close` returns with 16 timer goroutines in the logger, none counted).
- client: `TestApplicationResponsesBoundedWithGap` (C6; 500 notices held, want at most 64), `TestStateChangesCoalesced` (C6, C8; 2003 notices held), `TestReceiveMetricsHoldNoRequest` (C1; the READ times out), `TestCloseBoundedWhileOpenerBlocks` (C11; `Close` does not return), `TestCloseFromHandler` (C4; `Close` waits for its own goroutine), `TestOperateWithoutResponseOutcomeUnknown` (C7; no `ErrOutcomeUnknown`).
- internal/channel: `TestWriteWithoutDeadlineBounded` (C1; the other writer waits for a `Write` that does not return).

Also: `TestLaneDeliversInOrder`, `TestLaneBounded`, `TestLaneCloseFromObservation`, `TestLaneGoexit`, `TestLaneNil`, `TestLaneRefreshesLevel` (internal/logx), `TestGroup` (internal/workers), `TestObservationsBoundedAndCounted`, `TestCloseTimeoutOption` (server), `TestCloseTimeoutOption`, `TestCloseAbandonsBlockedMetrics` (client), `TestGroupCloseFromMember` (server), `TestCloseWaitsForNoWrite`, `TestNoWriteAfterClose` (internal/channel), `TestMetricsGetACopy`, `TestNoSecretInLogs`, `TestSentinelForms` (internal/logx), `TestFileSecretsNotLogged` (client: a file authentication, write and delete with debug logging on both ends, structured and formatted, log neither the password nor the key in any form), `TestUnencodableResponseLogsNoSecret` (server), `TestFileCommandRedacted` (app), `TestRefusedConnectionEventsCountedWhenLate` (server; fails on the previous head of this release: 64 of 1035 events delivered and none counted as dropped). Tests that pinned the synchronous delivery wait for the observation goroutine; `TestRequestFromOnFrameSentOfAConfirmation`, `TestRequestFromOnDecodeError`, `TestRequestFromOnDecodeErrorOfADroppedResponse`, `TestRequestFromOnFragmentReceived` and `TestRequestFromMetricBehindAutomaticPoll` now expect the metric's request to be answered (it timed out before); `TestBlockedLoggerHoldsNoRequest` replaces `TestBlockedMetricDoesNotHoldRequestPastItsContext` and `TestBlockedMetricWithDeadlineDoesNotExtendPoll`; `TestSpec4_3_Rule13_UnsolicitedConfirmBeforeRequest` holds the confirmation's write instead of a metric.

### Docs

- Metrics, Logger, `WithSecurityEvents`, `Handler`, `WithStateHandler`, `Close`, `Operate`: the observation goroutine, the bounds and counts, `Close` from application code.
- OBSERVABILITY.md, LIMITATIONS.md, ERRORS.md, SECURITY.md, API.md, docs/api: the same; TESTING.md rows C1, C3, C4, C5, C6, C7, C8, C11.

---

## v1.21.1

**Date:** 2026-12-04
**Previous release:** v1.21.0

`Server.Close` and `Group.Close` close the application's listeners after they release their lock. Before, they called each listener's `Close` with the server's or the group's lock held: a listener whose `Close` takes its time held every other method that takes that lock until it returned (`ServeConn`, `SetIndications`, a master's association answering a request, a connection being accepted), and one whose `Close` ended the goroutine (`runtime.Goexit`) left the lock held for ever. No exported identifier changes, and nothing changes for a listener whose `Close` returns.

## Changes

### Fixed

- server: `Server.Close` and `Group.Close` take the list of listeners under their lock and close them after it. A listener's `Close` that panics is logged, as before; one that ends the goroutine is logged at error level (`callback ended its goroutine`, `callback` `net.Listener.Close`), the other listeners are closed, and the connections and associations are stopped and waited for before the goroutine ends. A later `Close` returns nil.

### Tests

- `TestListenerCloseHoldsNoLock` (C1), for `Server` and `Group`: while a listener's `Close` has not returned, `ServeConn` returns `dnp3.ErrClosed`; `Close` and `Serve` return once it does. Before the change: `ServeConn` waits for the listener's `Close`.
- `TestListenerCloseGoexit` (C10), for `Server` and `Group`: a listener's `Close` ends the goroutine of `Close`; the other listener's `Serve` returns, the connection served ends, the exit is logged and a later `Close` returns. Before the change: the lock stays held and `Serve` does not return.

### Docs

- SECURITY.md, OBSERVABILITY.md: a listener's `Close` that ends the goroutine.
- TESTING.md: rows C1 and C10.

---

## v1.21.0

**Date:** 2026-12-04
**Previous release:** v1.20.0

The accept loops no longer call the application's logger or its `WithSecurityEvents` function: those of the outstation (`Server.Serve`, `Group.Serve`, `server.ServeByMasterIP`) and that of the master's dual end point. The connections they refuse and their `Accept` errors are logged, and the outstation's `EventConnectionRefused` delivered, by a goroutine of their own, so that application code that is slow to return delays these reports, not the next connection: a master from `WithMasterIPs` is accepted and served, and the outstation's own connection to the dual end point is decided, meanwhile. No exported identifier changes; the reports change (see Upgrading and Changed), which makes this a minor release.

The outstation's association with a master that speaks over UDP is kept while the master is heard. When one Server serves both TCP (or another stream) and UDP, a stream connection with the master's address took over the association at once, also while the master was polling over UDP. A stream connection now takes over a datagram association only when its master is silent: not heard on the socket within the keep-alive interval and the time its keep-alive exchange may take. While the master is heard, the stream connection is closed, as a second connection of a connected master is (IEEE 1815-2012 clause 13.2.3.3), and the master's requests go on being answered over UDP. On a UDP socket the keep-alive interval now runs from the last frame addressed to the outstation alone, so broadcasts no longer postpone it: a master that polls less often than the interval is asked every interval and stays connected by its answers.

Closes GHSA-76h3-xq4c-565x, GHSA-32cx-v3r6-qpcp and GHSA-j8vh-4cqx-jqhx.

## Upgrading

### Breaking

- `EventConnectionRefused` (`server.WithSecurityEvents`) is delivered off the accept loop, by a goroutine of the `Server` or `Group`, one event at a time and in the order of the refusals, after the connection is closed. While the function has not returned, at most 64 such events wait; one beyond is dropped and counted, and the count is logged at warn level, `security events of refused connections dropped: WithSecurityEvents did not keep up`, with `count`. Before, each was delivered on the accept loop, which accepted no connection until the function returned, and none was dropped. `Close` waits for the events that wait; after `Close` nothing more is delivered. The other events are delivered as before.
- The entries of the accept loops are written after the connection is closed, by that goroutine, and combined while the logger is busy: one entry per kind, which carries the details of the latest occurrence and the new field `count`, the number of occurrences since the last entry of its kind. The outstation's are `connection refused: address not among WithMasterIPs`, `connection refused: limit reached` and `accept failed`; the dual end point's `outstation connection refused: too many decisions of allow in progress`, `... for its address`, `outstation connection refused: already connected` and `dual end point accept failed`; for both, `callback did not return normally` for the listener's `Accept` (and, at the outstation, a connection's `RemoteAddr` and `Close`), and at the dual end point `callback ended its goroutine: the dual end point goes on accepting`. A log pipeline that counts these entries reads `count`.
- A stream connection (TCP, TLS, `ServeConn`) whose master is current on a UDP socket is closed with `ErrClosed` while that master was heard within `Link.KeepAlive` (60 s when zero or disabled) plus `Link.Timeout` (2 s when zero) times `Link.Retries` + 1. Logged at warn level, `new connection of a master that is connected: rejected (IEEE 1815-2012 clause 13.2.3.3)`. With one configured master, this applies as the connection opens; with several, at the connection's first frame with that master's address. Before, the stream connection took over at once.
- Heard means a frame addressed to the outstation alone: a request, a confirmation, a REQUEST_LINK_STATUS, or the answer to the outstation's keep-alive. Broadcasts do not count. A master that is idle but answers the keep-alive stays connected on UDP; one that does not answer it is silent once the keep-alive exchange times out.
- On a UDP socket the outstation's keep-alive (REQUEST_LINK_STATUS) goes out once `Link.KeepAlive` has passed since the last frame addressed to the outstation alone. Before, any frame received postponed it, broadcasts included. A master that sends broadcasts but no unicast frame now gets a keep-alive every interval. TCP and other streams keep their keep-alive as before: any frame postpones it.
- A master that moves from UDP to TCP is taken on TCP after that time. Its connection attempts before then are closed; a master that reconnects is taken by the first attempt after it.
- Unchanged: a datagram from another address or another UDP socket still takes over a UDP association (`ServeUDP`); a UDP socket the master never sent a frame to (bound at start with one configured master) does not hold the association; a master connected over TCP is still probed with REQUEST_LINK_STATUS before a new connection is taken.

## Changes

### Changed

- internal/logx: `Queue`, which writes log entries (combined per kind) and delivers events (one by one, in order, bounded, drops counted) on a goroutine of its own, started when something waits and restarted when application code ends it (`runtime.Goexit`, which loses what it had in hand). The accept loops of client and server report through it; `Client.Close`, `Server.Close` and `Group.Close` wait for it.
- OBSERVABILITY.md: section "Accept loops"; the delivery of security events; a known limitation: a logger must not block, as the master's request goroutine and the channel's reader write debug entries on their own goroutines.
- SECURITY.md: the supported versions are 1.21.x and 1.20.x.
- server: `take` no longer hands a datagram association to a new stream connection unconditionally. It asks `datagramLive`: was the master's datagram session heard within `Link.KeepAlive` + (`Link.Retries` + 1) × `Link.Timeout`? If so the stream connection is rejected; otherwise it takes over. A new datagram session takes over as before.
- internal/channel: `Session.Heard` returns when the last frame addressed to the station, not a broadcast, came from the peer (the zero time before the first). On a datagram channel the keep-alive's idle time runs from it (`idleSince`); on a stream from any frame received, as before.
- LIMITATIONS.md, INTEROPERABILITY.md, ERRORS.md and SECURITY.md state when a stream connection takes over from a master on UDP.

### Tests

- `server.TestRefusalsAtAcceptLeaveMastersServed`, for `Server.Serve`, `Group.Serve` and `ServeByMasterIP` to a server and to a group, each with a logger and with a `WithSecurityEvents` function that do not return on a refusal: 10 connections from an address outside `WithMasterIPs` are refused, a master from `WithMasterIPs` is answered, and once the code returns all 10 refusals are reported. Before the change: the master is not answered in all 8 cases, the accept loop waiting in the logger or the function at the first refusal.
- `server.TestLimitRefusalsAtAcceptLeaveMastersServed`, for the same 8 cases with `WithMaxConnections(1)`: connections beyond the limit are refused, and once the master that holds the place leaves, another master is answered. Before the change: no master is answered in all 8 cases.
- `server.TestRefusedConnectionEventsInOrder`: 80 refusals while `WithSecurityEvents` does not return are each delivered, in order, or counted as dropped, at most 64 waiting.
- `TestDualEndpointOutstationDecidedWhileTheLoggerWaits`: while the logger does not return, connections from one address beyond its share are refused, and a connection from the outstation's address is still decided. Before the change: the accept loop waits in the logger at the first refusal, and the outstation's connection is not decided.
- `TestDualEndpointRefusalsCountedWhileTheLoggerWaits`: 20 connections refused while the logger does not return are each closed at once, and the entries written once it returns count all 20. Before the change: none of them is closed while the logger waits.
- `TestDualEndpointReportsEndAtClose`: a `Close` while the logger does not return waits for it, and when it returns the entries count every connection refused before it, with no goroutine left. Before the change: they count 1 of 20, the others closed without an entry after `Close`.
- `TestDualEndpointReportsAfterTheLoggerEndsItsGoroutine`, `TestDualEndpointReportsEachKind` (the messages and fields of each kind, with `count`); `internal/logx.TestQueueCombinesEntriesAndKeepsEventsInOrder`, `TestQueueAfterItsOwnerClosed`, `TestQueueAfterAWriteEndsItsGoroutine`.
- `TestStreamRejectedWhileDatagramMasterPolls`: one configured master polls over UDP; a bare stream connection is closed without user data, and the master's polls, also 30 s later, are answered over UDP. Before the change: the connection is not closed and the master's next poll gets no response.
- `TestStreamWithMasterAddressRejectedWhileDatagramMasterPolls`: two configured masters; a stream connection that sends a request with the address of the master on UDP is closed unanswered. Before the change: the connection is not closed, it receives the response, and the master's next poll gets none.
- `TestStreamTakesOverFromSilentDatagramMaster`: with `Link{KeepAlive: 10s, Timeout: 1s}`, a stream connection 10.5 s after the master's last frame is closed, one 11.5 s after it (the keep-alive unanswered) takes the association and is answered. Before the change: the first connection is not closed.
- `TestDatagramMasterLiveThroughKeepAlives`: a master that sends no request for three keep-alive intervals but answers the keep-alives stays connected; a stream connection is closed and the master's poll is answered. Before the change: the connection is not closed and the poll gets no response.
- `TestStreamGetsNothingMeantForDatagramMaster`: with unsolicited reporting, a stream connection receives neither the null unsolicited response nor the master's event; the master gets and confirms the event over UDP and its poll is answered. Before the change: the connection receives the null unsolicited response and the master never gets the event.
- `TestDatagramMasterLiveDespiteBroadcastNoise`: with `Link{KeepAlive: 10s, Timeout: 1s}`, a master on UDP polls every 5 minutes and answers the keep-alive while broadcasts with its addresses arrive every second; stream connections 10.5 s, 1 min and 4 min 50 s after each of three polls are all closed, the polls are answered, and the master is asked at least 60 times in 15 minutes. Before the change: the broadcasts postpone the keep-alive, the master is never asked, a stream connection a minute after a poll takes over, and the next poll gets no response.
- `TestStreamTakesOverFromSilentMasterDespiteBroadcastNoise`: the same broadcasts; the master answers the keep-alive for two minutes, then stops. A stream connection is closed while its last answer is within the window and takes over, and is answered, more than the link timeout and at most the window plus a second after it stopped; the silent master is asked. Before the change: the stream connection a minute in is not closed, and one at the moment the master stops answering takes over at once.
- `TestStreamTakesOverFromUnheardDatagramSession`, `TestStreamTakesOverFromBroadcastOnlyDatagramSession`: a UDP session the master never addressed, or sent broadcasts only, does not hold the association; the stream connection is answered at once.
- `TestSessionWatcherBounded`: now in a synctest bubble, on the in-memory UDP socket and pipe connections; each stream connection comes once the master on UDP has been silent past the keep-alive interval and the link timeout.
---

## v1.20.0

**Date:** 2026-12-04
**Previous release:** v1.19.0

The master's dual end point gives each source a fair share of the decisions of `WithDualEndpoint`'s `allow`. This release closes GHSA-73cp-hfqh-r7hr. Of the 8 decisions that may be in progress at once, connections from one source (one IPv4 address, or one IPv6 /64 prefix) hold at most 1, and the last place is kept for the outstation's own address: the IP address given to `New`, or else that of the last connection the client dialled. Connections from one source whose decisions stall therefore no longer take every place, and the outstation's own connection is still decided. No exported identifier changes; the refusals change, which makes this a minor release (see Breaking).

## Upgrading

### Breaking

- A connection to the dual end point is closed without asking `allow` while a decision is in progress for its source: one IPv4 address (also when mapped into IPv6), or one IPv6 /64 prefix, whose addresses share the budget. Logged at warn level, `outstation connection refused: too many decisions of allow in progress for its address`, with `limit` 1. Before, one source could hold all 8. A master that expects one outstation address to connect again while `allow` is still deciding its previous connection gets that connection closed, unless it comes from the outstation's own address.
- The last of the 8 places is kept for the outstation's own address: a connection from any other address is closed while 7 decisions are in progress (logged as before, `outstation connection refused: too many decisions of allow in progress`, with `limit` 7). A connection from exactly the outstation's address may take any free place, beyond its source's share. The outstation's address is the IP address given to `New`, or, when `New` was given a host name, that of the last connection the client dialled; until the first dial succeeds there is none. Until then, or when the outstation connects from another address, 7 sources with stalled decisions can fill the places.
- A connection whose remote address is not an IP address has no source: it counts against the places only.

## Changes

### Changed

- client: the decisions of `allow` are counted per source as well (`maxDecisionsPerSource`, 1), and released with their place when `allow` returns or ends its goroutine; the place kept for the outstation is taken only by a connection from its address.

### Tests

- `TestDualEndpointDecisionsShareBySource`: eight connections from one address whose decisions stall hold one decision, and a connection from another address is decided. Before the change: the address holds all 8, and the ninth connection is closed without a decision.
- `TestDualEndpointDecisionShareCounts`: 1 decision per IPv4 address, 7 sources fill the places not kept, the addresses of one IPv6 /64 counted together and another /64 apart, the last place for the outstation's address only, which is decided beyond its source's share, and no source counted afterwards.
- `TestDualEndpointOutstationBeyondItsShare`, `TestDualEndpointLearnsTheOutstationsAddress` (the outstation's address from a host name, by the dialled connection), `TestSourceOf`.
- `TestDualEndpointDecisionsBounded`: now 7 decisions for connections without the outstation's address.

---

## v1.19.0

**Date:** 2026-12-04
**Previous release:** v1.18.1

This release folds in the fixes prepared as v1.18.2, which was not released, from the policy 1.8 review of go-dnp3 (otfabric/engineering `audit/reviews/policy-1.8/go-dnp3.md`). Two kinds of change:

- The fix for GHSA-73cp-hfqh-r7hr. The master's dual end point no longer calls `WithDualEndpoint`'s `allow` on its accept loop. Each decision runs on a goroutine of its own, at most 8 at once, so a decision that takes its time no longer holds up the connections that arrive after it.
- Deadlock fixes, priority P0. Application code the library called while holding one of its own locks could deadlock the master, a connection's close, a connection's writes, or the outstation's database. The library now calls:
  - the master's metrics after it releases its turn and its send lock;
  - a channel's `Stream.Close` and `OnDisconnect` after the `sync.Once` that picks the first close;
  - the master's secure authentication log entries after it releases its state lock.

  A `Database.Batch` function that ends its goroutine no longer leaves the database locked.

Changing how `allow` is called makes this a minor release (see Breaking). No exported identifier changes.

What this release closes, mitigates and leaves open, by finding of the review:

- **DNP-5, the dual end point's `allow` (GHSA-73cp-hfqh-r7hr), closed:** `allow` runs off the accept loop, bounded at 8 decisions and counted. A connection that arrives at the bound is refused. Open: DNP-5's other shared workers, the server's accept loop (`SecurityEvents` of refusals) and a connection's reader (metrics, logger), have no bounded delivery yet. A metric or logger that blocks there still holds that goroutine.
- **DNP-1, mitigated (containment):** a `Batch` function that calls `runtime.Goexit` leaves the database unlocked. The function still runs with the database's write lock held: a function that calls `Database.Get` or `Update`, or waits for a master's READ, still deadlocks the outstation (documented on `Batch`). The staged `Batch` with the function outside the lock is a later minor release with migration notes.
- **Not in the review, same class as DNP-1 (CONC-R01), closed:** a stream whose `Write` ends its goroutine (`runtime.Goexit`) no longer leaves the channel's write lock held. The connection is closed instead, as for a failed write.
- **DNP-3, closed:** a `Close` from `OnDisconnect` or a blocking `Stream.Close` no longer waits in the channel's `sync.Once`. `CloseConnections` from `OnDisconnect` returns. Not closed by it: `Server.Close` (with `Serve`) and `Client.Close` called synchronously from `OnDisconnect` on the connection's reader still wait for that reader; that is DNP-2, open: call `go Close()` there.
- **DNP-4, closed:** a request made from a client metric, `OnLateResponse` or `OnTaskDropped` no longer waits on a lock its own goroutine holds, and an application request waits for the send lock only within its context. A metric that blocks still holds the goroutine it runs on (DNP-5, open for the reader): a request from `OnFragmentReceived` or `OnDecodeError` cannot be answered while it holds the session goroutine and ends with its context or `dnp3.ErrTimeout`.
- **DNP-9, the `c.mu` part closed:** a logger that reads `Client.State` no longer deadlocks the master on an authentication failure or an outstation restart under secure authentication. Open: the logger still runs under the master's turn and send lock, the session's send lock and the server's listener close (DNP-9, the rest).
- Open, not touched here: DNP-2, DNP-6, DNP-7, DNP-8, DNP-10, and DNP-5 apart from `allow`. The policy pin stays at 1.7.

## Upgrading

### Breaking

- `WithDualEndpoint`'s `allow` may now be called for several connections at once, from goroutines other than the accept loop: make it safe for concurrent use. Before, the calls never overlapped.
- While 8 decisions are in progress, a connection that arrives is closed without asking `allow` (logged at warn level, `outstation connection refused: too many decisions of allow in progress`). Before, it waited in the listener's queue.
- `Client.Close` waits for the decisions in progress, as it waited for the one on the accept loop before; a connection `allow` accepts after `Close` began is closed.

## Changes

### Changed

- client: `allow` runs on a goroutine of its own per connection, counted by the client's `WaitGroup`, at most `maxDecisions` (8) at once; the place is held until `allow` returns or ends its goroutine. An `allow` that ends its goroutine (`runtime.Goexit`) refuses the connection and gives its place back; one that panics refuses it, as before.

### Fixed

- internal/channel: a `Stream.Write` that ends its goroutine (`runtime.Goexit`, which `recover` does not see) leaves the channel's write lock unlocked. The library logs it at error level and closes the connection with an error wrapping `dnp3.ErrConnectionLost` and `dnp3.ErrCallbackExited`, as for a failed write. Before, the lock stayed held, every later write of the connection waited for ever, and so did the requests and responses behind those writes.
- server: `Database.Batch` unlocks the database when its function ends the goroutine (`runtime.Goexit`), logs that at error level and reports no events for the batch, as for a function that returned an error; before, the database stayed write-locked, every master's READ and every update waited for ever, and `Server.Close` did not return.
- internal/channel: `Channel.Close` runs the application's `Stream.Close` and `Metrics.OnDisconnect` after the `sync.Once` that picks the first close; a second `Close`, also one made from them through `Server.CloseConnections` or `Client.Close`, returns at once, as `Close` documents ("It does not wait"). Before, it waited in the `Once` for ever.
- client: `Metrics` (`OnFragmentReceived`, `OnDecodeError`, `OnFragmentSent`, `OnFrameSent`) and `ClientMetrics` (`OnLateResponse`, `OnTaskDropped`) are called after the master released its turn and its send lock; a session reports `OnFrameSent` after its own send lock, on the server too. The calls of one request wait until its attempt released the turn, those of a received fragment until its handling released the send lock.
- client: a request waits for the send lock, which a received fragment holds while it is handled and confirmed, only until its context ends or the client closes (a channel semaphore instead of a `sync.Mutex`); the sequence number is taken once the lock is held.
- client: the log entries of the secure authentication failure and restart paths (aggressive mode not supported, max authentication rekeys, max rekeys due to restarts, keys changed after a restart, key change count reached) are written after the master released its state lock.

### Tests

- `TestDualEndpointAllowOffAcceptLoop`: while `allow` decides about one connection, the next is accepted, decided and queued. Before the change: the second connection is not accepted until the first decision returns.
- `TestDualEndpointDecisionsBounded`: 8 decisions in progress, the ninth connection closed without a decision; decisions that end their goroutine give their places back, and the next connection is decided.
- `TestDualEndpointAllowAfterClose`: `Close` waits for a decision in progress; the connection allowed after `Close` began is closed, not queued.
- `TestDualEndpointNoDecisionAfterClose`: a connection taken after `Close` is closed without asking `allow`.
- `TestStreamWriteGoexitUnlocksWrites` (C10): a `Stream.Write` ends its goroutine during a send. Afterwards the channel's write lock and the session's send lock are free, and the channel is closing with `dnp3.ErrCallbackExited`. Before the fix: the write lock stays held.
- `TestBatchGoexitUnlocksDatabase` (C10): a `Batch` function ends its goroutine while a master's READ waits; the READ is answered, the database is unlocked, no event is reported, the exit is logged. Before the fix: the READ is never answered.
- `TestCloseFromOnDisconnect` (C4), `TestCloseConnectionsFromOnDisconnect` (C4), `TestBlockingStreamCloseHoldsNoOtherCloser` (C1): `Close` and `CloseConnections` from `OnDisconnect` return and leave no goroutine (synctest); a second `Close` returns while the application's `Stream.Close` blocks. Before the fix: each waits for ever.
- `TestRequestFromOnFragmentReceived` (C2, C3; the self-deadlock on the send lock), `TestBlockedMetricDoesNotHoldRequestPastItsContext` and `TestBlockedMetricWithDeadlineDoesNotExtendPoll` (C1; the turn and send-lock inversion), `TestRequestFromMetricBehindAutomaticPoll` (C2): the four scenarios of the deterministic reproduction of DNP-4, in a synctest bubble with barriers in the application's callbacks, public API only. Before the fix: the nested request waits for ever and `Close` does not return, or the poll overruns its deadline.
- `TestRequestFromMetricsOfARequest` (`OnFrameSent`, `OnFragmentSent`, `OnLateResponse`), `TestRequestFromOnFrameSentOfAConfirmation`, `TestRequestFromOnDecodeError`, `TestRequestFromOnDecodeErrorOfADroppedResponse`, `TestOnFrameSentAfterSessionLock` (C2, C3): a request from each metric returns.
- `TestRequestWaitsForSendLockWithinItsContext` (C1): a request and a broadcast wait for the send lock only within their context, or until `Close`, and take no sequence number; `TestFailedWriteReportsNothing`: a frame that is not written is not reported.
- `TestLoggerReadsStateOnAuthenticationPaths` (C3): a logger that calls `Client.State` on every entry, through each secure authentication path that logged under the state lock.
- `TestReceiveAllocationsWithoutMetrics`, `TestSendAllocationsWithoutMetrics` (C12): without metrics, receiving a fragment allocates what v1.18.1 did, and a send one allocation less.

### Docs

- `WithDualEndpoint`, API.md, SECURITY.md (decision points; `runtime.Goexit`), OBSERVABILITY.md: where `allow` runs, the limit of 8, and what `Close` waits for.
- SECURITY.md: 1.19.x and 1.18.x supported.
- `dnp3.Metrics`, `ClientMetrics.OnLateResponse`, `OnTaskDropped`, OBSERVABILITY.md: no library lock is held across the metrics; which goroutine a method holds, what a request from it can expect, and `go Close()` from `OnDisconnect`.
- SECURITY.md, OBSERVABILITY.md: a `Stream.Write` that ends its goroutine.
- `Database.Batch`: a function that ends its goroutine; the function must not call the `Database`.
- TESTING.md: the callback regression rows (C1 to C12) these tests cover, and those still missing.

---

## v1.18.1

**Date:** 2026-12-01
**Previous release:** v1.18.0

A spec fix in the master's restart procedure under secure authentication. IEEE 1815-2012 clause 5.1.1.1.2 Rule 2 step 1, as this repository cites it (p. 102), requires the master to set the session keys before it clears IIN1.7. A restart reported while a restart procedure was already running (IIN1.7 newly set after the procedure began, or reported at the moment it began) could have the WRITE that clears IIN1.7 sent before the session key change that restart calls for (clause 7.5.4.2): the outstation, which lost its keys, failed that WRITE's authentication, and the keys were changed afterwards. The citation is the repository's; the text of the standard was not available for this change. No exported identifier changes.

## Changes

### Fixed

- client: the internal indications of a response and the session key change a restart in them calls for are recorded together, one response at a time, so that a procedure that sees IIN1.7 also sees the key change that is due (`client/auto.go`, `procState.report`).
- client: the clear step of the restart procedure and of the startup sequence takes a session key change that became due since the procedure began, and changes the keys before it sends the WRITE that clears IIN1.7; when that key change fails, IIN1.7 is not cleared and the change is asked for again, as for the procedure's first step (`clearRestartStep`).

### Tests

- `TestSpec5_1_1_1_2_Rule2_RestartDuringProcedure`: an outstation restart reported between the restart procedure's session key step and its clear step, placed there through an unexported test seam; the master sends g120v4 and g120v6 before the WRITE. Before the fix: READ, WRITE, then the key change.
- `TestRestartReportedWithKeyChange`: while the key change of a newly reported restart is being decided, IIN1.7 of that report is not yet visible to the procedures.
- `TestClearRestartStepKeyChangeFails`: the error path of the key change before the clear step.

---

## v1.18.0

**Date:** 2026-12-01
**Previous release:** v1.17.0

## Summary

Secure Authentication v5 user roles and application-provisioned update keys on the outstation. The application provisions users, each with a user number, a role of IEEE 1815-2012 Table 7-12 and an update key (`SecureAuth.Users`, `Server.SetUser`), and removes them (`Server.RemoveUser`); each user has its own session keys with each master. The outstation checks the role of the user secure authentication verified a request for before `WithAuthorizer` is asked, which can only refuse further. Replacing or removing a user invalidates its session keys. The role table is taken from EPRI report 3002003736 (Table 2-2), which reproduces IEEE 1815-2012 Table 7-12; it is not verified against the normative text, and nothing here claims conformance to clause 7 (LIMITATIONS.md). The remote update key change and user status change (g120v8, g120v10 to g120v15) are still not implemented. Exported identifiers are added; none changes. A configuration without `Users`, `SetUser` and `RequireRole` behaves as in v1.17.0 on the wire.

## Upgrading

- Nothing to change. `SecureAuth.User` keeps working as before: it has no role, its requests are not checked against Table 7-12, and it is never treated as SINGLEUSER.
- To enforce roles, provision users with `SecureAuth.Users` or `Server.SetUser`, configure their masters with the same user number and update key (`client.WithSecureAuthentication`), give `SecureAuth.User` a role with `SetUser` or set `SecureAuth.RequireRole`, and classify with `SecureAuth.Classify` the critical requests your roles' masters send beyond controls and file opens and deletes (CLOSE_FILE, WRITE of time and of IIN1.7, restarts, ...): a request nobody classifies is refused for every role but SINGLEUSER. See SECURITY.md, User roles.

## Changes

### Added

- `secauth.Role` with `RoleViewer`, `RoleOperator`, `RoleEngineer`, `RoleInstaller`, `RoleSecAdm`, `RoleSecAud`, `RoleRBACMnt` (0..6) and `RoleSingleUser` (32 768), `Permissions`, `Reserved`, `Private`, `String`; `secauth.ErrRoleNotSupported` for a reserved (7..32 767) or private (32 769..65 535) role, which grants nothing.
- `secauth.Permissions` with `PermMonitorData`, `PermOperateControls`, `PermFileRead`, `PermFileWrite`, `PermFileDelete`, `PermChangeConfig`, `PermChangeSecurityConfig`, `PermChangeSecurityRoles` ("Roles only"), `PermChangeCode`, `PermLocalLogin`, `PermAll`, `Has`, `String`: the columns of Table 7-12.
- `server.User{Number, Role, UpdateKey}` (formatted and logged without its key), `Server.SetUser` (add or replace; user number 0, a key of other than 16 or 32 octets and a reserved or private role are refused with `dnp3.ErrInvalidOption`; SINGLEUSER only when set), `Server.RemoveUser`.
- `SecureAuth.Users`, `SecureAuth.RequireRole`, `SecureAuth.Classify` (`server.PermissionClassifier`). `SecureAuth.User` may be left without keys when `Users` is set.
- The role check: the outstation requires "Operate controls" for SELECT, OPERATE, DIRECT_OPERATE and DIRECT_OPERATE_NR, "Transfer data files" R or W for OPEN_FILE by its mode and W for a WRITE of g70v5 only, D for DELETE_FILE; `Classify` adds to that, never removes. A refusal is authentication error 7, AUTHORIZATION_FAILED, counted as an authorization failure (g121) also when nothing is answered; a refused SELECT or OPERATE ends the selection. `server.ErrRoleRefused`.
- `Request.HasRole`, `Request.Role` (the user's role when the request is decided) and `Request.Outstation` for `WithAuthorizer`.
- `server.EventRoleDecision`, `EventUserSet`, `EventUserRemoved`; `SecurityEvent.User`, `Role`, `HasRole`, `Permissions`. `EventAuthentication` and `EventKeyChange` now carry the user number they concern.

### Changed

- The outstation keeps session keys per user and master instead of per master: a session key status request, a key change, a challenge reply and an aggressive mode request are handled with the keys of the user they name. With only `SecureAuth.User` configured nothing changes: a key status request for another user is answered AUTH_FAIL with `SecureAuth.User`'s KSQ, an invalid key change naming another user still makes `SecureAuth.User`'s keys AUTH_FAIL, and replies and aggressive mode requests naming another user still count toward its expected key change count.

### Docs

- SECURITY.md: User roles (users, SINGLEUSER never implicit, what a role permits, verified requests only, refusal, the intersection with `WithAuthorizer`, replacing and removing users, no expiry); the role check and `SecureAuth.Classify` (delegated) among the decision points; update keys provisioned by the application. Supported versions: 1.18.x and 1.17.x.
- LIMITATIONS.md: Secure authentication user roles: the sources (EPRI 3002003736 Table 2-2; the November 2011 SAv5 draft), where they differ (SINGLEUSER, SECADM's "Monitor data", error 5 against 7), what is not verified against IEEE 1815-2012, what is not implemented.
- OBSERVABILITY.md, API.md, ERRORS.md, INTEROPERABILITY.md, docs/FEATURE-STATUS.md, README.md and docs/api: the new identifiers, events and errors, and the interop evidence.

### Tests

- `secauth`: `TestRolePermissions_Table7_12` checks every cell of Table 2-2; `TestRoleReservedPrivate`, `TestPermissionsString`.
- `server`: `TestRoles_Controls` (VIEWER and ENGINEER refused, OPERATOR and SINGLEUSER carried out, statistics, events), `TestRoles_Classify` (adds, cannot take "Operate controls" away, unclassified refused but for SINGLEUSER, a panicking `Classify` refuses SINGLEUSER too), `TestRoles_Files`, `TestFixedPermissions`, `TestRoles_UserWithoutRole` (with and without `RequireRole`), `TestRoles_AuthorizerIntersects`, `TestRoles_Aggressive` (the user an aggressive mode request names; no-ack and broadcast refusals counted), `TestRoles_RefusedOperateEndsSelection`, `TestSetUser_ReplaceInvalidatesKeys`, `TestRemoveUser`, `TestSetUser_StaleKeysForgotten`, `TestSetUser_Validation`, `TestWithSecureAuthentication_Users`, `TestUser_Redacted`, `TestCheckRole_UserGone`, `TestCheckRole_Defensive`, `TestRoles_UnknownUserKeyChange`.
- `e2e`: `TestRoles`: go-dnp3 masters acting for a VIEWER, an OPERATOR and an ENGINEER (AES-256) against the outstation, a file read, the operator's update key and role replaced while connected, the viewer removed.
- `interop`: `TestServerSecureAuthRoles`: the masters of DSC go-dnp3 and cB-Sigma dnp3 acting for user 7 (VIEWER, refused) and user 8 (OPERATOR, AES-256, carried out).

---

## v1.17.0

**Date:** 2026-11-29
**Previous release:** v1.16.1

## Summary

Policy 1.7 of otfabric/engineering: application-defined enforcement (SEC-R02) and security-relevant facts (OBS-R02). The outstation asks an optional `WithAuthorizer` before it carries out any request of a function code it serves, also the ones it carries out itself (READ, WRITE of time and indications, freezes, class assignment, unsolicited control, delay measurement, file operations), and reports typed security events through an optional `WithSecurityEvents`. The master gets a table of the function codes it may send, `WithAllowedFunctions`. Application code that calls `runtime.Goexit` no longer leaves an association, a connection, a connection slot or the master's handler goroutine dead. Exported identifiers are added; none changes. With none of the new options set, the outstation and the master behave as in v1.16.1 on the wire.

## Upgrading

- Nothing to change. An application that ends a goroutine of the library with `runtime.Goexit` in a callback (see Breaking) no longer stops the association, connection or delivery it was called for.

## Changes

### Breaking

Behaviour changes that fix what contradicted the documentation ("the request in hand goes unanswered; the association goes on", SECURITY.md); no option restores the old behaviour, which held resources until the process ended:

- **Outstation: a callback on an association's goroutine that calls `runtime.Goexit`** (a `Handler` method, an optional handler, the `FileServer`, metrics) ended the association's goroutine: the master was never answered again, the session's queue filled, and `Server.Close` blocked for ever. Now the request in hand goes unanswered and the association goes on on a new goroutine, as after a panic, reported as `EventCallbackExited` (`server/association.go` `run`, `exited`).
- **Outstation: a `tls.Config` callback that calls `runtime.Goexit` during an accepted connection's handshake** left the connection open and its `WithMaxConnections` place taken. Now the connection is closed and the place given back, reported as `EventHandshakeFailed` (`Server.serveAccepted`, `Group.serveAccepted`).
- **A stream or a callback on a channel's reader or session goroutine that calls `runtime.Goexit`** left the channel open with nobody reading it, and `ServeConn` returned nil without closing the stream. Now the channel is closed with an error wrapping `dnp3.ErrConnectionLost` and `dnp3.ErrCallbackExited` (`internal/channel`).
- **Master: a `Handler` or state handler that calls `runtime.Goexit`** ended the delivery goroutine: no measurement or state change was delivered again, and the handler's queue bound then held back unsolicited responses and automatic tasks. Now the notice in hand is lost, as after a panic, and delivery goes on.
- **Master: the dual end point's `allow` or listener that calls `runtime.Goexit`** ended accepting. Now the connection in hand is closed and accepting goes on after a pause of 5 ms.
- **Master: a `Dialer` or `StreamOpener` that calls `runtime.Goexit` during a reconnection** left the client connecting for ever, and `Connect` refused. Now the client is disconnected with `dnp3.ErrCallbackExited` (`WithStateHandler`), and `Connect` works.

### Added

- `server.WithAuthorizer(server.Authorizer)`, `server.Request`, `server.RefusalError`, `server.ErrDecisionEnded`: a supplemental decision point, `func(ctx, Request) error`, asked after the checks of IEEE 1815-2012 and secure authentication and before anything of a request is carried out. A refusal answers controls with status NOT_AUTHORIZED (Table 11-7), other requests with IIN2.0 or the bits of a `*RefusalError`, and a request secure authentication verified with authentication error 7, AUTHORIZATION_FAILED (A.45.7.2.2), counted as an authorization failure (Table 7-6). An error, a panic, `runtime.Goexit`, and a nil returned after `Server.Close` or after the end of the request's connection refuse. `Request` is a copy and says how each identity field was established (`Master` claimed, `Remote` an address, `TLS` verified with `VerifiedChains`, `Authenticated` and `User` by secure authentication).
- `server.WithSecurityEvents(func(server.SecurityEvent))`, `server.SecurityEvent`, `server.SecurityEventKind` with `EventConnectionRefused`, `EventHandshakeFailed`, `EventConnectionOpened`, `EventConnectionClosed`, `EventMasterRefused`, `EventAuthentication`, `EventDecision`, `EventCallbackExited`, `EventKeyChange`: typed facts keyed by a connection number, the master address and the request's number in its association, each naming its stage.
- `client.WithAllowedFunctions(fcs...)`: a request of another function code, an automatic one included, is refused with `dnp3.ErrRefused` before anything is sent; a select-before-operate or a time synchronization before its first request.
- `dnp3.ErrCallbackExited`, `dnp3.ErrRefused`.
- `server.New` and `client.New` log at debug level which optional metrics interfaces they found (`metrics configured`), so that a wrapper that hides them can be seen.

### Docs

- SECURITY.md: Decision points, every one with what it decides, its goroutine, what the peer holds, its kind (supplemental) and what it grants; `WithAuthorizer`'s input, context, ending events, refusals, exemptions, grants and the request in flight on `Close`; `runtime.Goexit` per goroutine. Supported versions: 1.17.x and 1.16.x.
- LIMITATIONS.md: Decision points and security facts, what has no decision point (the link layer, the exemptions), one decision per request, identity per transport, revocation in `tls.Config`, stages not reported, `Goexit` on the application's goroutines; user roles not implemented.
- OBSERVABILITY.md: Security events (kinds, keys, delivery, cost, audit before execution); a wrapper of `Metrics` must forward the optional interfaces; the new log entries.
- API.md, ERRORS.md, README.md and docs/api: the new identifiers and errors. `examples/observability` uses `WithAuthorizer` and `WithSecurityEvents` and asserts its metrics interfaces at compile time.
- AGENTS.md, `.otfabric/policy.yaml` and `.github/workflows/docs.yml`: policy 1.7, otfabric-policy v1.7.0.

### Tests

- `TestAuthorizer_RefuseAllSweep`: all 256 function codes against an authorizer that refuses everything, with a `Handler` that implements every optional interface and a `FileServer` with a `FileAuthenticator`: no handler or file server call, the clock not set, READ without data, controls NOT_AUTHORIZED, every served function code asked and no other.
- `TestAuthorizer_AllowsAndRefusalAnswers`, `TestAuthorizer_DescriptionIsACopy`, `TestAuthorizer_FailuresRefuse` (panic and `runtime.Goexit`), `TestAuthorizer_LateAllowRefuses` (after `Close`, after the connection ended), `TestAuthorizer_BlockingHoldsOnlyItsMaster`, `TestAuthorizer_SecureAuthentication` (error 7, `Authenticated`, `User`).
- `TestHandlerGoexit` (server): panic and `runtime.Goexit` in `Select`, `Operate`, `Restart`, `Application`, `ActivateConfig`, `SetTime` and `WriteOctetString`; `TestTLSCallbackGoexit`, `TestGroupHandshakeGoexit`; `internal/channel` `TestReaderGoexitClosesChannel`, `TestSessionGoexitClosesChannel`.
- `TestSecurityEvents_Connections` (refused, opened, closed, refused master, a panicking observer), `TestSecurityEvents_Authentication` (key change, challenge reply, aggressive mode).
- `TestDispatch_AllocationBudgetUnset`: a class 0 READ with nothing configured allocates 9 times, as v1.16.1 does (go1.27.4 darwin/arm64); with an authorizer and an observer more, so the measurement sees them.
- Client: `TestAllowedFunctions`, `TestAllowsExemptions`, `TestHandlerGoexit` (panic and `runtime.Goexit`), `TestDualEndpointAllowGoexit`, `TestReconnectDialerGoexit`.

---

## v1.16.1

**Date:** 2026-11-20
**Previous release:** v1.16.0

The interop suite runs against [otfabric/dnp3-interop v0.12.3](https://github.com/otfabric/dnp3-interop/releases/tag/v0.12.3) (from v0.12.1), with cB-Sigma dnp3 v0.3.2. The library is unchanged: no exported identifier and no behaviour changes.

## Changes

### Tests

- Interop against dnp3-interop v0.12.3: its published images pinned by multi-arch digest (`interop/harness.go`, Makefile, `.github/workflows/interop.yml`). cB-Sigma dnp3 v0.3.2 answers GET_FILE_INFO with the requested name (IEEE 1815-2012 4.4.18; cB-Sigma/dnp3#10), so the cbsigma entry `file-info-base-name` of the interop known bugs is removed: go-dnp3's master checks the name against it again. DSC go-dnp3 v0.8.2 keeps the entry (dscsystems/go-dnp3#24).
- Conformance on dnp3c 0.3.0 (from 0.2.0): `make conformance` builds the dnp3c runner from dnp3-interop v0.12.3 (`CONFORMANCE_COMMIT` `7eebb418`). The test outstation passes every procedure, unchanged: 228 of 3.1 rev 1 at subset levels 2 and 3 each, 159 of 2.7 at level 2, none failed, excluded or with warnings.

### Docs

- README.md, INTEROPERABILITY.md, SECURITY.md and docs/FEATURE-STATUS.md name dnp3-interop v0.12.3 and cB-Sigma dnp3 v0.3.2; README.md, INTEROPERABILITY.md and docs/FEATURE-STATUS.md name dnp3c 0.3.0.
- SECURITY.md: 1.16.x and 1.15.x are the supported versions (1.16.x was missing from the table since v1.16.0); 1.14.x and older: upgrade to 1.16.x.

---

## v1.16.0

**Date:** 2026-11-19
**Previous release:** v1.15.0

## Summary

The master hands every response fragment whole to a Handler that asks for it, so that an application sees what is not point data: virtual terminal event data and data set events in unsolicited responses, and the IIN of null responses. The outstation asks a `WriteHandler` about a written octet string before it stores it, so that one the application refuses leaves the point and the event buffers as they were (IEEE 1815-2012 4.5.11). One exported identifier is added; none changes. Both changes were contributed by @MatthewReed303 ([#74](https://github.com/otfabric/go-dnp3/pull/74), [#75](https://github.com/otfabric/go-dnp3/pull/75)).

## Upgrading

- **`WriteOctetString` is called before the octet string is stored.** A handler that read the written value back from the database inside `WriteOctetString` now reads the value from before the WRITE: use its `data` argument.

## Changes

### Added

Master (`client`):

- `FragmentHandler`, an optional interface of the `Handler`: `HandleFragment(ResponseInfo, *app.Fragment)` receives every fragment of every response and unsolicited response, in order and before `HandleMeasurements`, also the fragments without measurements. A panic in it is recovered like one in `HandleMeasurements`.

### Fixed

Outstation (`server`):

- A WRITE of an octet string that `WriteHandler.WriteOctetString` refuses is answered with IIN2.2 (PARAMETER_ERROR) and is neither stored nor reported as an event; before, the point took the refused value and an octet string event was queued. A WRITE of an octet string point that does not exist, or removed while the handler runs, is answered with IIN2.2.

### Tests

- `TestChaos` checks that every response fragment reaches the `FragmentHandler` before its measurements; e2e tests cover the `FragmentHandler` against the outstation and a refused octet string WRITE.

---

## v1.15.0

**Date:** 2026-11-14
**Previous release:** v1.14.0

## Summary

The outstation and the master bound more of what a peer can make them do and hold: the READ budget charges every kind of header, the master's response and Handler limits count the objects a fragment decodes to, `ReadFile` stops at the announced file size, and secure authentication requests sent to a broadcast address are discarded. No exported identifier changes. The behaviour changes a user may notice are listed under Upgrading.

## Upgrading

- **SELECT and OPERATE are compared with their request statuses.** An OPERATE whose controls carry other statuses than those of its SELECT matches no selection and is answered NO_SELECT; a control the SELECT marked NON_PARTICIPATING is not carried out.
- **FREEZE_AT_TIME intervals below 100 ms** are served at 100 ms.
- **The READ budget charges more headers.** Device attribute (g0), file block (g70v5), IIN (g80) and statistics (g121) headers count toward the READ object budget; headers beyond it are answered with IIN2.2.
- **`client.WithMaxResponse` and the Handler queue count objects.** Each response fragment counts as the larger of its octets and 48 octets per decoded object. A single densely packed fragment can exceed a small limit: 2048 octets of packed binary inputs (g1v1) count some 780 000. Raise `WithMaxResponse` where a smaller limit was set.
- **`client.ReadFile` refuses data beyond the announced size.** When the OPEN_FILE answer gives the file's size, a transfer that goes beyond it fails with `dnp3.ErrProtocol` and is aborted; a size of 0 or 0xFFFFFFFF does not limit it.
- **Broadcast AUTHENTICATE_REQ is discarded.** AUTHENTICATE_REQ and AUTHENTICATE_REQ_NO_ACK sent to a broadcast address are discarded and counted, never answered.
- **A key status request for an unknown user** no longer moves the configured user's KSQ.

## Changes

### Fixed

Outstation (`server`):

- An OPERATE no longer matches a SELECT whose controls carried a different request status; a control marked NON_PARTICIPATING in the SELECT is answered NO_SELECT and not carried out (IEEE 1815-2012 4.4.4, Table 11-7 note a).
- The FREEZE_AT_TIME schedule limit (`MaxScheduledFreezes`) is applied atomically across associations; periodic intervals shorter than 100 ms are served at 100 ms.
- An index-prefixed group 0 WRITE writes each object to the attribute set named by its own index (5.5.6).
- Device attribute (g0), file block (g70v5), IIN (g80) and statistics (g121) headers of a READ count toward the READ object budget, file blocks before the file is read; headers beyond it are answered with IIN2.2.
- Splitting a READ response into fragments costs time and memory in proportion to its objects, also for long headers of large objects; selecting events for a READ with many event headers is linear in the buffered events.
- An unsolicited response selects only as many events as one fragment can carry.
- AUTHENTICATE_REQ and AUTHENTICATE_REQ_NO_ACK sent to a broadcast address are discarded and counted, never answered, and no longer change secure authentication state (IEEE 1815-2012 4.7, clause 7).
- A refused aggressive mode broadcast from a session other than the master's current one is discarded without counting as an authentication failure, so it no longer invalidates session keys or closes the master's connection.
- A session key status request for an unknown user no longer moves the configured user's KSQ.
- One goroutine watches a master's current session; switching a master between TCP and UDP no longer adds a goroutine per switch.
- A `File.Close` that does not return normally no longer stops other files from closing or the session keys from being reset when a master goes away; CLOSE_FILE answers FATAL (CANNOT_ABORT for an abort) without text.
- A `File` returned with a refused OPEN_FILE is closed; open and delete compare cleaned file names, and DELETE_FILE and OPEN_FILE of the same file in different associations exclude each other (FILE_LOCKED).
- `Serve`, `Group.Serve` and `ServeByMasterIP` treat an Accept that returns neither a connection nor an error, or a connection whose `RemoteAddr` does not return normally, as an Accept error; `DialAndServe` closes and redials such a connection.
- The `FSFileServer` documentation states that it follows symbolic links when its `fs.FS` does (`os.DirFS`), and recommends the `FS` method of an `os.Root`.

Master (`client`):

- `WithMaxResponse` and the Handler queue (64 fragments, now also 4 MiB) count each response fragment as at least 48 octets per decoded object, so densely packed responses stay within the bound.
- Automatic tasks triggered by internal indications (time synchronization, restart handling, session key changes, event polls) wait while the Handler queue is full; an outstation that keeps NEED_TIME set is synchronized at most once per response timeout.
- A session key change that the key change count asked for is retried until one succeeds.
- `ReadFile` refuses file data beyond the size the outstation announced in its OPEN_FILE answer.
- `ListDirectory` counts the memory of each decoded entry (48 octets) within its 16 MiB bound.
- The MAC algorithms of key status and key change confirmation messages follow the same rule as challenges (`WithChallengeMACs`).
- MACs are computed with copies of the session keys, so a key change does not alter a MAC in progress.
- The UDP stream reuses one receive buffer instead of allocating 64 KiB per datagram.

Link, transport and application layers:

- A partially reassembled fragment is discarded when a segment for another destination (own, broadcast or self address) arrives; the channel's `Done` also waits for the keep-alive probe.
- `app.Fragment.AppendEncode` refuses (`app.ErrInvalidValue`) a response header whose objects carry no values.
- Object decoding returns the error of reading an object's time in every object family.
- `app.DecodeFileDescriptors` allocates its result once.

CI:

- The `Extended` workflow checks its `fuzztime` input (a number followed by s, m, h or x).

### Tests

- `server/readcost_test.go`, `server/select_scope_test.go`, `server/session_scope_test.go`, `server/accept_guard_test.go` and `server/file_guard_test.go`: the READ budget per header kind, SELECT/OPERATE statuses, broadcast authentication requests and session watchers, the accept guard of `Serve`, `Group.Serve`, `ServeByMasterIP` and `DialAndServe`, and the file server's open, delete and Close paths.
- `app/decode_limits_test.go` and `internal/channel/session_bounds_test.go`: response encoding without values, time decoding errors, directory decoding, and reassembly across destinations.
- `client` tests for the object-counted response and Handler limits, automatic tasks while the Handler queue is full, key change retries, key status MACs and `ReadFile` beyond the announced size.

---

## v1.14.0

**Date:** 2026-11-14
**Previous release:** v1.13.1

## Summary

The outstation limits the associations it keeps (`server.WithMaxAssociations`) and the master the octets it collects of one response (`client.WithMaxResponse`). Application code the library calls that does not return normally is recovered where the library calls it, logged with its stack, and handled as an error of that code; the process goes on. The optional `dnp3.ClientMetrics` reports the automatic tasks and the response fragments the master drops. Two defaults change behaviour, listed under Breaking with how to restore the old one; no exported identifier is removed or changed.

## Changes

### Breaking

- **Associations are limited** (`server.WithMaxAssociations(n)`, new). The outstation keeps at most n associations, one per master link address; the default is the number of `WithMasters` addresses when they are given, else 16. A frame of a master address beyond the limit is dropped before an association is made for it, logged at debug level (`frame of a new master dropped: association limit reached`) and reported to `Metrics.OnDecodeError`; the associations that exist go on as before. An association ends when the server is closed (`CloseConnections` keeps it), so the limit counts the master addresses heard since `New`. `New` refuses a limit below the number of `WithMasters` addresses. To restore the old behaviour, an outstation without `WithMasters` that serves more than 16 master addresses passes `server.WithMaxAssociations(65520)`, one place for every master address, or names its masters with `WithMasters`.
- **Responses are limited** (`client.WithMaxResponse(n)`, new; `client.DefaultMaxResponse`, 16 MiB). The client collects at most n octets of one response, all its fragments counted, the first included. A response that goes beyond is abandoned with `dnp3.ErrProtocol` at the fragment that crosses the limit, which is not confirmed, as an unexpected fragment of a multi-fragment response is (IEEE 1815-2012 Table 6-2); the request's `Result` holds the fragments before it. n is at least 249. To restore the old behaviour, pass `client.WithMaxResponse(math.MaxInt)`.

### Added

- `dnp3.ClientMetrics`, an optional extension of `dnp3.Metrics` that the client finds by type assertion, as it finds `dnp3.RequestMetrics`: `OnTaskDropped(name)` for an automatic task that was not queued because the task queue (8 tasks) was full, and `OnLateResponse(remote, function)` for a response fragment no request takes (Table 6-2 rows 1, 3 and 5), also one that reached a request that ended before it took it. Both are called outside the client's locks, so they may call into the client. Both were logged at debug level only; they still are.

### Changed

- Application code that does not return normally is recovered where the library calls it and logged at error level with its stack, after the library released its locks: `callback did not return normally`, with `callback` (what was called), `value` and `stack`. The library then goes on as after an error of that code:
  - every callback of `Metrics`, `RequestMetrics`, `ServerMetrics` and `ClientMetrics` (`OnDecodeError` and `OnFragmentSent` among them) and of the logger (`Logger`, `FieldLogger.With`, `ContextLogger`, `DebugEnabled`): as if it had returned; the logger loses that entry;
  - the Read, Write and Close of a stream (`ServeConn`, `WithStream`, and the connections of the listeners): the channel ends with `dnp3.ErrConnectionLost`, as after a failed read or write; Close still stops it;
  - the Accept of a listener (`Serve`, `Group.Serve`, `ServeByMasterIP`, `client.Accept`, `WithDualEndpoint`): an Accept error, after which the listener is asked again; its Close (`Server.Close`, `Group.Close`, the client's dual end point): logged, and Close returns;
  - a `Dialer` (client and server), a `StreamOpener`, and a `tls.Config` callback in a TLS handshake (accepted connections, `DialAndServe`, the client's dial and its dual end point): the attempt fails, wrapping `dnp3.ErrConnectFailed` where the attempt is returned;
  - the `allow` of `WithDualEndpoint`: the connection is refused;
  - the function of `Database.Batch`: `Batch` returns an error, reports no events, and the database is unlocked;
  - the state handler called by `Client.Close`: logged, and `Close` returns;
  - the `io.Writer` of `ReadFile` and the `io.Reader` of `WriteFile`: the transfer fails and is aborted;
  - the `Close` of a `server.File` an association has open when it ends: logged with the association's error entry for requests, and `Close` returns.

  The server's handlers and `FileServer`, and the client's `Handler` and state handler on its dispatcher, were recovered already; their log entries are unchanged.

### Tests

- `server/associations_test.go`: the limit of `WithMaxAssociations` at limit−1, limit and limit+1, by default, with an explicit value and with `WithMasters`; the masters held keep being answered; a place frees when an association ends; a frame of a new master beyond the limit allocates nothing.
- `client/response_limit_test.go`: the boundary table of `WithMaxResponse` (limit−1, limit, limit+1, beyond at a middle and at the first fragment, no limit), the confirmations sent, and a long response held within the limit.
- `client/clientmetrics_test.go`: `OnTaskDropped` and `OnLateResponse` on each path that drops a task or a response fragment; an `OnTaskDropped` that calls into the client returns.
- `server/callbacks_test.go`, `client/callbacks_test.go`, `internal/channel/guard_test.go` and `internal/logx/guard_test.go`: each call site above with code that does not return normally.

---

## v1.13.1

**Date:** 2026-11-14
**Previous release:** v1.13.0

## Summary

The outstation and the master hold to their documented limits in more places, close cleanly in more situations, and keep their own copies of the slices a caller gives them. No exported identifier changes. Two protocol behaviours change: a pattern control block counts each point it operates against `server.WithMaxControls`, and a control header without objects is answered with IIN2.2.

## Upgrading

- **Pattern controls**: `server.WithMaxControls` now counts every point a pattern control block (g12v2 with its g12v3 mask) operates. A block whose mask names more points than the limit operates those within it and is answered with TOO_MANY_OBJS. An outstation that relies on large patterns raises the limit.
- **Slow master handlers**: while a `client.Handler` is 64 fragments behind, the master neither processes nor confirms unsolicited responses (the outstation repeats them), and its automatic polls wait for it.
- **Close from a callback**: `Client.Close` waits for the `Handler` and the state handler, and `Server.Close` for the association goroutine a `server.Handler` runs on. A callback that closes its station calls `go c.Close()`; the doc comments now say so.

## Changes

### Fixed

- The outstation counts a connection against `server.WithMaxConnections` from the moment it is accepted, also during its TLS handshake; a connection beyond the limit is closed (`server/server.go`, `server/route.go`, `server/group.go`).
- `Server.Close` and `Group.Close` end the TLS handshakes in progress, and the goroutines of a `Route` are tracked, so Close returns without waiting for a peer that stalls its handshake.
- `server.WithMaxControls` counts each point of a pattern control block (IEEE 1815-2012 A.8.1.2.2).
- A SELECT, OPERATE or DIRECT_OPERATE whose control header (g12v1, g12v2, g12v3, g41v1 to g41v4) carries no objects is answered with IIN2.2.
- A WRITE of several g70v5 file blocks is answered with its g70v6 statuses over as many fragments as the transmit fragment size needs.
- The READ budget (four times the points of the database, plus 1024) charges each header with the points it selects, so many headers that each name a few points are answered in full; LIMITATIONS.md documents the budget.
- The master holds at most 64 fragments for its `Handler`; a panic in the `Handler` or the state handler is recovered and logged (`panic while delivering`), and the master goes on, as OBSERVABILITY.md states.
- `client.Accept` keeps one Accept in progress per opener: an attempt that ends before the outstation connected leaves it to the next attempt, which takes the connection.
- `client.ListDirectory` collects a listing up to 16 MiB and refuses a longer one with `dnp3.ErrProtocol`.
- The server and the client copy the key slices of `WithSecureAuthentication`, the attribute data of `server.WithAttributes` and `WithAttributeSet`, and the octet strings given to `Database.Add` and the `Update` functions; `Database.Get` returns a copy.

### Tests

- The lifecycle contract (L1 to L16) is written down in TESTING.md, with the test of each row; `server/lifecycle_test.go` and `client/lifecycle_test.go` add the rows that had none, and the server package checks for goroutine leaks.
- Allocation-budget tests for the decoders and the session (`budget_test.go` in `link`, `transport`, `app`, `internal/channel`); `FuzzOutstation`, `FuzzMaster` and `FuzzReassembler` check what they hold and that their goroutines end.
- `server/limits_test.go`, `client/limits_test.go` and `server/ownership_test.go` pin the limits and the copies above.
- `TestQueueLimit`, `TestTLS` (client), `TestGroupServeAndLimits`, `TestGroupListeners`, `TestUnsolicitedUnlimitedRetries` and `TestContextCancellation` wait for the condition they need instead of sleeping.
- `make fuzz` discovers the fuzz targets with `go test -list`, so a new one runs without being listed.
- The weekly `Extended` workflow runs the tests on linux/386 and every fuzz target for 10 minutes.
- The benchmarks check their errors, keep their results and report allocations; `BenchmarkReadWholeDatabase` (server) and `BenchmarkMeasurements` (client) are new, and `make bench-smoke`, part of `make check`, runs each benchmark once.

---

## v1.13.0

**Date:** 2026-11-12
**Previous release:** v1.12.1

## Summary

`client.WithDialer` now follows otfabric engineering policy 1.5 (rule API-R03) in full: nil keeps the default dialer, and the dialer's context carries the 10 s dial timeout, as on the server. This changes the behaviour of an exported function, which the maintainer accepted on v1 to follow the policy; no signature changes. No protocol behaviour changes.

The 93 findings of a gosec scan are fixed in code, without suppressions; the one accepted finding is the `crypto/sha1` import that IEEE 1815-2012 7.6.1.1.1 requires. The retry and redial jitter draws from `crypto/rand`.

## Upgrading

- **`client.WithDialer(nil)`** no longer fails `New` with `dnp3.ErrInvalidOption`; it keeps the default, a `net.Dialer` with a 10 s timeout, as `server.WithDialer(nil)` does. Code that relied on the error must check for a nil dialer itself.
- **A custom client dialer** now gets a context that ends 10 s after the dial starts, if the caller's ends later. A dialer that needs longer than 10 s to connect now fails with `dnp3.ErrConnectFailed`, as the default dialer does.

## Changes

### Changed

- `client.WithDialer(nil)` keeps the default dialer (API-R03: "nil keeps the default unchanged"); it was refused since v1.0.0.
- The client dials through every dialer with a context that carries the 10 s dial timeout besides the caller's deadline and cancel (API-R03), for `Connect`, the reconnects, the dual end point and `UDPWithDialer`.
- The jitter of `client.Retry`, `client.Reconnect` and `server.Redial` draws from `crypto/rand` instead of `math/rand/v2`; the pauses are distributed as before.

### Static analysis

- The 93 gosec findings (golangci-lint v2.15.0 with gosec enabled for the scan) are fixed in code, with no `//nolint` or `#nosec`: 66 integer conversions (G115, nearly all in tests) through types, `encoding/binary` and bounds; the slice bounds of the control echo check (`client/requests.go`, G602, not a bug) and of the session key parse (`secauth/keywrap.go`) made evident. Gosec stays out of golangci-lint and CI (otfabric policy GO-014): a maintainer scans before each release with `cd ../engineering && make sast REPO=go-dnp3`, from a checkout of otfabric/engineering beside this one (ADR-0011). The one accepted finding, G505 for the `crypto/sha1` import of HMAC-SHA-1, which every device must implement and be able to disable by configuration (IEEE 1815-2012 7.6.1.1.1), is recorded in the organisation's private triage, not in this repository.
- SECURITY.md says how to turn HMAC-SHA-1 off (`secauth.User.MAC`, `client.WithChallengeMACs`).

### Tests

- The chaos tests (`e2e/chaos_test.go`, `e2e/framechaos_test.go`, `internal/channel/chaos_test.go`) and `TestFileOverLargeFragments` draw from `internal/chaosrand`, SHA-256 in counter mode over the seed, instead of `math/rand`: `DNP3_CHAOS_SEED` still replays a run, now the same on every platform and Go release. The faults of a given seed differ from v1.12.1's, including those of `TestFrameChaos`'s fixed seed 1815.
- The interop suite listens on the one address the containers reach as `host.docker.internal`, never on all interfaces (G102): 127.0.0.1 under Docker Desktop, the default bridge's gateway under Docker Engine on Linux. The TLS test PKI and the in-container UDP master reach the containers through a Docker volume, filled from memory, instead of world-readable files on the host (G302, G306). Subprocesses run with a constant program name (G204).
- The capture corpus tests read and write through `os.Root` (G304).
- `TestSpec13_2_3_3_SecondMasterRejected` dials the second master only after the outstation served the first: under load both connections could wait in the accept queue, and the outstation, rightly, kept whichever master's frame came first (it failed about 1 run in 20 on two loaded CPUs).
- `TestDialerNilKeepsDefault` and `TestDialerDialTimeout` (client).

---

## v1.12.1

**Date:** 2026-11-12
**Previous release:** v1.12.0

## Summary

A change of test evidence only: `make interop` and `make conformance` move from otfabric/dnp3-interop v0.11.2 to v0.12.0 (contract 1.5, unchanged). The library is the same as v1.12.0: no code outside the interop suite changes, no exported API, no protocol behaviour.

## Changes

### Testing

- **dnp3-interop v0.12.0**: the five reference images are pinned by their v0.12.0 digests in `interop/harness.go`, the Makefile and the Interop workflow, and `make conformance-image` builds the dnp3c runner from the v0.12.0 commit (`31ce30d5`). Of the references only cB-Sigma dnp3 changes, from v0.3.0 to v0.3.1; opendnp3 3.1.2, DSC go-dnp3 v0.8.2, dnp3py 0.6.0 and nfm-dnp3 1.0.1 are unchanged.
- **GET_FILE_INFO names in the interop suite** (IEEE 1815-2012 4.4.18, p. 75: the answer carries the file name of the request): `TestClientFiles` now checks the name of the descriptor go-dnp3's master receives, and `TestServerFiles` the name each reference master reports from go-dnp3's outstation. The outstations of DSC go-dnp3 v0.8.2 and cB-Sigma dnp3 v0.3.1 answer with the last path element; the suite logs that as a known bug of each (`file-info-base-name`, the rows `dscsystems-file-info-base-name` and `cbsigma-file-info-base-name` of dnp3-interop's `tests/known-bugs.tsv`) instead of failing.
- **`TestServerDualEndPoint` over TLS** retries the race it already retried, with Docker's port proxy accepting a dial that go-dnp3's outstation has already dropped, also when the listening master reports it as a failed TLS handshake (`connect-failed`), as cB-Sigma dnp3's master of the v0.12.0 image does now and then (EOF, or a first record that is not a handshake); up to three attempts, as before, so a TLS fault of its own still fails the test. Locally the subtest failed 2 of 16 runs before and passed 20 of 20 after (one retry).

### Documentation

- README.md, INTEROPERABILITY.md, SECURITY.md and docs/FEATURE-STATUS.md name dnp3-interop v0.12.0 and cB-Sigma dnp3 v0.3.1; INTEROPERABILITY.md records the GET_FILE_INFO names of the two outstations as known bugs; the status line of docs/FEATURE-STATUS.md names go-dnp3 v1.12.0.

---

## v1.12.0

**Date:** 2026-11-12
**Previous release:** v1.11.0

## Summary

Caller-supplied dialers on every path that dials (otfabric engineering policy 1.5, rule API-R03), so that an application can apply an address allowlist against the resolved IP, dial through a proxy or a jump host, bind a source address, or test over an in-memory connection. The outstation's dial-out (`DialAndServe`) takes a dialer and a reconnect jitter; the client's UDP gets a dialer-taking variant; both ends hold dialers to the contract of `net.Dialer`. Exported API is added, none removed or changed. No protocol behaviour changes. It also fixes the build for 32-bit platforms (linux/arm, linux/386), which v1.11.0 broke.

## Upgrading

- **The `error` of the `DialAndServe` reconnect log record** (`connection to the master lost, reconnecting`) now wraps `dnp3.ErrConnectFailed` after a failed dial or TLS handshake; the TLS handshake failure is prefixed `TLS handshake:`, as on the client. Its `delay` is the delay before the next attempt, with `Redial.Jitter` applied (equal to before without jitter).
- A dialer of `client.WithDialer` that returns neither a connection nor an error now fails `Connect` with `dnp3.ErrConnectFailed`; it made `Connect` panic before; a connection returned together with an error is closed.

## Changes

### Fixed

- The `client` package compiles again on 32-bit platforms (linux/arm, linux/386; v1.11.0 does not): the error message of `WithKeyChangeCount` passed `MaxKeyChangeCount` (`1 << 31`, an untyped constant) as an `int`. `make cross` now covers linux/386 and type-checks the tests on every platform, `make check` runs it, and CI has a Cross-compile job.

### Master

- `client.UDPWithDialer(d, addr)`: the `StreamOpener` of `UDP` with the connected UDP socket opened by a caller's dialer (network `"udp"`); `UDP` and `UDPFrom` are built on it and behave as before. `WithStream` openers do not use `WithDialer`; the doc comments of `WithDialer`, `UDP` and `UDPFrom` and LIMITATIONS.md say so.
- Dialer contract on `Connect`, the reconnects and the dual end point's own dial, which all dial through `WithDialer`: a dialer that returns neither a connection nor an error fails the dial; a connection returned together with an error is closed; the dialer's error is wrapped in `dnp3.ErrConnectFailed`, so `errors.Is` reaches its own sentinels. The doc comment of `client.Dialer` states the contract and the context a dialer must honour.

### Outstation

- `server.WithDialer(Dialer)` and the `server.Dialer` interface (the shape of `client.Dialer`; `*net.Dialer` satisfies it): the dialer of `DialAndServe`. It is called with network `"tcp"`, the master's address and a context that carries the 10 s dial timeout and ends with `DialAndServe`'s context or `Close`; with `WithTLS` the handshake runs over its connection (`tls.Client`). nil keeps the default, a `net.Dialer` with a 10 s timeout, unchanged. The same contract as the client's.
- `Redial.Jitter` (0 to 1) draws each reconnect delay d of the doubling backoff from [(1-Jitter)·d, d], with the semantics of `client.Reconnect.Jitter`, so that outstations that lost their connections together do not reconnect together. Zero, the default, keeps the exact doubling; a value outside 0 to 1 makes `DialAndServe` return `dnp3.ErrInvalidOption` before it dials.

### Added API

- `client`: `UDPWithDialer(Dialer, addr)`.
- `server`: `Dialer`, `WithDialer(Dialer)`, `Redial.Jitter`.

### Testing

- Dialer tests on both ends: the network, address and deadline the dialer receives, the caller's cancel, error wrapping with `errors.Is`, the nil-connection case, a connection returned with an error being closed, TLS over the dialer's connection, and transport faults injected through the dialer (a `net.Pipe` end closed mid-session, then the reconnect or redial through the same dialer) for the client and for `DialAndServe`.
- `Redial.Jitter`: validation, the bounds of each drawn delay, and the measured gaps between redials.

### Documentation

- SECURITY.md: an address allowlist belongs in the dialer (`net.Dialer.Control` sees the resolved IP right before connecting); checking the host name before dialling leaves a DNS-rebinding gap. SECURITY.md supports 1.12.x.
- API.md, ERRORS.md, OBSERVABILITY.md, LIMITATIONS.md, INTEROPERABILITY.md and `docs/api` updated for the dialers and the jitter.
- Policy: otfabric engineering policy 1.5 (`.otfabric/policy.yaml`, `policy-version` v1.5.0 in the workflows, AGENTS.md).

---

## v1.11.0

**Date:** 2026-11-11
**Previous release:** v1.10.0

## Summary

A review of the whole library against IEEE 1815-2012, clause by clause, with the fixes it called for and a spec test for each requirement checked: 305 test functions named after their clause (`TestSpec<clause>_…`, see [TESTING.md](TESTING.md#spec-tests)), in the unit tests of every package and in `e2e`. Several defaults and behaviours change where the standard requires it; read **Upgrading** first. Exported API is added, none removed. This is not a certification: the evidence is in INTEROPERABILITY.md.

## Upgrading

- **The master runs an integrity poll at connect, and answers NEED_TIME by itself** (5.1.1.2, 4.5.5). `WithStartup(client.Startup{})` and `WithTimeSync(client.TimeSyncNone)` restore the old behaviour, for example for one-shot tools.
- **An outstation rejects a second connection of a master that is connected** when the first connection answers a link status request (13.2.3.3); a broken first connection is still replaced. Two clients with the same link addresses can no longer share one outstation.
- **Aggressive mode MAC follows Table A-9**: it does not interoperate with go-dnp3 releases before this one. Upgrade both ends.
- **Secure Authentication timing**: the outstation's reply timeout is 2 s (was 10 s), session keys expire after 30 minutes or 2000 messages without a change, and more function codes are challenged by default.
- **TLS uses port 19999 by default** (7.8.8): `ListenAndServe("")` with `WithTLS`, and a client with `WithTLS` given an address without a port. Plain TCP stays on 20000.
- **SAVE_CONFIG is answered with a Delay Time object** (g52v2, 4.4.12): a master that expects a response without objects, such as opendnp3's, reports a bad response.
- **Security statistics carry Association ID 0** (A.46.1.2.2: measured on the association that reads them), not the master's address.
- **Frozen counter and frozen analog input events are raised at every freeze**, also for an unchanged value (11.9.5.2, 11.9.1.2): a master that polls events sees one per freeze and point.
- **Responses with qualifier 0x06, group 60 or variation 0 are refused** by the codec: these headers are for requests only.
- **A master with an update key does not send a critical request without valid session keys**: a function Table 7-7 marks MANDATORY, or one `WithAggressiveMode` names, fails at once with `dnp3.ErrAuthentication`, unsent, and the session keys are changed. Before, it was sent, and failed on the challenge.

## Changes

### Master

- **Startup and restart procedures.** `Connect` runs an integrity poll by default (`Startup{Integrity: true}`, 5.1.1.2). `EnableUnsolicited` classes also disable unsolicited reporting and poll first (5.1.1.2 Rule 1). When an outstation reports a restart (IIN1.7), the client runs the procedure of 5.1.1.1.2 in order: session key change (with secure authentication), clear of IIN1.7, time synchronization, integrity poll, ENABLE_UNSOLICITED for the `Startup.EnableUnsolicited` classes. At connect, IIN1.7 is cleared once, right after DISABLE_UNSOLICITED.
- **NEED_TIME is answered** (4.5.5): the LAN procedure over TCP, TLS and UDP, the non-LAN one over other streams, and non-LAN from then on when an outstation refuses LAN. `TimeSyncClearNeedTime` clears the indication instead of setting the clock; `TimeSyncNone` does nothing. Time synchronization requests always go as UNCONFIRMED_USER_DATA (10.3.4.1). The LAN procedure writes the time at which RECORD_CURRENT_TIME left; the non-LAN one measures the round trip to the arrival of the response, before it is decoded. `DelayMeasure` reports the round trip of the attempt that was answered.
- **Select before operate**: OPERATE follows only an echo equal to the request octet for octet (4.4.4.3 Rule 8); another echo fails with `dnp3.ErrProtocol`. A control response that stops at the first failed object (4.4.4.3 Rule 6) reports that object's status as a `*dnp3.CommandError`. A `Command` with the Queue bit, or with a status other than 0 or 126, fails with `dnp3.ErrInvalidOption` before anything is sent (A.8.1.2.2).
- **Multi-fragment responses** (Table 6-2): a repeat of the last fragment is confirmed again; any other unexpected fragment abandons the response with `dnp3.ErrProtocol`.
- **Opt-in jitter for retries and reconnects.** `Retry.Jitter` and `Reconnect.Jitter` (0 to 1) draw each pause d of the doubling backoff from [(1-Jitter)·d, d], so that masters that lost their connections together do not retry or reconnect together. Zero, the default, keeps the exact doubling; a value outside 0 to 1 fails the option with `dnp3.ErrInvalidOption`. The `retry_in` of the `reconnect failed` warning is now the delay before the next attempt; it named the previous delay.
- **Unsolicited responses**: a repeat is one with the sequence number and the octets after the IIN of the previous one. A repeat that reports a restart is processed; one with the same sequence number and new content is processed and followed by an integrity poll (4.6.6 Rule 7). A response whose UNS bit contradicts its function code is ignored and not confirmed. The confirmation goes out before the next request (4.3 Rule 13).
- Values of the variations without flags (g1v1, g3v1, g10v1, g20v5–8, g21v9–12, g30v3–4, g31v5–6) read as ONLINE (11.6.5); they read as zero flags before.
- `WriteFile` sets the file's time of creation (`FileOptions.Created`, default now), sends no more than the size it was given, and sizes blocks to `WithMaxRequestFragment`.
- With `WithTLS`, an address without a port uses port 19999 (`client.DefaultTLSPort`, 7.8.8).
- One `WithSecureAuthentication` option used for several clients no longer races: each client gets its own copy of the user.
- **A failed `Connect` no longer leaves a reconnect running.** With `WithReconnect`, a `Connect` whose connection broke during its startup sequence returned the error while the client went on reconnecting in the background; the next `Connect` then dialled next to that reconnect, and the channel one of them opened replaced the other's without closing it. The orphan went on answering link status requests, so an outstation that keeps the connection of a connected master (13.2.3.3) refused every later connection. A failed `Connect` now leaves the client disconnected, as documented, and a channel is never replaced while another is open.
- **No automatic task on the channel of a failed `Connect`.** A task queued during the startup sequence (the restart procedure after IIN1.7, a time synchronization) could send one request on the channel that `Connect` was about to close after the startup failed. Queued tasks now see the client disconnected and are dropped.
- **No goroutine after `Close`.** A `Close` during `Connect` could return before a goroutine of the client started: the channel's watch, the reconnect loop after a startup sequence whose connection was lost, or the dual end point's accept. That goroutine then ran after `Close` (the race detector reported the `sync.WaitGroup` misuse). Each is now registered under the lock where `Close` marks the client closed.

### Outstation

- **Frozen events at every freeze**: a frozen counter or frozen analog input with an event class raises an event at every freeze, also when the value did not change (11.9.5.2, 11.9.1.2).
- **Requests**: a request with CON set is confirmed (4.3 Rule 12); a fragment with UNS set or without FIR and FIN is discarded (4.2.2.4.4, 4.3 Rule 4); a request repeated while the confirmation of its response is awaited gets that response again (Table 6-1 row 17); a CONFIRM sent to a broadcast address is ignored. A READ received while the confirmation of an unsolicited response is awaited is answered after it (4.6.6 Rule 16).
- **Unsolicited**: DISABLE_UNSOLICITED ends a pending series without retries; the null unsolicited response is retried until confirmed; a retry is identical to the first, and a regenerated response takes the next sequence number.
- **IIN**: IIN1.0 cleared per Table 4-13; a master may clear IIN1.4 with WRITE g80v1 index 4; IIN1.4 belongs to the device clock, not to one master; IIN2.3 stays set until every event buffer has room; an `ApplicationHandler` may return IIN2.4.
- **Controls**: a request status of NON_PARTICIPATING (126) is echoed (Table 11-7 note a); a CROB with the queue bit is answered NOT_SUPPORTED (A.8.1.2.2); a request with an unknown header executes nothing; a request between SELECT and OPERATE, or a failed SELECT, ends the selection; a SELECT with the same sequence number and other octets is discarded; the echo of a control request is held to the transmit limit.
- **Files**: an open file no request names for `WithFileTimeout` (default 5 minutes) is closed and reported with a g70v6 HANDLE_EXPIRED event (4.4.17.1.1, 5.3.8 Rule 12); handles are unique to the outstation; a block beyond the declared size or larger than negotiated is BUFFER_OVERRUN; an unknown mode INVALID_MODE; deleting an open file FILE_LOCKED; a failed abort CANNOT_ABORT; CLOSE_FILE and ABORT_FILE echo the request; GET_FILE_INFO answers with the requested name; `FSFileServer` reports permissions as read only and a directory's size as its number of entries (Table 11-8).
- **FREEZE_AT_TIME** follows Table 4-11: time 0 with an interval freezes every interval from the start of the current hour; the time all ones cancels. FREEZE_CLEAR of analog inputs is answered IIN2.1 (Table 12-14).
- **Application functions**: SAVE_CONFIG through `ApplicationHandler` is answered with g52v2 (delay 0), as 4.4.12 requires; opendnp3's master refuses a response with objects to it and reports a bad response, although the function was executed. ACTIVATE_CONFIG is answered with g91v1. INITIALIZE_DATA is obsolete (4.4.10): without a handler it is answered IIN2.0.
- **ASSIGN_CLASS** accepts g12v0 and g41v0 (command events); security statistics to class 0 are answered IIN2.0; `Server.Restart` reverts class assignments.
- **Reads**: g50v1 with qualifier 0x07, count 1, returns the time (other qualifiers IIN2.2); packed variations can be read by index; an octet string asked in another length is answered in its own length; g0v255 uses qualifier 0x17; an index or count qualifier on group 0 selects the set; a READ of group 0 without attribute sets is IIN2.1; a virtual range qualifier (0x03–0x05) in a request is answered with the same qualifier.
- **Point data**: ROLLOVER and reserved flag bits are cleared; a +Inf deadband is accepted and suppresses events; output events are not raised for points left out of class 0; the g13 commanded state of PULSE_ON is 1. `WithDeadbandIntegerOnly` reports analog input deadbands in g34v1 and v2 only (A.18.3.2.3).
- DELAY_MEASURE above 65535 ms is answered with 65535 ms instead of no answer. WRITE with no values (and WRITE g80v1 with qualifier 0x06) is IIN2.2.
- **No connection served after `Close`.** A connection that `Server.Serve` or `Group.Serve` accepted as `Close` closed the listener was handed to a goroutine that could start while `Close` waited for the server's goroutines, or after it returned (the race detector reported it). Such a connection is now closed, and `Serve` returns nil.

### Link layer, transport function and DNP3 over IP

- **Connections of a connected master** (13.2.3.3): a new TCP connection from a master that is already connected is rejected when the existing connection answers a link status request; a dead (half-open) one is replaced as before. A bare TCP connect no longer closes the master's connection when one master is configured. Requests that arrive on the new connection while the outstation probes the old one are held, and answered if the new connection is taken.
- An outstation closes a TCP connection on which no master has sent a frame within one keep-alive interval plus the link timeout (62 s by default; 13.2.3.3.1).
- **UDP**: every datagram is read whole and every frame in it decoded (13.2.3.2.3); a damaged datagram no longer affects the next one. The UDP socket of an outstation is no longer closed when a keep-alive goes unanswered, and a UDP datagram from a master no longer evicts the same master's TCP connection, so broadcasts over UDP reach a TCP-connected outstation. `ServeUDPFixed` answers a fixed master address (Table 13-1 case 1); `client.UDPFrom` sends from a fixed local address, for an outstation that answers a fixed port of the master.
- **Master IP validation**: `server.WithMasterIPs` accepts masters by IP address (13.2.3.2.2 d, 13.2.3.1.4 a); `server.ServeByMasterIP` routes connections to outstations by master IP (13.2.3.5.1, method 1).
- **Dual end point**: `client.WithDualEndpoint` makes the master a TCP dual end point: it dials the outstation and also takes the connections the outstation establishes, one at a time, the master having priority (13.2.3.1.3); an `allow` function validates the outstation's address (13.2.3.1.4 b); `DialAndServe` no longer dials the master while a connection from it is up.
- The DIR bit of received frames is ignored (9.2.4.1.3.1). Frames to the self address 0xFFFC are taken only by an outstation with `WithSelfAddress`, also in a `Group`; the master ignores them (9.2.5.2.2).
- A link status request answered with anything but LINK_STATUS no longer closes the connection; the answer is logged and counted as an error (Table 9-6). An unanswered one leaves the link unreset (Table 9-6 rows 20 and 34).
- With `Link.Confirmed`: a repeated CONFIRMED_USER_DATA is acknowledged and discarded; one that would overflow the receive queue is answered NACK with DFC set; a NACK with DFC set is not repeated (9.2.7.2, Table 9-6 row 28); TEST_LINK_STATES with an unexpected FCB repeats the last ACK or NACK (9.2.6.2). A channel over TCP or UDP with `Link.Confirmed` logs a warning: 13.2.1.1 forbids confirmed link frames over IP.
- A transport segment that repeats the previous one is discarded without losing the fragment being assembled (8.2.1.4, Table 8-1); an empty segment is rejected (`transport.ErrDuplicate`, `transport.ErrNoData`).
- `ListenAndServe` with `WithTLS` and an empty address listens on port 19999 (`server.DefaultTLSPort`, 7.8.8).

### Secure Authentication

- **Aggressive mode** MAC covers every octet of the request up to the MAC value, the g120v9 object header and its size prefix included (Table A-9). **Wire change**: upgrade both ends. The master falls back to a challenged request when the outstation refuses one.
- **Critical functions**: the function codes Table 7-7 marks MANDATORY are always challenged (`secauth.MandatoryCritical`); a `SecureAuth.Critical` list without them is completed with them. `DefaultCritical` (secauth and server) adds ENABLE_UNSOLICITED, DISABLE_UNSOLICITED, RECORD_CURRENT_TIME, CLOSE_FILE, GET_FILE_INFO and ABORT_FILE; this set is also the default of `client.WithAggressiveMode`.
- **Outstation, challenger state machine** (Table 7-8): a challenge carries user number 0 (A.45.1.2.2). `DefaultReplyTimeout` is 2 s (7.6.1.4.1), and the reply timer runs: an expired challenge is discarded and counted, and past Max Reply Timeouts the session keys become invalid (COMM_FAIL). While a challenge waits for its reply, other requests are discarded and counted. A reply nobody asked for, or an invalid aggressive mode request while a challenge waits, is discarded without an error message. Aggressive mode is accepted only after a valid reply since the last session key change.
- **Outstation, limits**: error messages (g120v7) stop past Max Error Messages Sent until the next valid session key change. Past Max Authentication Failures the session keys become invalid (AUTH_FAIL); when this happens again past Max Authentication Rekeys, a TCP connection is closed (Table 7-8 row 11).
- **Outstation, keys**: session keys expire after `ExpectedKeyChangeInterval` (30 min) or `ExpectedKeyChangeCount` (2000 authentication messages) without a change (7.6.1.4.5); the pre-shared session key mode is exempt. After a reconnect the key status is COMM_FAIL, with a MAC by the last monitoring key (Table 7-8 row 9). An invalid session key change makes the keys invalid (AUTH_FAIL) and moves the KSQ. A key status request for an unknown user is answered with g120v5 AUTH_FAIL (A.45.5). Past `MaxKeyStatusRequests` key status requests within the expected key change interval the outstation logs an error, and still answers them (7.6.1.4.6).
- **Outstation, statistics**: Association ID 0, meaning this association (A.46.1.2.2). Each statistic has its own event threshold, with the defaults of Table 7-6 instead of 10 for all; a `StatisticsThreshold` that is set still applies to all. Statistics count CONFIRMs and repeated fragments; Authentication Failures is reported at each session key change. `Server.Restart` zeroes the challenge and key change sequence numbers.
- **Master, key changes**: after `WithKeyChangeCount` authentication messages (default 1000, 7.6.1.4.4) as well as at the interval (`WithKeyChangeInterval(0)` turns the interval off); when the outstation reports a restart, up to 3 times in a row (7.5.4.2); after an authentication error, up to 3 times until a key change succeeds, and past that, over TCP, the connection is closed (Table 7-8 row 11). Key change retries back off at most 3 times, then wait for the interval.
- **Master, aggressive mode** is used only after a challenge was answered since the last session key change. After a refused aggressive mode request the next one is challenged; an outstation that answers error 4 is not sent aggressive mode again on that connection. A critical request that fits `WithMaxRequestFragment` only without the aggressive mode objects goes without them and is challenged (7.4.1.6: the master may anticipate the challenge, it need not); it takes no challenge sequence number, so the next aggressive mode request is accepted (`TestSpec7_4_1_6_AggressiveOverRequestLimit`).
- **Master, no-ack requests** (DIRECT_OPERATE_NR, …) sent without aggressive mode wait up to the response timeout for the outstation's challenge and answer it; before, they reported success while the outstation discarded the request. Without a challenge they still return nil, after the wait; a g120v7 fails them with `*dnp3.AuthError`.
- **Master, no critical request without session keys**: with an update key and no valid session keys, a critical request (Table 7-7 MANDATORY, or a `WithAggressiveMode` function) fails with `dnp3.ErrAuthentication` without being sent, and asks for a session key change. Sent, it could only fail, as the master discards the challenge (Table 7-13 row 7), and the outstation, waiting for the reply, discards the key status request (Table 7-8 row 16): a master that repeated such requests at once never got its keys back. `TestChaos` found this; `TestSpecTable7_13_CriticalNotSentWithoutKeys` covers it.
- **Master, other**: CONFIRMs to a response that ends with a challenge are sent in aggressive mode, and a challenge of a CONFIRM is answered. The session key status is authenticated: an OK status needs a MAC by the last monitoring key, its user and its key wrap algorithm must match, and a key change confirmation whose status is not OK fails the change. 8-octet MACs are refused by default over TCP and UDP (7.6.1.1); `WithChallengeMACs` can allow them.

### Codec (`app`)

- **Negative BCD values**: `app.BCD` has a `Negative` field. A g101 value whose most significant BCD character is 0xA..0xF decodes as negative (11.3.6.1); it was rejected as malformed, and the fragment with it. A negative value is sent with the sign character 0xF; a value with more digits than the variation holds is refused with `ErrInvalidValue`.
- **Responses with qualifier 0x06, class objects or variation 0 are refused** (Table 4-8, 4.2.2.7.1.1, 4.2.2.7.2.1): `Encode` of a response with one fails with `ErrInvalidQualifier` or `ErrInvalidValue`; `Decode` reports one with `ErrInvalidQualifier` or `ErrMalformed` and returns the headers before it. Requests are unchanged.
- **Index qualifiers above 65535**: `IndexQualifier`, and so `IndexList`, `Indexed` and the outstation's responses, use 0x37 or 0x38 rather than 0x39 when an index needs four octets and the count fits one or two, and 0x29 for more than 65535 objects with 2-octet indexes (4.2.2.7.3.4). Nothing changes while every index and the count fit two octets.
- **Floating-point attributes** are 4 or 8 octets: another size is refused by `Encode` (`ErrInvalidValue`) and reported malformed by `Decode` (11.4, 5.5.4.3).
- **CROB and analog output status widths**: the CROB (g12v1) status is 7 bits; bit 7 is reserved, sent as 0 and no longer read. The analog output block (g41) status is the full octet, 0..255; it was cut to 7 bits (A.8.1.2.2, A.20.1.2.2).
- **g81v1 and g82v1 decode**: the device storage buffer fill status (g81v1) into `app.BufferFillStatus` (`app.G81V1`), the device profile (g82v1, `app.G82V1`) as `app.Raw`. A response that held either failed to decode as a whole. Group 100 is still not supported: IEEE 1815-2012 defines no coding for it.
- Clause and table citations in the `app` godoc corrected.

### Added API

- `client`: `Retry.Jitter`, `Reconnect.Jitter`, `WithMaxRequestFragment(n)` (at least 249, 4.3 Rule 4; a request that does not fit fails with `dnp3.ErrInvalidOption`), `Client.ClearNeedTime(ctx)`, `TimeSyncClearNeedTime`, `DefaultTLSPort`, `FileOptions.Created`, `WithDualEndpoint(l, allow)`, `UDPFrom(local, remote)`, `WithKeyChangeCount`, `DefaultKeyChangeCount`, `MaxKeyChangeCount`, `Client.SecurityStatistics`.
- `server`: `WithMasterIPs(prefixes...)`, `Route` and `ServeByMasterIP(l, routes...)`, `Server.ServeUDPFixed(pc, peer)`, `DefaultTLSPort`, `WithFileTimeout(timeout, class)` and `DefaultFileTimeout`, `WithDeadbandIntegerOnly(enabled)`; `SecureAuth` gains `Thresholds`, `NoAggressiveMode`, `ExpectedKeyChangeInterval`, `ExpectedKeyChangeCount` and `MaxKeyStatusRequests`, with `DefaultExpectedKeyChangeInterval`, `DefaultExpectedKeyChangeCount` and `DefaultMaxKeyStatusRequests`.
- `secauth`: `MandatoryCritical`, `Statistic.DefaultThreshold`.
- `app`: `BCD.Negative`, `BufferFillStatus`, `G81V1`, `G82V1`.
- `transport`: `ErrDuplicate`, `ErrNoData`.

### Testing

- 305 spec test functions named after the clause they check, in `spec_*_test.go` files of `app`, `link`, `transport`, `internal/channel`, `secauth`, `client`, `server` and `e2e`.
- `TestSubsetLevelTables` (outstation) and `TestSubsetLevelResponses` (master) walk the request and response rows of Tables 14-2 to 14-4 at subset levels 1 to 3.
- `make interop`: the suite expects Association ID 0 in the security statistics and opendnp3's refusal of the SAVE_CONFIG delay object; the in-network UDP master (`interop/testdata/udpmaster`) opts out of the startup sequence, since it retries its poll itself.
- `TestChaos` keeps the last 3000 lines the master and the outstation logged and prints them when a run fails, with the attempts each recovery check needed.
- Four defects found by the link spec tests are fixed: an unanswered REQUEST_LINK_STATUS left the link reset; TEST_LINK_STATES with an unexpected FCB always answered ACK; `WithSelfAddress(true)` never answered 0xFFFC; `ServeUDPFixed` accepted a TCP peer.
- `TestFrameChaos` drops, duplicates and reorders whole link frames between a master and an outstation with a fixed seed, and checks that every failure is a documented error, that no control runs more often than it was sent and that the session recovers. `DNP3_CHAOS_SEED` replays the seed a chaos run logged.
- Fuzz targets `FuzzDecodeFileDescriptors` and `FuzzParseActivateConfigStatus` (`app`), in `make fuzz`; hand-written seed corpora for them and for `FuzzReassembler`, `FuzzPack` and `FuzzKeyUnwrap`.
- `internal/leaktest` checks that goroutines and, on Linux and macOS, open file descriptors return to their number before the test; the `Close` lifecycle tests of `client` and the stress tests of `e2e` use it.
- CI: golangci-lint v2.15.0 in CI as locally (the reusable workflow defaulted to v2.1.6); otfabric/.github reusable workflows v3.6.0; a CodeQL workflow (Go) on pushes and pull requests to `main` and weekly.

### Documentation

- INTEROPERABILITY.md: clause references in every layer table; DNP3 over IP (clause 13): end points, keep-alive, address validation, multiple masters; the Secure Authentication device profile items; subset levels; frozen counter events; deviations and choices (unsolicited at startup, INITIALIZE_DATA, repeated READ, DELAY_MEASURE, open with block size 0, class 0 and g110, reads of absent types).
- LIMITATIONS.md, API.md, ERRORS.md and SECURITY.md updated for the changes above; TESTING.md describes the spec tests.
- API.md lists `link.Function.HasData`, `UsesFCB` and `link.Address.Reserved`; SECURITY.md supports 1.11.x; OBSERVABILITY.md and ERRORS.md describe the retry and reconnect jitter; TESTING.md the chaos seed, the frame-level chaos test and the leak check.

---

## v1.10.0

**Date:** 2026-11-11
**Previous release:** v1.9.1

## Summary

Fixes from a review against two vendor DNP3 documents (an Emerson flow computer manual and a RACOM link layer description). Exported API is added, none removed.

## Changes

### Master

- **The reply to a challenge uses the MAC algorithm the challenge names.** The master refused a challenge whose MAC algorithm differed from the one in its `secauth.User`, so an outstation that challenges with, say, HMAC-SHA-1/10 refused every control of a master left on the default HMAC-SHA-256/16, and each refusal started a session key change. It now replies with the challenge's algorithm, and aggressive mode requests use the algorithm of the challenge their MAC covers. `WithChallengeMACs(algs...)` limits the algorithms accepted; by default every algorithm `secauth` computes is accepted except the obsolete HMAC-SHA-1 truncated to 4 octets.

### Master and outstation

- **Secure authentication user number 0 is taken as 1.** IEEE 1815-2012 reserves user number 0 for an unknown user; a `secauth.User` left without a `Number` sent 0, which an outstation refuses. `client.WithSecureAuthentication` and `server.WithSecureAuthentication` now take 0 as 1, the default user. `secauth.User.Validate` is unchanged.

### Testing

- A capture of unknown origin joins the corpus (`testdata/captures/unknown-origin/`, class C): integrity polls, unsolicited g2v2 events and 134 SELECT and 133 OPERATE requests of a master that sends the next request before the previous answer. The capture harness now pairs such pipelined requests with their responses by sequence number, and pairs the RESPONSE after a secure authentication challenge with the challenged request. The manifest records a source of unknown origin as such.

### Documentation

- LIMITATIONS.md: the session key lifetime (a time, not a message count; the outstation does not expire keys), frames for another address (unsolicited responses sent to a destination other than the master's), and file reads (answered at once, one block per READ).
- INTEROPERABILITY.md: link function codes the standard does not define are ignored, as the certification procedure 6.6.2.2 accepts; the security statistics that stay 0.

---

## v1.9.1

**Date:** 2026-11-08
**Previous release:** v1.9.0

## Summary

Validation against recorded DNP3 traffic of other software: 182 captures (the ITI ICS-Security-Tools DNP3 captures, among them 140 runs of a conformance runner against the opendnp3 3.0 outstation with the runner's logs, the Zeek DNP3 traces and the igbe attack data set), committed byte-identical with their sources, revisions and SHA256. Every frame is decoded, encoded back octet for octet and checked against Wireshark's dissector and the runner's own decoding; the master and the outstation are replayed against the recorded peers. One outstation defect found this way is fixed. The recordings are software-generated or of unknown origin (evidence classes C and D): nothing here is a statement about DNP3 hardware. No exported API is added or removed.

## Changes

### Outstation

- **READ of g0v0 answers IIN2.1.** Group 0 has no variation 0; an outstation without device attribute sets answered it with IIN2.2 (PARAMETER_ERROR), one with sets with IIN2.1. It now answers IIN2.1 (OBJECT_UNKNOWN) alone in both cases, as procedure 8.6.3.2 of the DNP3 IED certification procedure verifies and the recorded opendnp3 outstation answers (`conformance-runner_opendnp3-3_8-6-3-2.pcap`, frame 4).

### Testing

- `testdata/captures`: the corpus, `manifest.json` (source, revision, original name and URL, SHA256, size, evidence class, peers, operations, limitations, files examined and not committed), `SHA256SUMS`, `coverage.json` (what the codecs find per file), Wireshark's decoding of every file (`tshark/`) and the conformance runner's logs. `make captures-verify` checks the SHA256 (CI job `Captures`); `make captures-oracle`, `captures-report` and `captures-seeds` regenerate the derived files.
- `internal/capture` (test infrastructure): pcap and pcapng reader (Ethernet, BSD loopback, IPv4, TCP reassembled per direction with retransmissions, gaps and reused address pairs, UDP), and the corpus tests: 13690 link frames and 12456 fragments encode back to the recorded octets; link, transport and application headers, IIN and object headers agree with Wireshark in every frame but the classified ones; the runner's logged octets are the reassembled streams, and its decoding of 1063 link, 1024 transport and 968 application rows, 1206 object headers and 4858 values agrees with go-dnp3's; every framing and decode error (45) is classified.
- `client`: 5543 recorded requests replayed through `Request` and `Broadcast`, byte-identical apart from the sequence number, with the recorded responses (5534 fragments, 82142 measurements) and 647 unsolicited responses accepted and confirmed; `ReadFile`, `ListDirectory`, `WriteFile`, `DeleteFile`, select before operate, LAN and non-LAN time synchronization, `DelayMeasure` and restarts against the recorded outstations.
- `server`: 5569 recorded requests sent to the outstation and its answers compared with the recorded ones (answered or not, sequence, IIN2 errors, control echoes), every difference classified; the link-layer octets of the link procedures (resets, link status, confirmed data, invalid FCV, damaged frames) replayed with the same link reactions as the recorded outstation.
- 370 fuzz seeds from the captures for `FuzzDecode` and `FuzzReader` (`link`), `FuzzDecode` (`app`), `FuzzOutstation` (`server`) and `FuzzMaster` (`client`).

---

## v1.9.0

**Date:** 2026-11-04
**Previous release:** v1.8.0

## Summary

Hardening from a low/low static analysis scan (gosec, opengrep): every narrowing integer conversion is range-checked where the scanner can see it, and the defects it pointed at are fixed. File transfer with fragments over 65547 octets failed on every block; it now works at both ends. A few out-of-range inputs that were sent wrapped are refused. New fuzz targets for the master and for session key change data, and an end-to-end test of file transfer over large fragments. No exported API is added or removed.

## Changes

### Outstation

- **File block size fits its object.** The block size announced at OPEN_FILE was the fragment size less 20, sent in two octets: with fragments over 65555 octets and a master that left the size to the outstation it was announced modulo 2^16 (100000-octet fragments announced 34444) while larger blocks were sent, and any block over 65527 octets could not be encoded, so every READ of the file was answered without its block. Blocks are now at most 65527 octets, the most a g70v5 object holds beside the handle and block number.
- **Files of 4 GiB or more.** `FSFileServer` opened them with their size modulo 2^32; it now refuses them with FILE_FATAL, and directory listings and GET_FILE_INFO give them the size 0xFFFFFFFF.
- A WRITE of an attribute of a set over 65535 no longer looks up the set modulo 2^16 before it is refused with PARAMETER_ERROR (the answer was already right).

### Master

- **`FreezeAtTime` checks its interval.** A negative interval, or one of 2^32 ms (about 49.7 days) or more, was sent modulo 2^32; it is now an `ErrInvalidOption` and nothing is sent.
- **`WriteFile` blocks fit their object.** An outstation announcing a block size over 65527 got a WRITE that could not be encoded; blocks are now at most 65527 octets.

### Objects

- `OctetStringGV(g, n)` returns variation 0 for a length outside 1..255 instead of the length modulo 256 (257 gave variation 1, -1 gave 255). No value encodes under variation 0, so such a string is refused when it is encoded.

### Testing

- `FuzzMaster` (`client`): the master, with Secure Authentication configured, against an outstation that answers every request with the fuzz input as a response, a continuation or an authentication response. Requests must end within their timeouts and Close must return.
- `FuzzKeyUnwrap` (`secauth`): AES key unwrap and the parsing of session key change data.
- `e2e/largefragment_test.go`: read and write of a 300000-octet file over 100000-octet fragments.
- Regression tests for each fix above, and for the two's complement helpers of the object codecs.

### Tooling

- The interop fixture compares the file password in constant time; the catalog generator and the upstream watch write their files with mode 0600 and clean the paths they read.
- go-ci and the release workflow use otfabric/.github v3.3.1.

---

## v1.8.0

**Date:** 2026-11-03
**Previous release:** v1.7.0

## Summary

Go 1.26 is now the minimum Go version. The exported API and the wire behaviour are unchanged.

### Changed

- `go.mod` requires Go 1.26 (was 1.23). CI tests Go 1.26 and 1.27.
- The code base has been modernised with `go fix ./...`: `sync.WaitGroup.Go`, `errors.AsType`, `slices.Backward`, `slices.Contains`, `strings.SplitSeq`, `min`, and range-over-int loops. There is no change in behaviour.

---

## v1.7.0

**Date:** 2026-11-03
**Previous release:** v1.6.0

## Summary

Hardening of event reads and of the event lifecycle against IEEE 1815-2012,
checked behaviour by behaviour with wire-level tests at both ends. Two
outstation fixes: a READ of events with a count of zero returned every
event, and a point given an event class by ASSIGN_CLASS measured its next
change from the value it was added with. The master accepts an
AUTHENTICATE_FILE answer with empty strings at offset 0. The interop suite
runs against dnp3-interop v0.11.0, with two more reference stacks: cB-Sigma
dnp3 v0.3.0 (both roles) and nfm-dnp3 1.0.1 (master). No API change.

## Changes

### Outstation

- **An event header with a count of zero names no event.** A READ of g60v2..v4 or an event group with qualifier 0x07, 0x08 or 0x09 and a count of 0 returned all buffered events, as if it had no count; it now returns none and leaves them buffered and indicated (IIN1.1..1.3). Counts above zero were already honoured, the oldest events first (IEEE 1815-2012 clause 4.2.2.7.3).
- **A point without an event class follows its value.** Updates of a point in class 0 produce no event, but the outstation kept comparing later updates with the value the point had when it was added. Once ASSIGN_CLASS gave the point a class, a change back to that value raised no event, and the master kept the value it had read in class 0. The next event is now measured from the point's current value; deadbands apply from it.

### Master

- **g70v2 with empty strings decodes at any offset.** cB-Sigma dnp3 v0.3.0 answers AUTHENTICATE_FILE with an empty user name and password whose offsets are 0; the decoder required offset 12 and dropped the answer, so `AuthenticateFile` timed out. Empty strings point at nothing, so their offsets are no longer checked; non-empty strings must still start at offset 12, and the encoder still writes 12.

### Interop

- **dnp3-interop v0.11.0**: images pinned by digest in `interop/harness.go`, the Makefile and the Interop workflow, with `DNP3_INTEROP_CBSIGMA_IMAGE` and `DNP3_INTEROP_NFMDNP3_IMAGE` to override them.
- **cB-Sigma dnp3 v0.3.0** passes every test of the features it declares, as master and as outstation: TCP, TLS, UDP, serial, dual end point, file transfer with append and authentication, Secure Authentication v5, contract 1.3.
- **Dual end point**: the poll is retried, at most twice, when the listening master reports the connection lost before it polled. Docker's port proxy accepts the outstation's redials before the master in the container listens and can hand the master one already dropped.
- **nfm-dnp3 1.0.1**, a master over TCP, is served the baseline without unsolicited responses (it cannot confirm them). Integrity polls, all-objects reads, controls and event polls are skipped with the known bug of each, reported upstream (fxodell/dnp3py#5, #7, #10).

### Tests

- `app`: an AUTHENTICATE_FILE answer with empty strings at offset 0 (cB-Sigma dnp3's) decodes and re-encodes at offset 12; a non-empty string at another offset is still malformed; a `FuzzDecode` seed.
- Scripted-master tests with exact requests (`server/eventread_test.go`): limited event reads with one- and two-octet counts, confirmed and unconfirmed, and with a count of 0 in one-, two- and four-octet counts; a READ of one event group in a buffer of several groups and classes; g2v1, g2v2 and g2v3 (CTO) reads and configured event variations; per-point event class and ASSIGN_CLASS; class 0 exclusion for every static type; CON on responses with events and not on those without; a confirmation removes the events of its response only, not those buffered since; unsolicited events kept and repeated until confirmed; FREEZE_AT_TIME_NR, IMMED_FREEZE_NR and FREEZE_CLEAR_NR executed and never answered, also when they fail or do not decode; COLD_RESTART and WARM_RESTART answered with g52v2 or g52v1, IIN2.1 without a `RestartHandler`.
- Master against scripted outstations (`client/confirm_test.go`): a solicited or unsolicited fragment that asks for confirmation is confirmed only when it parsed whole; a truncated object, or one the codec cannot size, leaves it unconfirmed and its events undelivered; one without CON is never confirmed.
- End-to-end (`e2e/eventread_test.go`): draining events four at a time delivers each once and in order; an event group read across classes; ASSIGN_CLASS of points added without a class; analog output status out of class 0 with its g42 events; offline points reported with their flags; FREEZE_AT_TIME_NR without waiting for a response.

### Documentation

- README, INTEROPERABILITY.md (coverage matrix with cB-Sigma dnp3 and nfm-dnp3, their findings), FEATURE-STATUS, TESTING and SECURITY name dnp3-interop v0.11.0 and the two stacks.
- INTEROPERABILITY.md describes count-limited and per-group event reads and when the master confirms; LIMITATIONS.md lists event headers with range or index qualifiers, the absence of a periodic freeze of the outstation's own, and that output status follows the application.

---

## v1.6.0

**Date:** 2026-11-02
**Previous release:** v1.5.4

## Summary

ACTIVATE_CONFIG with its answer, the status of requested operation (g91v1),
at both ends, and two client options to withhold application confirmations
for tests. The codec decodes g91v1 with a count qualifier, as DSC go-dnp3
sends it, where it took only free format: a master dropped such an answer
and timed out. Public API additions only.

## Changes

### Codec

- **g91v1 with a count or range qualifier**: the object delimits itself (time delay, count, then length, status code and text per entry; IEEE 1815-2012 Annex A, group 91), so `app.Decode` now takes it with a count (0x07, 0x08), range or free-format qualifier. `Decode` of DSC go-dnp3's answer `C0 81 00 00 5B 01 07 01 00 00 00 00 01 01 00` failed with `app: invalid qualifier: 0x07 for free-format g91v1`. A g91v1 object is still an `app.Raw`, and a free-format one is still carried as it is, whatever its content; one sent without a size must be a valid status (`app.ErrInvalidValue` otherwise).
- **`app.ActivateConfigStatus`** (`Delay`, `Results`) and **`app.ActivateConfigResult`** (`Code`, `Text`): `app.ParseActivateConfigStatus(data)` reads the data of a g91v1 object (`app.ErrMalformed`), `ActivateConfigStatus.Raw()` encodes one (`app.ErrInvalidValue`).

### Outstation

- **`server.ActivateConfigHandler`**, an optional interface of the `Handler`: `ActivateConfig(ctx, headers) (app.ActivateConfigStatus, app.IIN)`. When the handler implements it, ACTIVATE_CONFIG goes to it instead of `ApplicationHandler`, and the response carries the status in one g91v1 object with qualifier 0x07; an IIN2 error bit answers without it. A status that does not encode or fit a fragment is answered with PARAMETER_ERROR. `ApplicationHandler` is unchanged and still answers ACTIVATE_CONFIG with IIN bits only when the handler has no `ActivateConfig`.

### Master

- **`Client.ActivateConfig(ctx, headers...)`** sends ACTIVATE_CONFIG with file specifications (g70v8) or octet strings (g110) and returns the status of every g91v1 object of the response; `dnp3.ErrProtocol` when there is none or it does not parse. It is never retried.
- **`client.WithSolicitedConfirm(bool)`** and **`client.WithUnsolicitedConfirm(bool)`**, on by default: off, the client confirms no solicited, or no unsolicited, response. They are test and diagnostic options, to watch an outstation keep unconfirmed events or repeat an unconfirmed unsolicited response; a multi-fragment response stalls after its first fragment without confirmations.

### Tests

- Known vectors, error paths and round trips of g91v1 in count, range and free-format qualifiers, with DSC go-dnp3's answer; the vectors are seeds of `FuzzDecode` and its corpus in `app/testdata/fuzz/FuzzDecode`.
- A scripted master with the exact ACTIVATE_CONFIG request and its g91v1 answer (`server/conformance_test.go`), a client against scripted outstations, and e2e tests of ACTIVATE_CONFIG and of both confirmation options (`e2e/activateconfig_test.go`).

---

## v1.5.4

**Date:** 2026-11-02
**Previous release:** v1.5.3

### Changed

- Removed interop test functionality against this stack, as requested by the maintainer of this stack: the Step Function I/O dnp3 (stepfunc) reference image. `make interop`, the Interop workflow and `interop/harness.go` no longer build or run it, and the upstream watch (`.github/upstream.json`, `internal/cmd/upstreamwatch`) no longer follows its object definitions.
- Interop runs against opendnp3, DSC go-dnp3 and dnp3py from [dnp3-interop v0.9.0](https://github.com/otfabric/dnp3-interop/releases/tag/v0.9.0), pinned by digest; the conformance run's dnp3c runner from the same release.
- README, INTEROPERABILITY, ARCHITECTURE, CONTRIBUTING, TESTING and docs/FEATURE-STATUS list the stacks go-dnp3 is tested against. No change in the library.

---

## v1.5.3

**Date:** 2026-11-01
**Previous release:** v1.5.2

### Fixed

- **Data race when a client turns a request away with `ErrBusy`.** The error read the queue length after the lock was released, while another request could leave the queue. Found by the race detector in `TestChaos`, once.
- **A client no longer runs two reconnects at once.** A reconnect whose session key change failed while the channel was lost took that for a failed dial and went on dialling, next to the reconnect of the lost channel. An outstation serves one connection per master, so each dial closed the other's and the reconnects fed each other, also after the faults had stopped: requests failed with `ErrBusy`, and a response could reach the request of another channel. Seen with secure authentication.
- **An outstation holds back a READ that follows an unsolicited response.** The time of sending was taken after the send returned, so a READ from a fast master could count as sent first, and was answered while the response waited for its confirmation.

### Tests

- Regression tests: a full queue under the race detector, and one reconnect when the key change fails on a lost channel.

---

## v1.5.2

**Date:** 2026-11-01
**Previous release:** v1.5.1

### Changed

- Interop runs against dnp3-interop v0.8.0 (contract 1.4), pinned by digest. No change in the library.
- Regression tests of the outstation's frozen counter events (`EventOnChange`, unchanged): a freeze of an unchanged counter sets the snapshot and its time and raises no event; value and flag changes raise theirs; event classes, time stamps in g23v5, g23v6 and g21v5, confirmation and replay. `interop/counters_test.go` runs them against reference masters, and a go-dnp3 master against outstations whose counters really change.
- `INTEROPERABILITY.md`: this is go-dnp3's policy. What IEEE 1815 says of it has not been read, and nothing here claims the standard permits or prohibits it.

---

## v1.5.1

**Date:** 2026-10-31
**Previous release:** v1.5.0

### Changed

- Policy 1.2: build output in `bin/` and `release/`, a per-package coverage floor, and more tests and CI. No change in behaviour.

---

## v1.5.0

**Date:** 2026-10-30
**Previous release:** v1.4.1

## Summary

Hardening of both ends against hostile or unlucky peers: bounded READ and
ASSIGN_CLASS work, TLS handshake timeouts, listeners and UDP sockets that
survive transient errors, and panics contained to one request. The
outstation keeps the quality and time quality of more values. The master
synchronizes the time before its startup integrity poll and no longer
fails the startup sequence on a step the outstation rejects. Interop runs
against dnp3-interop v0.6.0 (with DSC go-dnp3 v0.8.2).

## Changes

### Outstation

- **Bounded READ work**: a READ plans at most four complete reads of the database (plus 1024 objects); headers beyond that, such as hundreds of repeated class 0 headers, are answered with IIN2.2 instead of holding the database for seconds.
- **Bounded ASSIGN_CLASS work**: a range header walks the points that exist, not every index it names, so `0..0xFFFFFFFF` takes as long as the database is large instead of minutes under the database lock.
- **Deadbands**: `Add` refuses a NaN, infinite or negative `PointConfig.Deadband` (`ErrInvalidOption`), and a WRITE of one (g34) is answered with IIN2.2. A NaN deadband silently stopped events for value changes, and a negative one raised an event for every update.
- **Frozen analog inputs without flag** (g31v5, g31v6) whose flags are not ONLINE alone are reported with flags (g31v1, g31v2), like the other analog inputs. An ONLINE analog input whose value an integer variation without flag cannot carry (out of its range, NaN) is reported with flags too, which say OVER_RANGE, instead of as a clamped number.
- **Events recorded while the time was unsynchronized**: binary and double-bit input events in the default or configured variation (g2v2, g4v2) are reported with relative time (g2v3, g4v3) under an unsynchronized CTO (g51v2), even when they are read after a time sync; a master that asks for g2v2 or g4v2 still gets them. The CTO of relative-time events now reflects when each event was recorded, not when it was read.
- **TLS handshake timeout**: an accepted TLS connection must finish its handshake within 10 s, or it is closed (`TLS handshake failed`); a peer that stalls it no longer holds a connection slot. `DialAndServe` bounds its dial and handshake the same way.
- **Accept errors**: `Serve` (and `Group.Serve`) keep accepting after an `Accept` error other than a closed listener, such as running out of file descriptors, with a pause that doubles up to a second; before, any error but a timeout stopped the listener for good.
- **UDP**: `ServeUDP` keeps serving after a read or write error that concerns one datagram (an ICMP unreachable, a send to a route that went away); only a closed socket ends it.
- **Panics**: a panic while serving a request, in go-dnp3 or in the application's `Handler`, is logged with its stack and the request goes unanswered; the association and the process go on.

### Master

- **Time sync before the integrity poll**: when the outstation asks for the time (NEED_TIME) and `WithTimeSync` is set, the startup sequence synchronizes it before its integrity poll, and the automatic tasks after a restart queue the time sync before the integrity poll, so the poll's events carry synchronized time.
- **Startup steps the outstation rejects**: a step answered with an error IIN (an `IINError`, such as IIN2.0 to DISABLE_UNSOLICITED from an outstation without unsolicited responses) is logged (`startup step rejected`) and the sequence goes on; before, `Connect` failed and closed a working channel.
- **Timeouts**: the default dialer has a 10 s connect timeout, and the TLS handshake is bounded to 10 s, so `Connect(context.Background())` against an outstation that stalls it fails instead of hanging.
- **UDP**: a client on `UDP(addr)` keeps its socket after an ICMP port unreachable (an outstation not listening yet, or restarting), which a connected UDP socket reports as ECONNREFUSED; the request is repeated by the response timeout instead of the channel being lost.
- **Panics**: a panic while receiving a fragment, in go-dnp3 or in the application's handler, is logged with its stack and the fragment is lost; the client and the process go on.

### Security

- **Secrets in formatted output**: `app.FileAuthentication` and `secauth.User` format and log (`String`, `GoString`, `LogValue`) without their password, authentication key or keys, so printing a decoded request or a configuration does not reveal them.

### Tests

- Interop against [otfabric/dnp3-interop v0.6.0](https://github.com/otfabric/dnp3-interop/releases/tag/v0.6.0): DSC go-dnp3 v0.8.2, and go-dnp3's master and outstation are also tested against more ASSIGN_CLASS and DIRECT_OPERATE_NO_ACK peers.
- `TestDeferredReadTakesUnsolicitedEvents` gives the READ a second before the unsolicited confirm timeout, so a slow runner under the race detector no longer fails it.

---

## v1.4.1

**Date:** 2026-10-21
**Previous release:** v1.4.0

## Summary

The last open point of the IED certification run is closed: a control
whose request carries a status is no longer carried out (TB2014-002), so
3.1r1 passes without a warning. A go-dnp3 master reports a control the
outstation answers NOT_SUPPORTED, with IIN2.2, with its statuses again.
Interop runs against dnp3-interop v0.5.1.

## Changes

### Outstation

- **Controls with a request status** (TB2014-002; IEEE 1815-202x; 3.1r1 8.2.6): a SELECT, OPERATE or DIRECT_OPERATE whose control block carries a nonzero status is answered with FORMAT_ERROR without calling the `Handler`, instead of being carried out. A Handler's `Command.Value` now always has status zero.

### Master

- **NOT_SUPPORTED controls**: a control response that sets an error IIN but echoes the request reports its statuses, as a `CommandError` with the status of the first control that failed, instead of an `IINError`. Since v1.4.0, a go-dnp3 outstation sets IIN2.2 with NOT_SUPPORTED, as opendnp3 always has; against all of them `Operate` returns the statuses again. A response without an echo is still an `IINError`.

### Tests

- Interop against [otfabric/dnp3-interop v0.5.1](https://github.com/otfabric/dnp3-interop/releases/tag/v0.5.1): its published images pinned by digest, the locally built image from its source; the conformance run's dnp3c runner from the same release.

---

## v1.4.0

**Date:** 2026-10-21
**Previous release:** v1.3.2

## Summary

A security fix: a malformed READ of a file transport object could crash the
outstation process. Upgrade if a master you do not control can reach your
outstation.

Every deviation that the DNP Users Group's IED certification procedures
found in the outstation is fixed. The procedures (dnp3c: 3.1 rev 1 at subset levels 2 and 3, 2.7 at level 2) now pass and run
in CI.

Some answers change, and a go-dnp3 master reports them differently:

- a control answered NOT_SUPPORTED, and a read of a point type the
  outstation has none of, now come back as an `IINError`;
- an OPERATE after the select timeout now gets TIMEOUT;
- a READ sent while an unsolicited response awaits its confirmation is now
  answered only after it.

## Changes

### Security

- **A crash on a malformed request** (security): a READ of g70v5 (file transport) under a qualifier that carries indices but no objects made the outstation panic and took the whole process down, for any master that can reach it (v1.3.2 and earlier). The outstation now answers it, and every other header whose objects lack the value their variation needs (controls, time writes, the IIN bits, deadbands, octet strings, attributes, freeze at time), with IIN2.2. The master no longer assumes the time delay object of a restart or delay measurement response either. Found by `FuzzOutstation` in CI; the input is kept as a seed.

### Outstation

- **Controls** (3.1r1 8.2.1.2.3, 8.2.1.2.4, 8.2.1.2.10, 8.4.1.2.x): an OPERATE that matches its SELECT but comes after the select timeout is answered with TIMEOUT, not NO_SELECT (IEEE 1815-2012 Table 11-4). A control the handler answers with NOT_SUPPORTED, for example of a point the outstation does not have, also sets IIN2.2 (PARAMETER_ERROR), as opendnp3 does; the echo is still sent. A go-dnp3 master reports such a response as an `IINError` instead of a `CommandError`.
- **CTO of relative-time events** (3.1r1 8.14.2m, 8.15.3, 8.22m): with `WithTimeSync`, g51v2 (unsynchronized) until the first time synchronization after the start or a restart, and again once twice the interval has passed without one; g51v1 otherwise, also while IIN1.4 asks for the next synchronization. It was always g51v1. A restart (`Server.Restart`, or a COLD_RESTART or WARM_RESTART handler that calls it) now forgets the synchronization: IIN1.4 and g51v2 until the next one.
- **Reads of variations without flags** (3.1r1 8.24.2d to 8.24.2f): a counter, frozen counter or analog input whose flags are anything but ONLINE alone is reported with flags (g20v1/v2, g21v1/v2, g30v1/v2) when g20v5/v6, g21v9/v10 or g30v3/v4 is read, as the packed binary variations already were, so that its quality is not hidden.
- **Reads of a type without points** (3.1r1 8.13.2d, 8.16.1.2.4, 8.21, 8.22, 8.24.2b): a read of the static or event objects of a type of input or output point the outstation has none of is a null response with IIN2.1 (OBJECT_UNKNOWN), as TB2016-001 and the 3.1r1 procedure require; it was a null response without it. A read of the events of a type the outstation has, while it has no events of it, is still a plain null response. A go-dnp3 master reports the response as an `IINError`.
- **Broadcast indication** (3.1r1 8.6.5b): after a broadcast to 0xFFFE (confirmation required) or 0xFFFF (optional), the response that reports IIN1.0 asks for an application confirmation, and IIN1.0 is cleared when it arrives; it never asked for one. After a broadcast to 0xFFFD, IIN1.0 is still cleared once reported.
- **READ while an unsolicited response waits for its confirmation** (3.1r1 8.11.2a, 8.11.2.5): the READ is answered once the response is confirmed, or once its confirm timeout expires and before it is repeated (IEEE 1815-2012 4.6.6 rule 16, TB2015-002a), instead of at once. A READ from another master than the one the response went to, or one that came before it (the datagram that starts a UDP session), is answered at once; a later request supersedes the deferred READ, which is then not answered. A repeated unsolicited response carries the indications as they are when it is repeated, e.g. without IIN1.7 once the master cleared it, instead of those of its first transmission. A READ answered at the confirm timeout reports the events of the unconfirmed unsolicited response, which is then not repeated (8.11.2.5), and no unsolicited response is repeated while a solicited one is in progress, between its fragments or before its confirmation. `Unsolicited.Retries` below zero repeats an unsolicited response until it is confirmed (3.1r1 8.11.2.5 configures it).

### Tests

- **IED conformance procedures in CI** (`make conformance`, [conformance.yml](.github/workflows/conformance.yml)): dnp3c 0.2.0 runs the DNP3 IED Certification Procedure, 3.1 rev 1 at subset levels 2 and 3 and 2.7 at level 2, against a test outstation built on the library ([internal/cmd/conformance](internal/cmd/conformance)), with its Device Profile in `device.ini` there. dnp3c runs in [otfabric/dnp3-interop](https://github.com/otfabric/dnp3-interop)'s dnp3c runner image, which `make conformance-image` builds from dnp3-interop's source at `CONFORMANCE_COMMIT`; dnp3c and the runner are GPL-3.0-only, are not in this repository, and the image is not published. Not a certification.
- **Fuzzing failures can be reproduced**: the CI fuzz job uploads the inputs a failing target writes (this is how the crash above was found).

---

## v1.3.2

**Date:** 2026-10-21
**Previous release:** v1.3.1

## Summary

Interop against dnp3-interop v0.4.3, whose four adapters now follow its
container contract and one of whose images is built locally, and an
interop test that no longer fails when a master's first requests cross
opendnp3's startup unsolicited response. No change of the library.

## Changes

### Tests

- Interop against [otfabric/dnp3-interop v0.4.3](https://github.com/otfabric/dnp3-interop/releases/tag/v0.4.3): its published images pinned by digest (`interop/harness.go`, Makefile, `.github/workflows/interop.yml`), and the remaining image built locally from dnp3-interop's source at the release's commit. Its upstream's licence allows testing with the library but not redistributing it, so that image is no longer published ([dnp3-interop#19](https://github.com/otfabric/dnp3-interop/issues/19)); `make interop` and the interop workflow build it first.
- The no-ack and broadcast interop tests wait 15 s for the effect: opendnp3 can leave a READ unanswered until its unsolicited confirm timeout (5 s) when it sent its next unsolicited response before the confirm of the first arrived. go-dnp3 confirmed both in order; the test failed about one run in forty. Recorded in [INTEROPERABILITY.md](INTEROPERABILITY.md#interop-coverage).

---

## v1.3.1

**Date:** 2026-10-20
**Previous release:** v1.3.0

## Summary

The documentation reviewed for correctness before the repository goes
public: every claim checked against the code, the comparison with the
other DNP3 stacks checked against their sources. No change of
behaviour.

## Changes

### Docs

- **The comparison with the other stacks** (README) corrected from their sources: DSC go-dnp3 has `log/slog`, `context.Context` and blocking requests, `Stats()` counters, data sets and the IED conformance procedures (dnp3c) in CI; opendnp3 and DSC can both run an outstation that dials its master; rows for multi-drop, data sets and the conformance procedures added. The Limitations name the conformance procedures go-dnp3 does not run.
- **Error semantics** (ERRORS.md, `dnp3.ErrProtocol`): a response with an unexpected sequence number is ignored, not an `ErrProtocol`; a request whose headers do not encode returns the codec error; which methods return a `*Result` together with an `*IINError`; what the `Serve` methods return after `Close`; what is retried.
- **Observability** (OBSERVABILITY.md, `dnp3.FieldLogger`): which loggers receive debug entries; the fields of each entry and the entries that were missing; the state handler on failed reconnects and on `Close`.
- **API.md**: the exported names that were missing, and the values a `Measurement` carries.
- **INTEROPERABILITY.md**: the multi-drop row, which did not render; the qualifiers, function codes and default variations as implemented; pre-shared session keys listed as a deviation; the interop matrix and the data set capabilities of DSC go-dnp3 corrected.
- **OBJECTS.md**: what Point and Kind mean, and variation 0 of the open-ended groups.
- **ARCHITECTURE, CONTRIBUTING, SECURITY**: the segment size, the state the transport keeps, the tests that exist, the release notes convention, the supported versions, aggressive mode on the outstation.
- **Citations**: the dual end point and g86v2 cite IEEE 1815-2012 without the annex subclauses, which were wrong.
- **examples/observability** shows the outstation's metrics too, as its description says.

---

## v1.3.0

**Date:** 2026-10-20
**Previous release:** v1.2.0

## Summary

The objects come from one catalog that generates the codec's table, the
points `client.Measurements` reports and OBJECTS.md; a weekly upstream
watch compares it with the upstream stacks and looks for a new
dnp3-interop release. g86v2 is now decoded as the one octet IEEE 1815-2012
defines.

**Upgrade notes**

- g86v2 (Data Set Descriptor - Characteristics) now decodes to `app.DataSetCharacteristics`, not `app.Raw`. It is a correction to IEEE 1815-2012 Annex A, released as a fix: code that type-asserted `app.Raw` for g86v2 must switch to the new type.

## Changes

### Added

- **An upstream watch**: a weekly workflow that opens or updates an issue when the object definitions of an upstream stack change, when the sizes they define differ from the catalog, or when dnp3-interop has a new release (`make upstream-watch` runs it locally).
- **OBJECTS.md**: every group and variation with its kind, size and whether it is point data.
- **`app.DataSetCharacteristics`** and **`app.DataSetFlags`**: the g86v2 object and its RD, WR, ST, EV and DF bits.

### Changed

- **The objects come from one catalog.** `app/catalog.json` lists every group and variation; the codec's table, the variations `client.Measurements` reports and OBJECTS.md are generated from it (`make generate`), and CI fails when they drift. The table is the same as before for every other object.

### Fixed

- **g86v2 (Data Set Descriptor - Characteristics) is one octet, as IEEE 1815-2012 Annex A defines it.** It was carried as a free-format `app.Raw`; it now decodes to `app.DataSetCharacteristics` and is sent with a range or index prefix like other fixed-size objects. Code that decoded g86v2 as `app.Raw` needs to switch to the new type. The upstream watch found it: DSC go-dnp3 defines it as one octet too.

### Tests

- `TestCatalog` checks every catalog entry against the codec; a wire vector and error cases cover g86v2; the upstream parsers have unit tests.

---

## v1.2.0

**Date:** 2026-10-20
**Previous release:** v1.1.0

## Summary

Several outstations behind one port or line (multi-drop), as IEEE 1815
addresses them and opendnp3 and DSC go-dnp3 serve them; and
`client.Measurements` reports every kind of point data. No breaking change.

## Changes

### Added

- **`server.Group`** (`NewGroup(servers...)`): several outstations, each a `Server` with its own link address, database, handler and options, on the same connections, serial lines or UDP sockets: `ListenAndServe`, `Serve`, `ServeConn`, `ServeUDP`, `Close`. A frame goes to the outstation it is addressed to, a broadcast to all of them, also as a master's first frame. The connection limit is the smallest `WithMaxConnections` of the servers.

### Fixed

- **An outstation could panic while splitting a response into fragments.** When a fragment was so nearly full that not even the next header without objects fitted, the packer computed -1 objects and sliced out of range, ending the outstation's goroutine for that master. It happens only for a response whose sizes meet that edge; every release before has it. The packer now starts a new fragment.
- **`Measurements` left out the time and interval (g50v4), BCD integers (g101) and unsigned integers (g102).** They are point data like any other: an application had to walk `Result.Headers` to see them, as dnp3ctl did. The other variations of group 50 (the time of time synchronization and freezes) are still not measurements.

### Tests

- `FuzzPack`: the splitting of responses into fragments, for any headers (ranges, index prefixes, octet strings, relative-time events behind a CTO) and any fragment size, with its invariants: no panic, no fragment over the size, every object kept in order, events aligned. `FuzzOutstation` also runs against an outstation with the smallest fragments and hundreds of points. Each finds the panic above within a second; neither existed when it was written.
- Interop: the masters of opendnp3, DSC go-dnp3 and dnp3py reach each of three go-dnp3 outstations behind one port by its link address; an address nobody has is not answered.
- One connection with sessions to several outstations, broadcasts to all of them, the limits and the lifecycle of a group.

---

## v1.1.0

**Date:** 2026-10-20
**Previous release:** v1.0.0

## Summary

What dnp3-interop's contract 1.3 tests, in both roles. No breaking change.

## Changes

### Added

- `Client.Broadcast(ctx, dest, fc, headers...)`: a request to the broadcast addresses 0xFFFD, 0xFFFE or 0xFFFF; the outstations answer nothing and set IIN1.0 in their next response.
- `client.FileOptions.Append`: `WriteFile` appends to the file (OPEN_FILE in APPEND mode).
- The outstation answers READ of g34, the deadbands of its analog inputs.
- **Device attribute sets** other than set 0: `server.WithAttributeSet(set, attrs, writable...)` with `AttributeSetWriteHandler`, and `Client.ReadAttributeSet`, `WriteAttributeSet`. A writable attribute takes a value of its type and the outstation keeps it.
- **Scheduled FREEZE_AT_TIME** (IEEE 1815-2012 A.23.2): a time to come is waited for and an interval repeats the freeze until `Close`, up to `server.MaxScheduledFreezes` waiting; time 0 freezes at once. A time that has passed, without an interval, is refused.

### Changed

- FREEZE_AT_TIME with a time to come or an interval is carried out, where it was refused with PARAMETER_ERROR; one with a time that has passed and no interval is now refused, where it froze at once.

### Tests

- Interop against dnp3-interop v0.4.1 (contract 1.3), both directions where a reference has the feature: device attributes, several controls in one request, freeze at time and analog freeze, deadbands, file append and authentication, event buffer overflow, link confirms and keep-alive, broadcast, the management functions, several outstations behind one port.

### Fixed

- **The values of `link.BroadcastConfirm` and `link.BroadcastOptionalConfirm` were swapped.** IEEE 1815 has 0xFFFE for a broadcast whose confirmation is mandatory and 0xFFFF for one where it is optional, as opendnp3 and DSC go-dnp3 do; go-dnp3 had them the other way round. `BroadcastNoConfirm` (0xFFFD) was right. go-dnp3 treats the three alike, so only code that compared against the values sees a difference.
- **With secure authentication, a critical broadcast was carried out unauthenticated.** A broadcast cannot be challenged, so the outstation executed a critical request sent to a broadcast address (a control, a freeze, a write) without any MAC; v1.0.0 has this too. Such a request is now carried out only in aggressive mode with a valid MAC; otherwise it is discarded, counted as a discarded message and not answered.
- **An outstation ignored a broadcast that was the master's first frame**: it had no association for the master yet. It now accepts the master on a broadcast frame as on any other.

---

## v1.0.0

**Date:** 2026-10-20
**Previous release:** v0.2.1

## Summary

The first production release. It completes Secure Authentication with
aggressive mode and security statistics, adds the dual end point (an
outstation that connects to its master), and fixes what a new full-stack
chaos test, parallel tests and an outstation fuzz target found. The
interop suite covers every feature the dnp3-interop v0.3.0 images offer,
in both directions. From this release on the API follows semantic
versioning: no breaking change without a new major version.

**Upgrade notes**

- `client.Connect` now closes the channel when the startup sequence fails (for example a refused session key change), so the client is disconnected afterwards. It used to report the error but keep the channel open. `client.Dial` is unchanged: it already closed the client.
- `client.New` refuses `WithAggressiveMode` without `WithSecureAuthentication` (`ErrInvalidOption`).
- `server.PointType` has new values after `OctetString`: `SecurityStatistic`, `BinaryOutputCommand`, `AnalogOutputCommand` and `TimeAndInterval`. A `switch` over point types may need cases for them. `Database.Add` refuses the first three, which the outstation keeps itself; `TimeAndInterval` points are added like the others, without a class.

## Changes

### Added

- **Aggressive mode** (IEEE 1815-2012 clause 7.5.2.2.4), both roles. `client.WithAggressiveMode` sends critical requests with a g120v3 object first and a g120v9 MAC over the last challenge and the request last, so the outstation executes them without a challenge. The outstation verifies the MAC and the challenge sequence number. Verified between go-dnp3's own ends: no reference in dnp3-interop implements it.
- **Security statistics** (clause 7.6): the outstation keeps the 18 statistics per association (`secauth.Statistic`), serves them as g121v1 and reports g122v2 events every `SecureAuth.StatisticsThreshold` increments in `SecureAuth.StatisticsClass`. Verified against DSC Systems go-dnp3 in both directions.
- **Dual end point**: `server.DialAndServe` connects to the master, serves the connection and reconnects with backoff (`server.Redial`), with TLS as the TLS client; `client.Accept` makes the master wait for the outstation's connection.
- **Time and interval** (g50v4): `server.TimeAndInterval` points (`app.AbsoluteTime` with `Units`), read by group and variation; like the reference outstations, not in class 0.
- **Command events** (g13, g43): an output whose `PointConfig.CommandEventClass` is set reports every executed OPERATE, DIRECT OPERATE and DIRECT OPERATE NO ACK as an event with the commanded state or value and the handler's status (`CommandEventVariation`, default g13v2 and g43v3).
- `server.SecureAuth.ReplyTimeout` (default `DefaultReplyTimeout`, 10 s): a challenge reply that arrives later is refused.
- `secauth.DefaultCritical` (shared by both roles; `server.DefaultCritical` is the same slice) and `secauth.AggressiveOverhead`.

### Fixed

- **A master without session keys stayed without them until the next key change interval** (15 minutes by default) when a key change at connect failed while the connection stayed up, or when the outstation refused its keys. It now changes them again right after an authentication failure, and keeps retrying with a backoff from 1 second while it has none.
- **`Client.Close` waited for a reconnection attempt to time out** (up to 10 seconds, or longer for a slow dial). It now ends the attempt at once.
- **File writes failed with aggressive mode, or with a receive fragment smaller than the transmit one.** The outstation sized written blocks for its responses only; it now also fits them in a request of its receive size, with room for the aggressive mode objects when secure authentication is on. The master leaves that room too.

### Tests

- A full-stack chaos test: a proxy that corrupts octets, splits and delays writes, and kills connections, while polls, controls, file reads, database updates and, with secure authentication, session key changes run at once. It checks that no data that was not sent is accepted, that no control is executed more often than it was sent, that everything recovers when the faults stop, and that nothing keeps running after Close.
- Parallel masters with their own session keys, aggressive mode, controls and file transfers against one outstation.
- `FuzzOutstation`: arbitrary request fragments into an outstation with secure authentication, file transfer and every point type (`make fuzz`, in CI).
- Interop against dnp3-interop v0.3.0 (contract 1.2): the dual end point in both roles over TCP and TLS; the extended fixture (frozen analog inputs, command events, time and interval) in both directions; security statistic events in both directions; the dnp3py fixture against all four outstations, dnp3py's included.
- Interop: requests without a response in both directions (DIRECT OPERATE NO ACK, FREEZE AND CLEAR NO ACK), reads of all objects of a group by the reference masters, security statistics in both directions. INTEROPERABILITY.md has the coverage matrix and the comparison with the reference stacks.
- In-package tests of file transfer on both ends, the dual end point and the new procedures.

### Docs

- Package documentation for `client` and `server`; doc comments on every exported field of the authentication, file and error types.
- Every document reviewed against the code: the new APIs in API.md, Secure Authentication in ARCHITECTURE.md and SECURITY.md, the new log entries in OBSERVABILITY.md, the dual end point and `Connect`'s behaviour in ERRORS.md, the interop coverage matrix and the remaining gaps in INTEROPERABILITY.md, and a `dialout` example.

---

## v0.2.1

**Date:** 2026-10-20
**Previous release:** v0.2.0

## Summary

Secure Authentication fixes found by the interop tests against DSC
Systems go-dnp3, the first other stack with SAv5 in dnp3-interop. The
interop suite now covers dnp3-interop v0.2.0 (contract 1.1): TLS, UDP,
serial, file transfer and Secure Authentication, in both directions. No
API change.

## Changes

### Fixed

- **The master replied to a challenge with a new sequence number.** The authentication reply (g120v2) now keeps the sequence number of the challenge, which is that of the critical request, and the response to the request is expected with it (IEEE 1815-2012 clause 7.4). An outstation that follows this, as DSC Systems go-dnp3 does, ignored the reply's answer and the request timed out. The outstation accepts either.
- **Every key change after the first failed against DSC Systems' outstation.** The master put the key status message into the key change data with its MAC value. The first key status after a connection has none, so only a second key change within one connection (`client.WithKeyChangeInterval`) was refused. The master now leaves the MAC out, the form every known outstation accepts; go-dnp3's outstation still accepts both.
- **DSC Systems' master could not answer go-dnp3's challenges.** The outstation sent 16 octets of challenge data; it now sends 32, which that master requires and the standard allows.

### Tests

- Interop tests for dnp3-interop contract 1.1, both directions: TLS with mutual authentication against a generated test PKI, UDP (against opendnp3's outstation from a container on its network), serial over a bridged pseudo-terminal, file transfer against the files fixture, and Secure Authentication with session key changes and a wrong update key.

---

## v0.2.0

**Date:** 2026-10-20
**Previous release:** v0.1.1

## Summary

The Secure Authentication session key change, and a fix for the UDP
outstation. Both found by the interop work for dnp3-interop's contract 1.1.

**Upgrade notes**

- `secauth.User` has a new `UpdateKey`. With it the session keys are negotiated; without it the pre-shared `Key` is used as before, so existing configurations keep working.

## Changes

### Added

- **Session key change** (IEEE 1815-2012 clause 7.5.2.3) in both roles. The master requests the key status (g120v4), wraps fresh control and monitoring direction session keys with the update key (AES-128 or AES-256 key wrap, RFC 3394) together with the key status message (g120v6), and checks the outstation's confirmation (g120v5 with a MAC over the key change, computed with the new monitoring key). It does so on every connection and at `client.WithKeyChangeInterval` (default 15 minutes). The outstation drops the session keys when the connection ends. The key status message is sent with its MAC value; the outstation accepts it with or without, as implementations differ.
- `secauth.KeyWrap`, `KeyUnwrap`, `KeyChangeData`, `ParseKeyChangeData`, `User.UpdateKey`, `User.KeyWrapAlgorithm`, `User.SessionKeyLen`.
- `app.AppendObjectValue`, the encoding of one object without its header.
- `server.ServeUDPTo`: DNP3 over UDP with the master's address known from the start, so that unsolicited responses reach it before it sends.

### Fixed

- **The UDP outstation stopped before any master spoke.** With one configured master, the association exists at once and sends its null unsolicited response. With no peer known yet, that write failed and ended `ServeUDP`, so every later request was lost. A datagram with nowhere to go is now dropped, as UDP would, and the unsolicited retries repeat it.

---

## v0.1.1

**Date:** 2026-10-20
**Previous release:** v0.1.0

## Summary

A fix for confirmations lost when the peer closes the connection right
after sending them. No API change.

## Changes

### Fixed

- **Fragments received just before the peer closed were dropped.** When a connection ended, a session could stop before handing over fragments it had already received and queued. An outstation could then miss the confirmation of a response from a master that confirms and hangs up at once, and report the same events again on the next connection. The interop suite caught it intermittently against another stack's master. Queued fragments are now delivered before the session ends.

---

## v0.1.0

**Date:** 2026-10-20
**Previous release:** none

## Summary

The first version: a DNP3 (IEEE 1815-2012) master and outstation in pure
Go, with the link layer, the transport function, the application layer and
its object library, file transfer and Secure Authentication v5 with
pre-shared keys. Verified as master and as outstation against Step
Function I/O dnp3 1.7.0, opendnp3 3.1.2 and DSC Systems go-dnp3 v0.8.1, and
as outstation against dnp3py 0.6.0, with the images of dnp3-interop v0.1.0.

## Changes

### Added

- **Link layer** (`link`, `internal/channel`) — FT3 frames and CRCs, a stream reader that resynchronises after damage, unconfirmed and confirmed user data with reset of link states and the frame count bit, test link states, link status keep-alive, broadcast and self addresses, several associations per channel.
- **Transport function** (`transport`) — segmentation and reassembly by the rules of clause 8.
- **Application layer** (`app`) — fragments, IIN, qualifiers, and an object library for every group in use: binary, double-bit, binary output, counters, frozen counters, analog inputs, frozen analog inputs, deadbands, analog outputs and their events and commands, time objects, class objects, file control (g70), internal indications, device attributes (g0), BCD and small integers, octet strings, virtual terminal objects and the secure authentication objects (g120..g122). Data set and private registration objects are carried raw.
- **Client** (`client`) — the master: reads and polls, controls (select-before-operate, direct operate, no-ack, set-points), time synchronization by both procedures, restarts, unsolicited control, assign class, freezes, device attributes, file transfer; unsolicited responses with confirmation; automatic handling of the internal indications; periodic polls; reconnect, retries, queue limit; TCP, TLS, UDP and any byte stream.
- **Server** (`server`) — the outstation: a point database with classes, variations, deadbands and batches; event buffers per master that survive reconnects; multi-fragment responses with confirmation; unsolicited responses with hold time and retries; select-before-operate with timeout and sequence checks; pattern control; freezes; restarts; time synchronization; assign class; device attributes; file transfer with a read-only `fs.FS` file server; any number of masters and connections; TCP, TLS, UDP and any byte stream.
- **Secure Authentication v5** (`secauth`, `WithSecureAuthentication`) — challenge of critical requests and HMAC replies with a pre-shared session key; session key status.
- **Observability** — `Logger`, `FieldLogger`, `ContextLogger` and `log/slog` adapters; `Metrics`, `RequestMetrics`, `ServerMetrics`; state notifications.
- **Tests** — known vectors, round trips of every variation, fuzz targets for every decoder, link procedure tests frame by frame, chaos tests on noisy and duplicating lines, an outstation conformance suite with a scripted master, end-to-end tests of every function, stress tests with many masters and concurrent requests, and the interop suite.
- **Examples** — `quickstart`, `commands`, `events`, `files`, `secure`, `observability`, and a standalone `server` and `client`.
