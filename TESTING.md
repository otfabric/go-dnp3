# Testing

How go-dnp3 is tested. What each tier covers per feature is in
[docs/FEATURE-STATUS.md](docs/FEATURE-STATUS.md); which test to write for a
change is in [CONTRIBUTING.md](CONTRIBUTING.md#tests).

## Tiers

| Tier | Command | Needs | Runs in CI |
|---|---|---|---|
| Unit and component tests, with the race detector | `make test` | Go | `CI`, Go 1.26 and 1.27, on every pull request |
| Static analysis: staticcheck and golangci-lint ([`.golangci.yml`](.golangci.yml)) | `make lint`, `make lint-ci` | Go, the linters | `CI` (golangci-lint) |
| SAST: Gosec and Opengrep, findings fixed in code ([ADR-0011](https://github.com/otfabric/engineering/blob/main/docs/adr/0011-shared-sast.md)) | `cd ../engineering && make sast REPO=go-dnp3`, from a checkout of otfabric/engineering beside this one | the engineering repository | no: on a maintainer's machine before each release |
| End-to-end: go-dnp3's master against its outstation over loopback, including chaos and stress (`e2e/`) | `make e2e` | Go | part of `make test` |
| Coverage gate | `make coverage-check` | Go | `CI` (`coverage-min: "90"`) |
| Per-package coverage floor | `make coverage-pkg-check` | Go | `CI` (`Per-package coverage`) |
| Fuzzing | `make fuzz` | Go | `CI`, 10 s per target |
| Benchmarks of the codecs (`link`, `transport`, `app`), of the outstation's READ of its whole database (`server`) and of the master's `Measurements` (`client`) | `make bench`; `make bench-smoke` runs each benchmark once | Go | no; `make bench-smoke` is part of `make check` |
| Tests on a 32-bit platform, linux/386, where an int is 32 bits (no race detector there) | `make test-386` | Go, linux/amd64 | `CI` (`Tests on linux/386`), on every pull request |
| Tests on linux/arm64, with the race detector | `make test` on an arm64 host | Go | `CI` (`Tests on linux/arm64 (race)`, GitHub's `ubuntu-24.04-arm` runner), on every pull request |
| Tests on one processor: `GOMAXPROCS=1`, `-cpu 1`, one package at a time | `make test-cpu1` | Go | `CI` (`Tests on a quarter of a processor`: `make test-cpu1` in a systemd scope with `CPUQuota=25%`, the tests compiled before, outside the quota), on every pull request |
| Soak: a client and an outstation under load, memory, goroutines and file descriptors flat ([Soak](#soak)) | `make soak` (`SOAK_DURATION`, default 10m) | Go | `Extended`, weekly, for an hour (`soak` input) |
| `make fuzz` for 10 minutes per target | `make fuzz FUZZTIME=10m` | Go | `Extended`, weekly |
| Examples: each self-contained one checks its own results and must exit successfully; the client example runs against the server example | `make examples` | Go | `CI` |
| Generated files against `app/catalog.json` | `make generate-check` | Go | `CI` |
| Cross-compilation without cgo, and the tests type-checked: linux/amd64, arm64, arm, 386; darwin/arm64; windows/amd64 | `make cross` | Go | `CI` (`Cross-compile`) |
| Interop with independent stacks, both roles | `make interop` | Go, Docker | `Interop`, on every pull request |
| DNP Users Group IED certification procedures with dnp3c | `make conformance` | Go, Docker | `Conformance`, on every pull request |
| Catalog against the upstream object definitions | `make upstream-watch` | network | `Upstream watch`, weekly |
| Recorded traffic: decode, encode, Wireshark and conformance-log oracles, client and server replay ([testdata/captures](testdata/captures/README.md)) | part of `make test`; `make captures-verify` checks the SHA256 | Go | `CI` (tests), `Captures` (SHA256) |

`make check` is the local gate. It runs `make coverage-pkg-check`, which fails
when a package is below `COVER_PKG_MIN`; run `make coverage-check` for the
gate on the total. It does not run `make fuzz`, `make e2e` on its own (`make test` includes the
suite), `make test-386`, `make test-cpu1`, `make soak`, `make interop` or `make conformance`.

All tests run on Linux in CI: amd64, arm64 and 386. No tier uses DNP3 hardware or a real serial
line, and the recorded traffic is not from identified hardware: serial is tested over byte streams, and in the interop suite over a
pseudo-terminal bridged to TCP.

## Spec tests

Tests named `TestSpec<clause>_<what>` (for example
`TestSpecTable8_1`, `TestSpec13_2_3_3_SecondConnectionRejected`)
check one requirement of IEEE 1815-2012 each; their doc comment cites the
clause, table or example and the printed page. They live in `spec_*_test.go`
files next to the code (`link`, `transport`, `internal/channel`, `app`,
`secauth`, `client`, `server`) and, where master and outstation both take
part, in `e2e/spec_*_test.go`. The standard is not in the repository: it is
copyrighted, so the tests carry clause references, not its text. A test
that pins behaviour the standard leaves open says so.
`TestSubsetLevelTables` (outstation) and `TestSubsetLevelResponses`
(master) walk the request and response rows of the subset level Tables
14-2 to 14-4 (levels 1 to 3); they check the rows, not a subset level
claim.

## Recorded traffic

[testdata/captures](testdata/captures/README.md) holds 182 network
captures of other DNP3 software, committed byte-identical (8.4 MB, no file
over 50 MB, so no extended corpus): the ITI ICS-Security-Tools DNP3
captures, including 140 runs of a conformance runner against the opendnp3
3.0 outstation with the runner's logs, the Zeek DNP3 test traces and the
igbe attack data set. They are software-generated or of unknown origin
(evidence classes C and D), not traffic of identified hardware.

`internal/capture` reads pcap and pcapng (Ethernet, BSD loopback; IPv4; TCP
reassembled per direction, UDP), runs `link.Reader`, the transport
`Reassembler` and `app.Decode` over every conversation and checks: the
manifest and SHA256SUMS; that every decoded frame and fragment encodes back
to its octets; the decoding against Wireshark's (`testdata/captures/tshark`,
`make captures-oracle`) and against the conformance runner's log; that every
error is classified; `coverage.json` (`make captures-report`); the fuzz
seeds taken from the captures (`make captures-seeds`). `client` replays the
recorded requests and procedures against the recorded responses; `server`
sends the recorded requests, and the link-layer octets of the link
procedures, to the outstation and compares its answers with the recorded
ones. The comparison rules and the classified differences are in the
captures README.

## Chaos and stress

`e2e/chaos_test.go` sends every kind of request through a proxy that
corrupts, splits and delays octets and kills connections, with and without
Secure Authentication. It checks that no data appears that was not sent, that
no control runs more often than it was sent, that every response fragment
reaches the `client.FragmentHandler` before its measurements, and that the
session recovers once the faults stop. Each run logs its random seed (`seed <n>`);
`DNP3_CHAOS_SEED=<n>` replays the faults of that seed (the timing of the two
sides still varies): the draws come from `internal/chaosrand`, SHA-256 in
counter mode over the seed, the same on every platform and Go release. For
example
`DNP3_CHAOS_SEED=42 go test -run '^TestChaos$' ./e2e`. `TestFrameChaos`
(`e2e/framechaos_test.go`) drops, duplicates and reorders whole link frames
between a master and an outstation, with the fixed seed 1815 unless
`DNP3_CHAOS_SEED` is set: every request succeeds with the data that was sent
or fails with an error ERRORS.md documents, no control runs more often than
it was sent, and the same client recovers once the faults stop. `go test
-short` shortens both from 3 s to 1 s per run. `e2e/stress_test.go` covers
concurrent requests, many masters, reconnects, rapid open and close, and
cancellation.

## No resend

`TestNoResendOfNonIdempotentRequests` (`e2e/noresend_test.go`) puts a proxy
that reads whole link frames between a master with `WithRetry` and
`WithReconnect` and an outstation, and loses the first response to one
request: by the response timeout, or by closing the connection after the
outstation carried the request out. For a direct operate, a
select-before-operate, a restart, a WRITE and a file write, the outstation
counts that its application carried each out once: the master never sends
them again (IEEE 1815-2012 4.4.4.3 Rule 9, 4.4.5 Rule 2; `client.Retry`). A
READ that lost its response is sent again, with the next sequence number,
which shows that the faults reached the master and that `WithRetry` is in
force.

## Resource budgets

Allocation and retained-memory bounds for hostile input, measured with
`runtime.MemStats` in this process (the scripted peer included). Each test
runs several times after a warm-up, logs the median and the highest run and
asserts the bound on the highest; run one alone (`-run '^<Test>$'
-count=1`), since MemStats counts the whole process.

| Test | Asserts |
|---|---|
| `TestOutstationRequestBudget` (`server/budget_test.go`) | A hostile request of the largest fragment the outstation accepts (many headers, the widest ranges, many controls, long octet strings, unknown objects, failing Secure Authentication exchanges) allocates at most 64 octets per octet of the fragment limit (`requestBudget`), a READ at most 512 octets per object reported (`readObjectBudget`), and 60 more exchanges retain at most 64 KiB (`retainedBudget`) |
| `TestEventFloodBudget` (`server/budget_test.go`) | An event flood far beyond the event buffer keeps the memory of a full buffer (a bound per buffered event, times `DefaultEventLimit`) and no more: the updates beyond it retain at most 64 KiB, and each update allocates at most its bound |
| `TestListDirectoryMemory` (`client/budget_test.go`) | The longest directory listing accepted keeps at most twice the 16 MiB bound with its decoded entries, and reading it allocates at most six times the bound; a listing that goes on for ever is refused at the bound ([LIMITATIONS.md](LIMITATIONS.md)) |

## Soak

`TestSoak` (`e2e/soak_test.go`) runs a client and an outstation over
loopback TCP for `DNP3_SOAK_DURATION` (`make soak`, `SOAK_DURATION`, default
10m; weekly for an hour in `Extended`); without it the test is skipped.
Load, all at once: points that change every millisecond (events of three
classes, polled by the automatic event poll and sent unsolicited),
integrity polls, direct and select-before-operate controls, octet string
writes, LAN time synchronizations and a file read in a loop, and a dropped
connection every 5 seconds, which the master reconnects (`WithReconnect`)
and repeats what is safe to repeat (`WithRetry`).

Method: ten windows of at least 5 s. At the end of each the load pauses, a
READ is answered, two collections run, and a checkpoint records the live
heap (`HeapAlloc`), the goroutines and the open file descriptors; a sampler
records the peak `HeapInuse` of each window every 100 ms. The first window
is the warm-up and its checkpoint the baseline. Goroutines and file
descriptors must equal the baseline at every checkpoint (waited for up to
10 s); the retained heap at the last checkpoint at most the baseline plus
1 MiB and 25 %; the peak of the last window at most that of the first load
window plus 4 MiB and 50 %. Every checkpoint is logged, so a failure shows
the trend.

## Leaks

`internal/leaktest.Check(t)`, called first in a test, fails the test when
the number of goroutines, and on Linux and macOS the number of open file
descriptors (`/dev/fd`), has not returned to what it was within 5 s after
the test's cleanups, `Close` included. The `Close` lifecycle tests of
`client` (`edge_paths_test.go`, `dual_test.go`, `limits_test.go`) and
`server` (`lifecycle_test.go`, `limits_test.go`) and the stress tests of
`e2e/stress_test.go` use it. It counts the whole process, so it is not for
parallel tests. The client's lifecycle tests in `client/lifecycle_test.go`
run in a `testing/synctest` bubble over `net.Pipe`, which itself fails a
test that leaves a goroutine behind.

## Lifecycle contract

The rows of the lifecycle contract matrix of otfabric/engineering, and the
tests that hold each for the master (`client`) and the outstation
(`server`, `Group`). The lifecycle tests wait for events or a synctest
bubble, never for a sleep.

| Row | Contract | Tests |
|---|---|---|
| L1 | Close twice returns nil | `TestNotConnectedAndClosed` (client); `TestDatabaseAPI`, `TestGroupServeAndLimits` (server, group) |
| L2 | Concurrent Close | `FuzzMaster`, `TestConnectClosedWhileDialing`, `TestDualEndpointCloseDuringDial`, `TestDualEndpointAcceptBackoffEndsAtClose` (client); `TestConcurrentClose` (server, group) |
| L3 | Close during a blocked read: a request in flight | `TestCloseWithRequestInFlight` (client: the request fails with `ErrClosed`; server: the handler's context ends) |
| L4 | Close during a write to a peer that does not read | `TestCloseDuringWrite` (client, server) |
| L5 | Close during a handshake | `TestDualEndpointCloseDuringHandshake`, `TestCloseDuringConnectLeavesNoGoroutine` (client); `TestCloseEndsTLSHandshakes` (server: `Serve` and `ServeByMasterIP`, to a server and to a group) |
| L6 | Cancel a pending request | `TestContextCancellation` (e2e), `TestDialerCancel` (client) |
| L7 | Late response | `TestSpecTable6_2_Row1_LateResponseDiscarded` (client): discarded, logged at debug level; `TestClientMetricsLateResponse` (client): reported to `ClientMetrics.OnLateResponse` (since v1.14.0), on the security lane (since v1.26.0) |
| L8 | Response after a reconnect | `TestRequestAfterReconnect` (client) |
| L9 | A callback calls a public method | `TestHandlerIssuesRequest` (client); `TestHandlerCallsServer` (server) |
| L10 | A callback calls Close | `TestCloseFromHandler` (client: the `Handler`; server: a `Handler` method), `TestCloseFromAuthorizer` (server), `TestCloseFromDualAllow` (client), `TestGroupCloseFromMember` (server), `TestLaneCloseFromObservation` (internal/logx: the logger or metrics): Close called from the callback does not wait for the goroutine it is called on and counts it as abandoned (`Abandoned`, `AbandonedRunning` until it returns); `TestHandlerStartsClose` (client and server): a callback may also start Close on another goroutine, which waits for it within `WithCloseTimeout`; the doc comments of both `Close` methods and `Handler` types say so |
| L11 | A slow callback | `TestSlowHandlerDoesNotDelayRequests`, `TestHandlerQueueBounded` (client); `TestSlowHandlerDelaysOneMaster` (server) |
| L12 | A queue at capacity | `TestQueueFull` (internal/channel), `TestQueueLimit`, `TestHandlerQueueBounded`, `TestPollsWaitForHandler` (client), `TestSpec4_5_12_OverflowUntilEveryBufferHasRoom` (server); `TestSecurityEventsAdmittedPastOrdinaryObservations`, `TestSecurityLaneBoundedAndCountedApart`, `TestRefusalEventsBatchedByReason` (server: the security events wait apart from the log entries and metrics calls, bounded and counted apart, refusals counted into one event per reason); `TestRefusalBatchesDiscardedAtClose` (server: each refusal counted into a batch `Close` discarded is a security discard); `TestFramingErrorsAdmittedPastOrdinaryObservations` (server), `TestSecurityMetricsAdmittedPastOrdinaryObservations`, `TestSecurityMetricsFloodBounded`, `TestSecurityMetricsDiscardedAtClose`, `TestAddSharedAfterClose` (internal/logx) (client: framing errors, decode errors and late responses admitted past a blocked ordinary consumer, a flood of them bounded to their share and counted as security drops, those after `Close` as security discards); `TestFramingFloodLeavesSecurityEventsRoom` (server: a flood of framing errors beyond their share of the security lane leaves a security event its place); automatic tasks dropped from a full task queue are logged at debug level, not counted |
| L13 | Concurrent sessions | `TestManyMasters`, `TestParallelMastersSecureAuthAndFiles` (e2e); `TestSpec13_2_3_3_SecondConnectionRejected`, `TestMaxConnectionsCountsFromAccept`, group multi-drop tests (server); `TestConnectionPlacesShareOnEveryAcceptPath`, `TestConnectionPlacesSources`, `TestAssociationPlacesShareOfSource`, `TestAssociationReclaimNotBeforeIdleAge`, `TestAssociationReclaimLeastRecentlyLive`, `TestDatagramAssociationsShareAndReclaim`, `TestFreezeSchedulesShare` (server, since v1.25.0: each source's share of the connections, associations and FREEZE_AT_TIME schedules, and the reclaim of idle associations) |
| L14 | A failure during startup | `TestConnectClosedWhileDialing`, `TestFailedConnectDoesNotReconnect`, `TestAcceptAttemptsShareOneAccept` (client); `TestMaxConnectionsFreedAfterHandshake` (server) |
| L15 | Shutdown(ctx) | not applicable: no `Shutdown` method |
| L16 | Close racing a reconnect | `TestCloseWhileWaitingToReconnect`, `TestCloseDuringConnectLeavesNoGoroutine` (client); `TestDialAndServeEndsWhileWaiting` (server) |

## Callback regression evidence

The rows C1 to C12 of otfabric/engineering `standards/concurrency.md` that
the tests hold for the fixes of the policy 1.8 review (v1.19.0 and later).
The repository's policy pin stays at 1.7: the open findings of the review
(DNP-2, DNP-5 to DNP-8, DNP-10, the rest of DNP-9) are not covered yet. The
staged `Database.Batch` (DNP-1) is covered from v1.23.0; the bounded
`Close` paths and decision hooks, and `Close` recognising its caller by
frame, from v1.24.0.

| Row | Tests |
|---|---|
| C1 | `TestWriteIgnoringDeadlineBounded` (internal/channel: a stream that takes write deadlines and ignores them is closed after twice the write timeout, since v1.26.0), `TestDualEndpointDecisionsShareBySource` (client: decisions of `allow` that stall for one address leave a decision for another), `TestDualEndpointOutstationDecidedWhileTheLoggerWaits` (client: a logger that does not return leaves the dual end point's accept loop running, and the outstation's connection is decided), `TestRefusalsAtAcceptLeaveMastersServed`, `TestLimitRefusalsAtAcceptLeaveMastersServed` (server: a logger or `WithSecurityEvents` function that does not return on refusals leaves `Serve`, `Group.Serve` and `ServeByMasterIP` accepting, and a master is served), `TestBlockedLoggerHoldsNoRequest` (client: a blocked logger holds no poll, and a blocked `OnFragmentReceived` no goroutine of the protocol), `TestRequestWaitsForSendLockWithinItsContext` (client); `TestBlockingStreamCloseHoldsNoOtherCloser` (internal/channel); `TestListenerCloseHoldsNoLock` (server: a listener `Close` that has not returned holds no lock of the `Server` or `Group`); `TestReaderMetricsHoldNoMaster`, `TestRefusedMasterEventHoldsNoReader`, `TestLoggerWithHoldsNoReader` (server: metrics, `WithSecurityEvents` and a `FieldLogger.With` that block hold no master on a shared reader); `TestRestartAndReconnectWaitForNoAssociation` (server: `Restart` and a master's new connection do not wait for its association blocked in `Operate`); `TestReceiveMetricsHoldNoRequest` (client); `TestWriteWithoutDeadlineBounded` (internal/channel: a `Write` without write deadlines holds the other writers for `WriteTimeout` at most); `TestBatchFunctionHoldsNoRead` (server: a `Database.Batch` function that blocks holds no master's READ) |
| C2 | `TestRequestFromOnFragmentReceived`, `TestRequestFromMetricBehindAutomaticPoll`, `TestRequestFromMetricsOfARequest`, `TestRequestFromOnFrameSentOfAConfirmation`, `TestRequestFromOnDecodeError`, `TestRequestFromOnDecodeErrorOfADroppedResponse` (client); `TestOnFrameSentAfterSessionLock` (internal/channel). `TestBatchFunctionCallsDatabase` (server: `Get`, `Update` and a nested `Batch` inside a `Database.Batch` function). `TestRestartFromRestartHandler` (server: `Server.Restart` from the `RestartHandler` of the association it restarts returns, and the association serves the next READ) |
| C3 | `TestRequestFromOnFragmentReceived`, `TestRequestFromMetricsOfARequest` (client); `TestLoggerReadsStateOnAuthenticationPaths` (client: a logger that calls `State` under secure authentication); `TestReaderMetricsHoldNoMaster`, `TestRefusedMasterEventHoldsNoReader`, `TestLoggerWithHoldsNoReader`, `TestRestartAndReconnectWaitForNoAssociation` (server); `TestReceiveMetricsHoldNoRequest` (client); `TestBatchFunctionCallsDatabase` (server) |
| C4 | `TestCloseFromOnDisconnect` (internal/channel), `TestCloseConnectionsFromOnDisconnect` (server); `TestCloseFromHandler` (server and client: `Close` from a `Handler` does not wait for its own goroutine), `TestGroupCloseFromMember` (server: `Group.Close` from a member's `Handler` or security events); `TestLaneCloseFromObservation` (internal/logx: `Close` from the logger or metrics); `TestCloseFromAuthorizer` (server), `TestCloseFromDualAllow` (client: `Close` from a decision hook); the caller is counted as abandoned (v1.24.0), recognised by the frame it runs under, not by goroutine ID: `TestNoGoroutineIdentity` (root), `TestInside`, `TestFramesNotInlined` (internal/appframe) |
| C5 | `TestReclaimKeepsAssociationInHandler`, `TestReclaimKeepsAssociationInFileClose`, `TestReclaimKeepsAssociationWithOpenFile`, `TestReclaimKeepsAbandonedDecisions` (server: an association in a `Handler`, a `File`'s `Close`, with an open file (over UDP, where a silent master leaves it open until `WithFileTimeout`) or with a decision hook call that has not returned is not reclaimed, so `WithMaxAssociations` bounds the goroutines in the application's code and a master keeps its account of abandoned decisions, since v1.26.0; a handler call that starts between the reclaim's check and the association's end is not covered), `TestDualEndpointDecisionsBounded`, `TestDualEndpointDecisionShareCounts`, `TestDualEndpointOutstationBeyondItsShare` (client: the decisions of `allow`, 8 in all, 1 per IPv4 address or IPv6 /64, the last place kept for the outstation's address); `TestDualEndpointRefusalsCountedWhileTheLoggerWaits`, `TestDualEndpointReportsEndAtClose`, `TestDualEndpointReportsEachKind` (client: the entries of the accept loop, one per kind while the logger is busy, with the count of each, written before `Close` returns); `TestRefusedConnectionEventsInOrder`, `TestRefusedConnectionEventsCountedWhenLate` (server: the events of refused connections, one per reason while one waits with the refusals it stands for in `Count` (since v1.25.0), none dropped, also before the goroutine of the accept loop's log entries runs); `TestQueueCombinesEntriesAndKeepsEventsInOrder`, `TestLaneDeliversInOrder`, `TestLaneBounded` (internal/logx: the observations of a client or server, in order, at most `LaneDepth` waiting, drops counted); `TestBatchCapacityBounded` (server: at most `MaxConcurrentBatches` `Database.Batch` functions at once, one more refused at once with `ErrBatchBusy`, counted) |
| C6 | `TestLaneBounded` (internal/logx), `TestObservationsBoundedAndCounted` (server: dropped and discarded observations counted); `TestApplicationResponsesBoundedWithGap` (client: responses to the application's requests held for a slow `Handler` bounded, the gap in `ResponseInfo.Missed`); `TestStateChangesCoalesced` (client: state changes for a slow state handler coalesced); `TestBatchCapacityBounded` (server: at most `MaxBatchUpdates` staged updates per `Database.Batch`, beyond refused with `ErrBatchFull` and nothing applied, counted) |
| C8 | `TestEventsInCommitOrder` (server: a logger that blocks during a commit leaves every master's events in commit order); `TestObservationsBoundedAndCounted`, `TestRefusedMasterEventHoldsNoReader` (server: a blocked `WithSecurityEvents` gets the events in order, drops and discards counted); `TestStateChangesCoalesced` (client: the latest state is delivered); `TestBatchConflictOneCommits` (server: of two `Database.Batch`es on one point, one commits and the other gets `ErrBatchConflict`; events in commit order), `TestBatchInvalidated` (server: a point removed or replaced while the function ran: `ErrBatchInvalidated`), `TestBatchFailureAppliesNothing` (server: a function that fails applies nothing and reports no event); `TestBatchReplacedPointInvalidated` (server: a point replaced or removed and added while the function runs, before it stages its update: `ErrBatchInvalidated`, the new point's value stays), `TestBatchFreezeClearOfZeroCounterNoConflict`, `TestBatchRepeatedFreezeClearsLeaveCounterBatches` (server: a commit that changes only a point's time, `FREEZE_CLEAR` of a counter at 0, refuses no Batch), `TestBatchFreezeClearOfNonzeroCounterConflicts` (server: a clear that changes the counter still refuses one), `TestSameReading` (server); `TestMetricsInProtocolOrder` (client: a request's `OnFragmentSent`, its response's `OnFragmentReceived` and its `OnRequestDone` in that order) |
| C11 | `TestCloseBoundedWhileHandlerBlocks`, `TestObservationsBoundedAndCounted`, `TestFreezeTimersAfterClose` (server), `TestCloseBoundedWhileOpenerBlocks`, `TestCloseAbandonsBlockedMetrics` (client): `Close` returns within `WithCloseTimeout`, and only the goroutines it counted (`Abandoned`, `AbandonedRunning`) are still in application code; `TestCloseBoundedWhileStreamCloseBlocks`, `TestCloseBoundedWhileListenerCloseBlocks`, `TestGroupCloseBoundedWhileTLSCallbackBlocks` (server), `TestCloseBoundedWhileStateHandlerBlocks`, `TestCloseBoundedWhileStreamCloseBlocks`, `TestCloseBoundedWhileDualListenerCloseBlocks`, `TestAcceptCountedAtClose`, `TestAcceptConnClosedWhateverEndedTheLastAttempt` (client): the `Close` of the application's listeners and streams, `tls.Config` callbacks, the last state change and a pending `Accept` are bounded and counted; `TestCloseWaitsForScheduledFreeze` (server: a due `FREEZE_AT_TIME` commits before `Close` returns); `TestAuthorizerBoundedByDecisionTimeout`, `TestClassifyBoundedByDecisionTimeout` (server), `TestDualAllowBoundedByDecisionTimeout` (client): a decision hook that does not return within `WithDecisionTimeout` fails closed, keeps its capacity until it returns, its late answer is counted; `TestDecide` (internal/decision); `TestLaneBounded` (internal/logx); `TestCloseWaitsForNoWrite` (internal/channel) |
| C7 | the late allow of `WithAuthorizer`: `TestAuthorizer_LateAllowRefuses` (server); `TestOperateWithoutResponseOutcomeUnknown` (client: a control sent without a response is reported with `dnp3.ErrOutcomeUnknown`); `TestBatchNotRetried` (server: a `Database.Batch` refused at its commit does not call its function again) |
| C9 | not applicable: no persistence store |
| C10 | `TestBatchGoexitUnlocksDatabase`, `TestBatchFailureAppliesNothing` (server: a `Database.Batch` function that returns an error, panics or calls `runtime.Goexit` applies nothing and frees its capacity); `TestStreamWriteGoexitUnlocksWrites` (internal/channel); `TestDualEndpointDecisionsBounded` (client, `allow` off the accept loop); `TestHandlerGoexit`, `TestTLSCallbackGoexit`, `TestReaderGoexitClosesChannel`, `TestReconnectDialerGoexit`, `TestDualEndpointAllowGoexit` (v1.17.0); `TestDualEndpointReportsAfterTheLoggerEndsItsGoroutine` (client: a logger that ends the goroutine writing the accept loop's entries); `TestListenerCloseGoexit` (server: a listener `Close` that ends its goroutine; `Server.Close` and `Group.Close` return); `TestAuthorizer_FailuresRefuse` (server: an `Authorizer` that calls `runtime.Goexit` refuses its request) |
| C12 | `TestReceiveAllocationsWithoutMetrics` (client), `TestSendAllocationsWithoutMetrics` (internal/channel), `TestDispatch_AllocationBudgetUnset` (server) |

## Interop

The suite in `interop/` is behind the `interop` build tag, and consumes the
images of [otfabric/dnp3-interop](https://github.com/otfabric/dnp3-interop)
at the release pinned in the Makefile, `interop/harness.go` and
`.github/workflows/interop.yml`. [README.md](README.md#interop-tests) explains
how the images are obtained; the peers and results are in
[INTEROPERABILITY.md](INTEROPERABILITY.md#interop-coverage).

| Variable | Effect |
|---|---|
| `DNP3_INTEROP_OPENDNP3_IMAGE`, `DNP3_INTEROP_DSCSYSTEMS_IMAGE`, `DNP3_INTEROP_DNP3PY_IMAGE`, `DNP3_INTEROP_CBSIGMA_IMAGE`, `DNP3_INTEROP_NFMDNP3_IMAGE` | Use another image of that peer |
| `DNP3_INTEROP_ADAPTERS` | Comma-separated subset of `opendnp3`, `dscsystems`, `dnp3py`, `cbsigma`, `nfmdnp3` |

| `DNP3_REQUIRE_INTEROP=1` | Fail instead of skip when Docker is not available. `make interop` and the `Interop` workflow set it |

The containers reach the outstations and masters of the suite as
`host.docker.internal` (`--add-host=host.docker.internal:host-gateway`), and
the suite's listeners bind the one address that name leads to, never all
interfaces: 127.0.0.1 under Docker Desktop, which forwards it to the host's
loopback, and the gateway of the default bridge network under Docker Engine
on Linux. The TLS test PKI and the in-container UDP master reach the
containers in a Docker volume made for the test, never as files on the host.

Run with plain `go test -tags=interop` and without Docker, a test skips and
says so. An image that cannot be run fails the test in either case. Otherwise a subtest skips
only when a peer's image declares that it lacks the role or feature, when
(one frozen counter case in `interop/v13_test.go`) the test's precondition
does not hold, or when a scenario that a known bug breaks as a whole shows
it. Known bugs are waivers in `interop/harness.go` (`knownBugs`) for one
peer, role and upstream version: at that version the deviation is a known
difference, and a waiver whose bug no longer shows fails the test as stale;
at any other version the behaviour is checked as for every peer
([INTEROPERABILITY.md](INTEROPERABILITY.md#interop-coverage)).

The `Self-interop` workflow, dispatched by hand, runs the suite against a
published go-dnp3 image (`dnp3-interop-otfabric`); its `image` input must be
an exact `vX.Y.Z` tag or a `@sha256:` digest, and the job summary records the
digest tested.

## Conformance

`make conformance` runs dnp3c against the test outstation in
[internal/cmd/conformance](internal/cmd/conformance), whose README describes
the setup and how to run a single procedure. `make conformance` exits
non-zero when a procedure fails or is excluded. Reports are written to
`bin/conformance/results/<revision>/L<level>/report.html`. This is not a
certification ([LIMITATIONS.md](LIMITATIONS.md#conformance-and-certification)).

## Coverage policy

The floor is 90 %, set by `coverage-min` in
[ci.yml](.github/workflows/ci.yml) and `COVER_MIN` in the Makefile.
`make coverpkg-check` keeps CI's `coverpkg` equal to the Makefile's
`COVER_PKGS`. Coverage is measured over all library packages at once, so the
e2e suite and the client and server tests count for each other's packages.
Each package has a floor of its own, `COVER_PKG_MIN` (90 %), checked by
`make coverage-pkg-check` on the same profile.

Left out of `COVER_PKGS`, and why:

| Package | Reason |
|---|---|
| `examples/...` | Programs, run by `make examples` |
| `internal/cmd/...` | Tools: the catalog generator, the upstream watch and the conformance outstation |
| `e2e` | Holds only tests |
| `interop` | Behind a build tag; holds the harness and tests |

## Fuzzing

Targets: `FuzzDecode` and `FuzzReader` (`link`), `FuzzReassembler`
(`transport`), `FuzzDecode`, `FuzzDecodeFileDescriptors` (a directory's
content) and `FuzzParseActivateConfigStatus` (g91v1) (`app`), `FuzzOutstation` and `FuzzPack`
(`server`), `FuzzMaster` (`client`: the master against an outstation that
answers every request with the fuzz input, with Secure Authentication
configured) and `FuzzKeyUnwrap` (`secauth`: session key change data). `make fuzz` discovers the targets
(`go test -list '^Fuzz'` in every library package) and runs each for
`FUZZTIME` (default 30s), so a new target runs without being listed. The
`Extended` workflow takes its `fuzztime` input only in the form of a number
followed by `s`, `m`, `h` or `x` (such as `10m`).

The corpora hold seeds taken from the recorded traffic
(`capture-<file>-<frame>`, written by `make captures-seeds`): one per shape
of fragment, every fragment the decoder refuses, link frames and the octets
around framing errors. `FuzzReassembler`, `FuzzPack`, `FuzzKeyUnwrap`,
`FuzzDecodeFileDescriptors` and `FuzzParseActivateConfigStatus` have
hand-written seeds named after the case they cover (valid input, limits,
truncation, sequence and length errors).

When a target fails, Go writes the input to `testdata/fuzz/<Target>/` in the
package. To keep it as a regression test, fix the cause and commit that file;
`go test` then replays it on every run. Reproduce one input with
`go test -run '<Target>/<file>' ./<package>`.

## When CI runs

| Event | Workflow | What runs |
|---|---|---|
| Pull request | `pr.yml` | `docs.yml` (docsync, otfabric-policy) always; `ci.yml`, `conformance.yml`, `interop.yml` unless every changed file is documentation; then `OT Fabric Required Checks` |
| Push to a branch | none | nothing; dispatch `ci.yml`, `conformance.yml`, `interop.yml` to test a branch without a pull request |
| Push to `main` | `docs.yml` | the light checks; the merged commit was tested as the pull request's merge commit |
| Schedule | `codeql.yml`, `upstream-watch.yml`, `extended.yml` | the scheduled runs, on `main`; `extended.yml` runs `make fuzz` for 10 minutes per target and `make soak` for an hour |
| Release | `release.yml` | the release workflow tests the release commit again |

Documentation means an added or modified `*.md` file outside `.github/`, `testdata/` and `vendor/`, other than `AGENTS.md` and `CLAUDE.md`. A deleted or renamed document, or any other file, runs everything. `OT Fabric Required Checks` fails unless every job that applies succeeded; its summary lists them.
