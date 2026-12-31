//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The waiver logic and the results, without Docker.

func TestFindWaiver(t *testing.T) {
	table := []waiver{
		{id: "a-old", adapter: "a", version: "1.0", behaviour: "b"},
		{id: "a-new", adapter: "a", version: "2.0", behaviour: "b"},
		{id: "c", adapter: "c", version: "1.0", behaviour: "b"},
	}
	for _, tc := range []struct {
		adapter, version, behaviour string
		want, other                 string
	}{
		{"a", "1.0", "b", "a-old", ""},
		{"a", "2.0", "b", "a-new", ""},
		// Another version of a: no waiver applies, and the run says which
		// version has one.
		{"a", "3.0", "b", "", "a-new"},
		{"a", "1.0", "other", "", ""},
		{"c", "2.0", "b", "", "c"},
		{"d", "1.0", "b", "", ""},
	} {
		w, other := findWaiver(table, tc.adapter, tc.version, tc.behaviour)
		if id(w) != tc.want || id(other) != tc.other {
			t.Errorf("findWaiver(%s %s %s) = %q, %q; want %q, %q", tc.adapter, tc.version, tc.behaviour, id(w), id(other), tc.want, tc.other)
		}
	}
}

func id(w *waiver) string {
	if w == nil {
		return ""
	}
	return w.id
}

// TestKnownBugsWellFormed: every waiver is versioned, has an id that the
// results accept, a scope and an evidence URL, and no two share an id or a
// behaviour of one version of one adapter.
func TestKnownBugsWellFormed(t *testing.T) {
	ids := map[string]bool{}
	keys := map[string]bool{}
	for _, w := range knownBugs {
		if !resultID.MatchString(w.id) || w.version == "" || w.behaviour == "" || w.what == "" {
			t.Errorf("waiver %+v: id, version, behaviour and what are required", w)
		}
		if w.role != "client" && w.role != "server" {
			t.Errorf("waiver %s: role %q", w.id, w.role)
		}
		if !strings.HasPrefix(w.evidence, "https://") {
			t.Errorf("waiver %s: evidence %q is no URL", w.id, w.evidence)
		}
		k := w.adapter + " " + w.version + " " + w.behaviour
		if ids[w.id] || keys[k] {
			t.Errorf("waiver %s: duplicate", w.id)
		}
		ids[w.id], keys[k] = true, true
	}
}

var resultID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// fakeTB records what a test helper does to its test.
type fakeTB struct {
	testing.TB
	mu       sync.Mutex
	name     string
	errors   []string
	logs     []string
	cleanups []func()
}

func (f *fakeTB) Helper()      {}
func (f *fakeTB) Name() string { return f.name }
func (f *fakeTB) Error(args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errors = append(f.errors, fmt.Sprint(args...))
}
func (f *fakeTB) Logf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
}
func (f *fakeTB) Cleanup(fn func()) { f.cleanups = append(f.cleanups, fn) }
func (f *fakeTB) Failed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.errors) > 0
}
func (f *fakeTB) Skipped() bool { return false }

// end runs the cleanups, last first, as the end of a test does.
func (f *fakeTB) end() {
	for _, fn := range slices.Backward(f.cleanups) {
		fn()
	}
}

func testWaiver(name string) *waiver {
	return &waiver{id: "test-" + name, adapter: "ref", role: "server", version: "1.0", behaviour: name,
		what: "the deviation " + name, evidence: "https://example.com/issues/" + name}
}

// TestKnownBugCheckStale: a waiver whose deviation never shows fails the
// test at its end; one that shows, or no waiver, does not. Before waivers
// were versioned and checked, a fixed bug stayed logged as known and the
// test passed.
func TestKnownBugCheckStale(t *testing.T) {
	t.Run("stale", func(t *testing.T) {
		f := &fakeTB{TB: t, name: t.Name()}
		k := newKnownBugCheck(f, testWaiver("stale"))
		if len(f.cleanups) != 1 {
			t.Fatalf("%d cleanups, want the stale check", len(f.cleanups))
		}
		f.end()
		if len(f.errors) != 1 || !strings.Contains(f.errors[0], "stale waiver test-stale") {
			t.Errorf("errors %q, want the stale waiver", f.errors)
		}
		if k.seen.Load() {
			t.Error("seen without shows")
		}
		if n := notesUnder(t.Name()); len(n) != 1 || n[0].outcome != outcomeFail {
			t.Errorf("notes %+v, want one fail", n)
		}
	})
	t.Run("reproduced", func(t *testing.T) {
		f := &fakeTB{TB: t, name: t.Name()}
		w := testWaiver("reproduced")
		k := newKnownBugCheck(f, w)
		for range 2 {
			if !k.shows() {
				t.Fatal("shows is false with a waiver")
			}
		}
		f.end()
		if len(f.errors) != 0 {
			t.Errorf("errors %q", f.errors)
		}
		if len(f.logs) != 1 || !strings.Contains(f.logs[0], "known bug test-reproduced") {
			t.Errorf("logs %q, want the known bug once", f.logs)
		}
		if !ledgerReproduced(w.id) {
			t.Error("the ledger does not have the waiver reproduced")
		}
		if o, _, wv := classify(false, false, notesUnder(t.Name())); o != outcomeKnownDifference || wv != w.id {
			t.Errorf("outcome %s waiver %s", o, wv)
		}
	})
	t.Run("none", func(t *testing.T) {
		f := &fakeTB{TB: t, name: t.Name()}
		k := newKnownBugCheck(f, nil)
		if k.shows() {
			t.Error("shows is true without a waiver")
		}
		f.end()
		if len(f.cleanups) != 0 || len(f.errors) != 0 {
			t.Errorf("cleanups %d errors %q", len(f.cleanups), f.errors)
		}
	})
}

func ledgerReproduced(id string) bool {
	for _, u := range waivers.list() {
		if u.w.id == id {
			return u.reproduced
		}
	}
	return false
}

// TestKnownDifference: a scenario a waiver covers is a known difference
// when it fails, a stale waiver (a failure) when it passes; a skip and a
// failure of the harness count as they are. Before, such a scenario was
// skipped without being run.
func TestKnownDifference(t *testing.T) {
	failing := func(t testing.TB) { t.Errorf("deviation"); t.Fatal("more") }
	for _, tc := range []struct {
		name        string
		waiver      bool
		body        func(t testing.TB)
		wantFail    string // in a failure of the test
		wantSkip    string // in the skip of the test
		wantOutcome string
	}{
		{"no waiver, failing", false, failing, "deviation", "", outcomeFail},
		{"no waiver, passing", false, func(testing.TB) {}, "", "", outcomePass},
		{"failing", true, failing, "", "known bug test-failing", outcomeKnownDifference},
		{"panicking", true, func(testing.TB) { panic("boom") }, "", "known bug test-panicking", outcomeKnownDifference},
		{"passing", true, func(testing.TB) {}, "stale waiver test-passing", "", outcomeFail},
		{"unsupported", true, func(t testing.TB) { skipUnsupported(t, "no such feature") }, "", "no such feature", outcomeUnsupported},
		{"infra", true, func(t testing.TB) { infraFatalf(t, "docker gone") }, "docker gone", "", outcomeInfraError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var w *waiver
			if tc.waiver {
				w = testWaiver(idPart(tc.name))
			}
			r := runRecorded(t, func(tb testing.TB) { knownDifferenceOf(tb, w, tc.body) })
			fails := strings.Join(r.failures, "\n")
			switch {
			case tc.wantFail == "" && len(r.failures) > 0:
				t.Errorf("failed: %s", fails)
			case tc.wantFail != "" && !strings.Contains(fails, tc.wantFail):
				t.Errorf("failures %q, want %q", fails, tc.wantFail)
			case tc.wantSkip == "" && r.skipped:
				t.Errorf("skipped: %s", r.skipReason)
			case tc.wantSkip != "" && !strings.Contains(r.skipReason, tc.wantSkip):
				t.Errorf("skip %q, want %q", r.skipReason, tc.wantSkip)
			}
			if o, _, _ := classify(r.Failed(), r.Skipped(), notesUnder(t.Name())); o != tc.wantOutcome {
				t.Errorf("outcome %s, want %s", o, tc.wantOutcome)
			}
			if w != nil && tc.wantOutcome == outcomeKnownDifference && !ledgerReproduced(w.id) {
				t.Error("the ledger does not have the waiver reproduced")
			}
		})
	}
}

// TestRecorderStopsAtFatal: Fatal and Skip end the body there.
func TestRecorderStopsAtFatal(t *testing.T) {
	after := false
	r := runRecorded(t, func(t testing.TB) { t.Fatalf("stop %d", 1); after = true })
	if after || len(r.failures) != 1 || r.failures[0] != "stop 1" || !r.Failed() {
		t.Errorf("after=%v failures %q", after, r.failures)
	}
	r = runRecorded(t, func(t testing.TB) { t.SkipNow(); after = true })
	if after || !r.Skipped() || r.Failed() {
		t.Errorf("after=%v skipped=%v", after, r.Skipped())
	}
}

func TestClassify(t *testing.T) {
	kd := noteEntry{outcomeKnownDifference, "deviation", "w"}
	for _, tc := range []struct {
		name            string
		failed, skipped bool
		notes           []noteEntry
		want, reason    string
	}{
		{"pass", false, false, nil, outcomePass, ""},
		{"fail", true, false, nil, outcomeFail, "the test failed: see its log"},
		{"stale", true, false, []noteEntry{kd, {outcomeFail, "stale waiver w", "w"}}, outcomeFail, "stale waiver w"},
		{"infra", true, false, []noteEntry{{outcomeFail, "x", ""}, {outcomeInfraError, "docker", ""}}, outcomeInfraError, "docker"},
		{"known difference", false, true, []noteEntry{kd}, outcomeKnownDifference, "deviation"},
		{"known difference in a passing test", false, false, []noteEntry{kd}, outcomeKnownDifference, "deviation"},
		{"unsupported", false, true, []noteEntry{{outcomeUnsupported, "no role", ""}}, outcomeUnsupported, "no role"},
		{"not tested", false, true, []noteEntry{{outcomeNotTested, "precondition", ""}}, outcomeNotTested, "precondition"},
		{"bare skip", false, true, nil, outcomeNotTested, "the test skipped: see its log"},
	} {
		o, reason, _ := classify(tc.failed, tc.skipped, tc.notes)
		if o != tc.want || reason != tc.reason {
			t.Errorf("%s: %s %q, want %s %q", tc.name, o, reason, tc.want, tc.reason)
		}
	}
}

func TestScenarioOf(t *testing.T) {
	for _, tc := range []struct {
		test, peer, id, suite, client string
		class                         string
	}{
		{"TestClientIntegrityPoll/opendnp3", "opendnp3", "client.integrity-poll.opendnp3", "client", "go-dnp3", "independent"},
		{"TestClientTimeSync/cbsigma/non-lan", "cbsigma", "client.time-sync.cbsigma.non-lan", "client", "go-dnp3", "independent"},
		{"TestClientDualEndPoint/dscsystems/tls=true", "dscsystems", "client.dual-end-point.dscsystems.tls-true", "client", "go-dnp3", "independent"},
		{"TestServerTLS/opendnp3", "opendnp3", "server.tls.opendnp3", "server", "opendnp3", "independent"},
		{"TestServerSecureAuthRoles/otfabric", "otfabric", "server.secure-auth-roles.otfabric", "server", "otfabric", "internal"},
		{"TestClientUDP/dnp3py", "dnp3py", "client.udp.dnp3py", "client", "go-dnp3", "independent"},
		{"TestClientCountersChange/opendnp3/reset_frozen", "opendnp3", "client.counters-change.opendnp3.reset_frozen", "client", "go-dnp3", "independent"},
		{"TestFoo/x", "x", "other.foo.x", "other", "go-dnp3", "independent"},
	} {
		r := scenarioOf(tc.test, tc.peer)
		if r.ID != tc.id || r.Suite != tc.suite || r.Roles["client"] != tc.client || r.EvidenceClass != tc.class || !resultID.MatchString(r.ID) {
			t.Errorf("%s: %+v, want id %s suite %s client %s class %s", tc.test, r, tc.id, tc.suite, tc.client, tc.class)
		}
	}
}

// TestBuildDocument: a document has the fields interop-result-v1 requires,
// and no others; the summary counts every outcome.
func TestBuildDocument(t *testing.T) {
	w := testWaiver("doc")
	results := []scenarioResult{
		{ID: "server.b.ref", Suite: "server", Roles: map[string]string{"client": "ref", "server": self}, Outcome: outcomeKnownDifference, Reason: "x", Waiver: w.id},
		{ID: "client.a.ref", Suite: "client", Roles: map[string]string{"client": self, "server": "ref"}, Outcome: outcomePass},
		{ID: "client.c.ref", Suite: "client", Roles: map[string]string{"client": self, "server": "ref"}, Outcome: outcomeUnsupported, Reason: "y"},
	}
	start := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	doc := buildDocument(start, start.Add(time.Minute), "0123abc", "v0.13.3",
		[]implementation{{Name: self, Version: "v1.27.1"}}, results, []waiverUse{{w: w, reproduced: true}})
	if doc.Results[0].ID != "client.a.ref" || doc.Results[2].ID != "server.b.ref" {
		t.Errorf("results not sorted by id: %+v", doc.Results)
	}
	want := map[string]int{outcomePass: 1, outcomeFail: 0, outcomeUnsupported: 1, outcomeNotTested: 0, outcomeKnownDifference: 1, outcomeInfraError: 0}
	for o, n := range want {
		if doc.Summary[o] != n {
			t.Errorf("summary %s = %d, want %d", o, doc.Summary[o], n)
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	allowed := []string{"schemaVersion", "repository", "interopVersion", "contractVersion", "gitSha", "startedAt", "finishedAt",
		"gate", "host", "implementations", "summary", "waivers", "reproduce", "results"}
	for k := range m {
		if !slices.Contains(allowed, k) {
			t.Errorf("field %s is not in the schema", k)
		}
	}
	for _, k := range []string{"schemaVersion", "repository", "gitSha", "startedAt", "finishedAt", "host", "implementations", "summary", "results", "reproduce"} {
		if _, ok := m[k]; !ok {
			t.Errorf("required field %s missing", k)
		}
	}
	if m["startedAt"] != "2026-12-31T10:00:00Z" || m["schemaVersion"] != "1.0" {
		t.Errorf("startedAt %v schemaVersion %v", m["startedAt"], m["schemaVersion"])
	}
	ws := m["waivers"].([]any)
	if len(ws) != 1 || ws[0].(map[string]any)["scope"] != "server@ref" || ws[0].(map[string]any)["reproduced"] != true {
		t.Errorf("waivers %v", ws)
	}
	for _, r := range m["results"].([]any) {
		r := r.(map[string]any)
		if r["outcome"] != outcomePass && r["reason"] == nil {
			t.Errorf("%v: no reason", r["id"])
		}
		if r["outcome"] == outcomeKnownDifference && r["waiver"] != w.id {
			t.Errorf("%v: no waiver", r["id"])
		}
	}
}
