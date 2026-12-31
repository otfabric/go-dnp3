//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

// The outcomes of interop-result-v1 (otfabric/engineering
// templates/interop/interop-result-v1.schema.json). Only pass counts as
// passing.
const (
	outcomePass            = "pass"
	outcomeFail            = "fail"
	outcomeUnsupported     = "unsupported"
	outcomeNotTested       = "not-tested"
	outcomeKnownDifference = "known-difference"
	outcomeInfraError      = "infra-error"
)

var outcomes = []string{outcomePass, outcomeFail, outcomeUnsupported, outcomeNotTested, outcomeKnownDifference, outcomeInfraError}

// A noteEntry is what a test said about its outcome before it ended: why
// it skipped (unsupported, not tested, a known difference), that the
// harness failed (infra-error) or that a waiver is stale (fail).
type noteEntry struct {
	outcome, reason, waiver string
}

var notes = struct {
	mu sync.Mutex
	m  map[string][]noteEntry // test name -> notes
}{m: map[string][]noteEntry{}}

// note records what t says about its outcome.
func note(t testing.TB, outcome, reason, waiver string) {
	notes.mu.Lock()
	defer notes.mu.Unlock()
	notes.m[t.Name()] = append(notes.m[t.Name()], noteEntry{outcome, reason, waiver})
}

// notesUnder returns the notes of the test name and its subtests.
func notesUnder(name string) []noteEntry {
	notes.mu.Lock()
	defer notes.mu.Unlock()
	var out []noteEntry
	for k, v := range notes.m {
		if k == name || strings.HasPrefix(k, name+"/") {
			out = append(out, v...)
		}
	}
	return out
}

// hasNote reports whether the test name or a subtest noted outcome.
func hasNote(name, outcome string) bool {
	return slices.ContainsFunc(notesUnder(name), func(n noteEntry) bool { return n.outcome == outcome })
}

// skipUnsupported skips t because a lacks what the scenario needs.
func skipUnsupported(t testing.TB, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	note(t, outcomeUnsupported, msg, "")
	t.Skip(msg)
}

// skipNotTested skips t for another reason than a missing feature.
func skipNotTested(t testing.TB, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	note(t, outcomeNotTested, msg, "")
	t.Skip(msg)
}

// infraFatalf ends t for a failure of the harness or Docker, not of a
// protocol stack.
func infraFatalf(t testing.TB, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	note(t, outcomeInfraError, msg, "")
	t.Fatal(msg)
}

// classify returns the outcome of a scenario from how its test ended and
// what it noted. A failure is a fail unless the harness failed; a known
// difference stands unless the test failed; a skip is unsupported or not
// tested as noted.
func classify(failed, skipped bool, ns []noteEntry) (outcome, reason, waiver string) {
	first := func(o string) (noteEntry, bool) {
		i := slices.IndexFunc(ns, func(n noteEntry) bool { return n.outcome == o })
		if i < 0 {
			return noteEntry{}, false
		}
		return ns[i], true
	}
	switch {
	case failed:
		if n, ok := first(outcomeInfraError); ok {
			return outcomeInfraError, n.reason, ""
		}
		if n, ok := first(outcomeFail); ok {
			return outcomeFail, n.reason, ""
		}
		return outcomeFail, "the test failed: see its log", ""
	}
	if n, ok := first(outcomeKnownDifference); ok {
		return outcomeKnownDifference, n.reason, n.waiver
	}
	if skipped {
		for _, o := range []string{outcomeUnsupported, outcomeNotTested} {
			if n, ok := first(o); ok {
				return o, n.reason, ""
			}
		}
		return outcomeNotTested, "the test skipped: see its log", ""
	}
	return outcomePass, "", ""
}

// scenarioResult is one result of interop-result-v1.
type scenarioResult struct {
	ID              string            `json:"id"`
	Title           string            `json:"title,omitempty"`
	Suite           string            `json:"suite"`
	Roles           map[string]string `json:"roles"`
	Outcome         string            `json:"outcome"`
	DurationMs      int64             `json:"durationMs"`
	Reason          string            `json:"reason,omitempty"`
	Waiver          string            `json:"waiver,omitempty"`
	EvidenceClass   string            `json:"evidenceClass,omitempty"`
	ProtocolVersion string            `json:"protocolVersion,omitempty"`
}

var scenarios = struct {
	mu sync.Mutex
	l  []scenarioResult
}{}

func addResult(r scenarioResult) {
	scenarios.mu.Lock()
	defer scenarios.mu.Unlock()
	scenarios.l = append(scenarios.l, r)
}

// self is the implementation under test in the results.
const self = "go-dnp3"

// scenarioOf returns the result of go test's test name (Test<Role><Name>
// and the subtests of the peer) against peer, without its outcome. Its id
// is stable: suite.scenario.peer[.variant], e.g. TestClientTimeSync/
// opendnp3/lan is client.time-sync.opendnp3.lan. The suite is go-dnp3's
// role: client (master) or server (outstation).
func scenarioOf(testName, peer string) scenarioResult {
	top, sub, _ := strings.Cut(testName, "/")
	top = strings.TrimPrefix(top, "Test")
	suite, scenario := "other", top
	for _, role := range []string{"Client", "Server"} {
		if rest, ok := strings.CutPrefix(top, role); ok {
			suite, scenario = strings.ToLower(role), rest
			break
		}
	}
	var id strings.Builder
	id.WriteString(suite + "." + kebab(scenario))
	for p := range strings.SplitSeq(sub, "/") {
		if p != "" {
			id.WriteString("." + idPart(p))
		}
	}
	roles := map[string]string{"client": self, "server": peer}
	if suite == "server" {
		roles = map[string]string{"client": peer, "server": self}
	}
	class := "independent"
	if peer == "otfabric" {
		class = "internal"
	}
	return scenarioResult{ID: id.String(), Title: testName, Suite: suite, Roles: roles, EvidenceClass: class, ProtocolVersion: "IEEE 1815-2012"}
}

// kebab turns CamelCase into camel-case, keeping runs of capitals together
// (SecureAuthRoles: secure-auth-roles, TLS: tls, UDP: udp).
func kebab(s string) string {
	rs := []rune(s)
	var b strings.Builder
	for i, r := range rs {
		if unicode.IsUpper(r) && i > 0 {
			prevLower := unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1])
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if prevLower || (unicode.IsUpper(rs[i-1]) && nextLower) {
				b.WriteByte('-')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return idPart(b.String())
}

var idInvalid = regexp.MustCompile(`[^a-z0-9_-]+`)

// idPart is s as one part of a result id: lower case, every run of other
// characters than [a-z0-9_-] a hyphen.
func idPart(s string) string {
	return strings.Trim(idInvalid.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// runPeer runs body as the subtest a.name of t and records its result.
func runPeer(t *testing.T, a adapter, body func(t *testing.T)) bool {
	t.Helper()
	return runPeerNamed(t, a, a.name, body)
}

// runPeerNamed runs body as the subtest name of t, a scenario against a,
// and records its result.
func runPeerNamed(t *testing.T, a adapter, name string, body func(t *testing.T)) bool {
	t.Helper()
	return t.Run(name, func(t *testing.T) {
		start := time.Now()
		t.Cleanup(func() {
			r := scenarioOf(t.Name(), a.name)
			r.Outcome, r.Reason, r.Waiver = classify(t.Failed(), t.Skipped(), notesUnder(t.Name()))
			r.DurationMs = time.Since(start).Milliseconds()
			addResult(r)
		})
		body(t)
	})
}

// notTested records the scenario t against a as not tested: a was not
// selected (DNP3_INTEROP_ADAPTERS).
func notTested(t testing.TB, a adapter, why string) {
	r := scenarioOf(t.Name()+"/"+a.name, a.name)
	r.Outcome, r.Reason = outcomeNotTested, why
	addResult(r)
}

// seenImages are the images of the references a run asked for their
// capabilities, by adapter name.
var seenImages = struct {
	mu sync.Mutex
	m  map[string]seenImage
}{m: map[string]seenImage{}}

type seenImage struct {
	image string
	caps  *capabilities
}

func sawImage(a adapter, caps *capabilities) {
	seenImages.mu.Lock()
	defer seenImages.mu.Unlock()
	seenImages.m[a.name] = seenImage{a.image, caps}
}

// The interop-result-v1 document.
type resultDocument struct {
	SchemaVersion   string           `json:"schemaVersion"`
	Repository      string           `json:"repository"`
	InteropVersion  string           `json:"interopVersion,omitempty"`
	ContractVersion string           `json:"contractVersion,omitempty"`
	GitSHA          string           `json:"gitSha"`
	StartedAt       string           `json:"startedAt"`
	FinishedAt      string           `json:"finishedAt"`
	Gate            string           `json:"gate"`
	Host            resultHost       `json:"host"`
	Implementations []implementation `json:"implementations"`
	Summary         map[string]int   `json:"summary"`
	Waivers         []resultWaiver   `json:"waivers"`
	Reproduce       string           `json:"reproduce"`
	Results         []scenarioResult `json:"results"`
}

type resultHost struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Kernel string `json:"kernel,omitempty"`
	Runner string `json:"runner,omitempty"`
}

type implementation struct {
	Name        string `json:"name"`
	Upstream    string `json:"upstream,omitempty"`
	Version     string `json:"version"`
	Revision    string `json:"revision,omitempty"`
	Image       string `json:"image,omitempty"`
	License     string `json:"license,omitempty"`
	Independent bool   `json:"independent"`
}

type resultWaiver struct {
	ID         string `json:"id"`
	Scope      string `json:"scope"`
	Evidence   string `json:"evidence"`
	Reproduced bool   `json:"reproduced"`
}

var (
	digestRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	gitSHA    = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
)

// buildDocument assembles the results of a run. The results are sorted by
// id; the summary counts them.
func buildDocument(start, end time.Time, sha, version string, impls []implementation, results []scenarioResult, used []waiverUse) resultDocument {
	results = slices.Clone(results)
	slices.SortStableFunc(results, func(x, y scenarioResult) int { return strings.Compare(x.ID, y.ID) })
	summary := map[string]int{}
	for _, o := range outcomes {
		summary[o] = 0
	}
	for _, r := range results {
		summary[r.Outcome]++
	}
	ws := make([]resultWaiver, 0, len(used))
	for _, u := range used {
		ws = append(ws, resultWaiver{ID: u.w.id, Scope: u.w.scope(), Evidence: u.w.evidence, Reproduced: u.reproduced})
	}
	return resultDocument{
		SchemaVersion:   "1.0",
		Repository:      "otfabric/go-dnp3",
		InteropVersion:  version,
		GitSHA:          sha,
		StartedAt:       start.UTC().Format(time.RFC3339),
		FinishedAt:      end.UTC().Format(time.RFC3339),
		Gate:            self,
		Host:            resultHost{OS: runtime.GOOS, Arch: runtime.GOARCH, Runner: os.Getenv("RUNNER_NAME")},
		Implementations: impls,
		Summary:         summary,
		Waivers:         ws,
		Reproduce:       reproduceCommand(),
		Results:         results,
	}
}

// reproduceCommand is the command that repeats the run: the images and the
// selection it used, and go test.
func reproduceCommand() string {
	var env []string
	for _, k := range []string{"DNP3_INTEROP_OPENDNP3_IMAGE", "DNP3_INTEROP_DSCSYSTEMS_IMAGE", "DNP3_INTEROP_DNP3PY_IMAGE",
		"DNP3_INTEROP_CBSIGMA_IMAGE", "DNP3_INTEROP_NFMDNP3_IMAGE", "DNP3_INTEROP_OTFABRIC_IMAGE", "DNP3_INTEROP_ADAPTERS"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return strings.Join(append(env, "DNP3_REQUIRE_INTEROP=1 go test -tags=interop -count=1 -timeout=30m ./interop/..."), " ")
}

// implementations returns go-dnp3 and the references the run used.
func implementations() []implementation {
	out := []implementation{{Name: self, Upstream: "otfabric/go-dnp3", Version: gitOutput("describe", "--tags", "--always", "--dirty"),
		Revision: gitOutput("rev-parse", "HEAD"), License: "MIT", Independent: false}}
	seenImages.mu.Lock()
	defer seenImages.mu.Unlock()
	names := make([]string, 0, len(seenImages.m))
	for n := range seenImages.m {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		s := seenImages.m[n]
		impl := implementation{Name: n, Upstream: s.caps.Upstream.Name, Version: s.caps.Upstream.Version,
			Revision: s.caps.Upstream.Revision, License: s.caps.Upstream.License, Independent: s.caps.Upstream.IndependentEngine}
		if impl.Version == "" {
			impl.Version = "unknown"
		}
		if img := imageDigest(s.image); img != "" {
			impl.Image = img
		}
		out = append(out, impl)
	}
	return out
}

// imageDigest returns image as name@sha256:digest: as it is when pinned so,
// from the registry digest of the pulled image otherwise; "" for a local
// build.
func imageDigest(image string) string {
	if digestRef.MatchString(image) {
		return image
	}
	out, _, err := docker("image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", image)
	if err != nil {
		return ""
	}
	for l := range strings.FieldsSeq(out) {
		if digestRef.MatchString(l) {
			return l
		}
	}
	return ""
}

// interopVersion is the dnp3-interop release of the images, when they all
// report the same one.
func interopVersion() string {
	seenImages.mu.Lock()
	defer seenImages.mu.Unlock()
	v := ""
	for _, s := range seenImages.m {
		switch {
		case s.caps.AdapterVersion == "", v != "" && v != s.caps.AdapterVersion:
			return ""
		}
		v = s.caps.AdapterVersion
	}
	return v
}

func gitOutput(args ...string) string {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// writeResults writes the results of the run to path.
func writeResults(path string, start time.Time) error {
	sha := os.Getenv("GITHUB_SHA")
	if sha == "" {
		sha = gitOutput("rev-parse", "HEAD")
	}
	if !gitSHA.MatchString(sha) {
		sha = "0000000"
	}
	scenarios.mu.Lock()
	results := slices.Clone(scenarios.l)
	scenarios.mu.Unlock()
	// Only the waivers of the suite: the tests of the waiver logic use
	// waivers of their own.
	used := slices.DeleteFunc(waivers.list(), func(u waiverUse) bool {
		return !slices.ContainsFunc(knownBugs, func(k waiver) bool { return k.id == u.w.id })
	})
	doc := buildDocument(start, time.Now(), sha, interopVersion(), implementations(), results, used)
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
