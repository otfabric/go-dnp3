//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// adapter is one reference implementation, as a container image that follows
// the dnp3-interop container contract 1.5.
type adapter struct {
	name  string
	image string
}

// The reference images this version of go-dnp3 is qualified against:
// otfabric/dnp3-interop v0.13.4 (opendnp3 3.1.2, DSC go-dnp3 v0.11.0,
// dnp3py 0.6.0, cB-Sigma dnp3 v0.3.2, nfm-dnp3 1.0.1). The images are pinned by multi-arch index digest so that
// a run is reproducible. Moving to another release of dnp3-interop means changing these
// constants; the Makefile and the interop workflow follow.
const (
	interopRelease         = "v0.13.4"
	defaultOpendnp3Image   = "ghcr.io/otfabric/dnp3-interop-opendnp3@sha256:dc17840ee7aeb7cd621ee1b7aa217cd54e549c75b57e7b41b3e91d5317109bf8"
	defaultDscsystemsImage = "ghcr.io/otfabric/dnp3-interop-dscsystems@sha256:a27e4b9aef18c98968ccebeae49db88ced52030332ed44ad70428e7c4be37e5f"
	defaultDnp3pyImage     = "ghcr.io/otfabric/dnp3-interop-dnp3py@sha256:6b4aab801cb7fbb2a5a2fc7c73b43070137c552f03ac351264399f50b6cf6726"
	defaultCbsigmaImage    = "ghcr.io/otfabric/dnp3-interop-cbsigma@sha256:315082d7e8e6d5431b0fa69f466e0a515d33aa7ddfb586a6516995418525f3d2"
	defaultNfmdnp3Image    = "ghcr.io/otfabric/dnp3-interop-nfmdnp3@sha256:0cfb9058742f807286c1168bdc7b5e77467f3aaaef5fa48661524b3aab2f636e"
)

// adapters returns the reference implementations to test against. The image
// of each can be overridden, for example to try a candidate:
//
//	DNP3_INTEROP_OPENDNP3_IMAGE, DNP3_INTEROP_DSCSYSTEMS_IMAGE,
//	DNP3_INTEROP_DNP3PY_IMAGE, DNP3_INTEROP_CBSIGMA_IMAGE,
//	DNP3_INTEROP_NFMDNP3_IMAGE
//
// DNP3_INTEROP_ADAPTERS restricts the run to a comma-separated subset.
//
// otfabric is go-dnp3 itself, as published by otfabric/dnp3-interop. It is
// not a reference: it runs only when DNP3_INTEROP_OTFABRIC_IMAGE names an
// image, and what it shows is compatibility between releases of this library,
// not independent verification.
//
// Not every image has both roles: a test asks the image (see
// [adapter.needRole]) and skips what it lacks.
func adapters(t testing.TB) []adapter {
	t.Helper()
	all := []adapter{
		{"opendnp3", getenv("DNP3_INTEROP_OPENDNP3_IMAGE", defaultOpendnp3Image)},
		{"dscsystems", getenv("DNP3_INTEROP_DSCSYSTEMS_IMAGE", defaultDscsystemsImage)},
		{"dnp3py", getenv("DNP3_INTEROP_DNP3PY_IMAGE", defaultDnp3pyImage)},
		{"cbsigma", getenv("DNP3_INTEROP_CBSIGMA_IMAGE", defaultCbsigmaImage)},
		{"nfmdnp3", getenv("DNP3_INTEROP_NFMDNP3_IMAGE", defaultNfmdnp3Image)},
		{"otfabric", os.Getenv("DNP3_INTEROP_OTFABRIC_IMAGE")},
	}
	only := os.Getenv("DNP3_INTEROP_ADAPTERS")
	var out []adapter
	for _, a := range all {
		selected := only == ""
		for want := range strings.SplitSeq(only, ",") {
			selected = selected || strings.TrimSpace(want) == a.name
		}
		switch {
		case !selected:
			if a.image != "" {
				notTested(t, a, "not selected by DNP3_INTEROP_ADAPTERS="+only)
			}
		case a.image != "":
			out = append(out, a)
		case only != "":
			t.Fatalf("DNP3_INTEROP_ADAPTERS selects %s, which has no image: set DNP3_INTEROP_%s_IMAGE",
				a.name, strings.ToUpper(a.name))
		}
	}
	if only == "" {
		return out
	}
	if len(out) == 0 {
		t.Fatalf("DNP3_INTEROP_ADAPTERS=%q selects no adapter", only)
	}
	return out
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// capabilities is the document "print-capabilities" prints.
type capabilities struct {
	Adapter string `json:"adapter"`
	// AdapterVersion is the dnp3-interop release of the image.
	AdapterVersion string `json:"adapterVersion"`
	// Upstream is the stack the image wraps; its version is what a waiver
	// names.
	Upstream struct {
		Name              string `json:"name"`
		Version           string `json:"version"`
		Revision          string `json:"revision"`
		License           string `json:"license"`
		IndependentEngine bool   `json:"independentEngine"`
	} `json:"upstream"`
	// UnsupportedReasons say why a feature is not declared.
	UnsupportedReasons map[string]string `json:"unsupportedReasons"`
	Roles              struct {
		Server bool `json:"server"`
		Client bool `json:"client"`
	} `json:"roles"`
	Features map[string]bool `json:"features"`
	// PointTypes are the fixture sections the outstation serves.
	PointTypes []string `json:"pointTypes"`
	// ServerFeatures are the features of the server role where they differ
	// from Features (contract 1.2).
	ServerFeatures map[string]bool `json:"serverFeatures"`
	// FrozenEventPolicies are what the outstation can do for a freeze that
	// leaves a frozen value as it was, its default first (contract 1.4).
	FrozenEventPolicies []string `json:"frozenEventPolicies"`
}

var capabilitiesCache sync.Map // image -> *capabilities

func (a adapter) capabilities(t testing.TB) *capabilities {
	t.Helper()
	if c, ok := capabilitiesCache.Load(a.image); ok {
		return c.(*capabilities)
	}
	out, stderr, err := docker("run", "--rm", a.image, "print-capabilities")
	if err != nil {
		infraFatalf(t, "print-capabilities of %s: %v\n%s", a.image, err, stderr)
	}
	caps := &capabilities{}
	if err := json.Unmarshal([]byte(out), caps); err != nil {
		infraFatalf(t, "capabilities of %s are not JSON: %v", a.image, err)
	}
	capabilitiesCache.Store(a.image, caps)
	sawImage(a, caps)
	return caps
}

// needRole skips the test when the image lacks the role: "server" (a
// reference outstation) or "client" (a reference master).
func (a adapter) needRole(t testing.TB, role string) {
	t.Helper()
	r := a.capabilities(t).Roles
	if (role == "server" && !r.Server) || (role == "client" && !r.Client) {
		skipUnsupported(t, "%s has no %s role", a.name, role)
	}
}

// needFixture skips the test when the image's outstation cannot serve
// every point type of the named fixture.
func (a adapter) needFixture(t testing.TB, name string) {
	t.Helper()
	have := map[string]bool{}
	for _, pt := range a.capabilities(t).PointTypes {
		have[pt] = true
	}
	for _, pt := range a.fixtureNamed(t, name).pointTypes() {
		if !have[pt] {
			skipUnsupported(t, "%s's outstation does not serve %s (fixture %s)", a.name, pt, name)
		}
	}
}

// needServer skips the test when the image's outstation lacks a feature:
// serverFeatures where it names it, features otherwise.
func (a adapter) needServer(t testing.TB, features ...string) {
	t.Helper()
	c := a.capabilities(t)
	for _, f := range features {
		v, ok := c.ServerFeatures[f]
		if !ok {
			v = c.Features[f]
		}
		if !v {
			skipUnsupported(t, "%s's outstation does not declare %s%s", a.name, f, c.why(f))
		}
	}
}

// need skips the test when the image does not declare every feature.
func (a adapter) need(t testing.TB, features ...string) {
	t.Helper()
	for _, f := range features {
		if c := a.capabilities(t); !c.Features[f] {
			skipUnsupported(t, "%s does not declare %s%s", a.name, f, c.why(f))
		}
	}
}

// why is ": " and the reason the image gives for lacking feature, "" when
// it gives none.
func (c *capabilities) why(feature string) string {
	if r := c.UnsupportedReasons[feature]; r != "" {
		return ": " + r
	}
	return ""
}

var fixtureCache sync.Map // image and fixture name -> []byte

// fixture returns the baseline fixture baked into the image, without
// unsolicited responses when a's master has the known bug
// nfmdnp3-confirm-link-service at the upstream version its image reports.
// At any other version the baseline is served as it is: a release that
// still has the bug fails every test until the waiver is moved on, and
// TestServerUnsolicited fails a waiver that no longer reproduces.
func (a adapter) fixture(t testing.TB) *fixture {
	t.Helper()
	f := a.fixtureNamed(t, "baseline")
	if w, _ := findWaiver(knownBugs, a.name, a.capabilities(t).Upstream.Version, unsolicitedConfirm); w != nil {
		f.Outstation.Unsolicited = false
	}
	return f
}

// unsolicitedConfirm is the behaviour of the waiver whose master cannot
// confirm the null unsolicited response of the baseline: go-dnp3's
// outstation serves it the baseline without unsolicited responses.
const unsolicitedConfirm = "unsolicited-confirm"

// fixtureNamed returns the named fixture baked into the image.
func (a adapter) fixtureNamed(t testing.TB, name string) *fixture {
	t.Helper()
	raw, ok := fixtureCache.Load(a.image + " " + name)
	if !ok {
		out, stderr, err := docker("run", "--rm", a.image, "print-fixture", name)
		if err != nil {
			infraFatalf(t, "print-fixture of %s: %v\n%s", a.image, err, stderr)
		}
		raw = []byte(out)
		fixtureCache.Store(a.image+" "+name, raw)
	}
	f, err := parseFixture(raw.([]byte))
	if err != nil {
		t.Fatalf("fixture of %s: %v", a.image, err)
	}
	return f
}

var containerSeq atomic.Int64

// docker runs the docker CLI with args, without a shell.
func docker(args ...string) (stdout, stderr string, err error) {
	return dockerIn(nil, args...)
}

// dockerIn is docker with stdin.
func dockerIn(stdin io.Reader, args ...string) (stdout, stderr string, err error) {
	var out, errb bytes.Buffer
	// The program is the constant "docker"; the arguments are the harness's
	// own and reach it as argv, never through a shell.
	cmd := exec.Command("docker")
	cmd.Args = append(cmd.Args, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &errb
	err = cmd.Run()
	return out.String(), errb.String(), err
}

// volumeFile is one file of a dockerVolume.
type volumeFile struct {
	name string
	mode int64
	data []byte
}

// dockerVolume creates a volume for the duration of the test that holds
// files, owned by root with their mode, and returns its name. The files
// never touch the host's file system: the containers run as another user
// than the test, and a bind mount would need them world-readable there. The
// volume is filled through a created, never started, container of image.
func dockerVolume(t testing.TB, image string, files []volumeFile) string {
	t.Helper()
	name := fmt.Sprintf("go-dnp3-interop-%d-%d", os.Getpid(), containerSeq.Add(1))
	if _, stderr, err := docker("volume", "create", name); err != nil {
		infraFatalf(t, "create volume: %v\n%s", err, stderr)
	}
	t.Cleanup(func() { _, _, _ = docker("volume", "rm", "-f", name) })
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.data)), Typeflag: tar.TypeReg, ModTime: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := docker("container", "create", "--name", name, "-v", name+":/v", "--entrypoint", "/bin/true", image); err != nil {
		infraFatalf(t, "create the volume's container: %v\n%s", err, stderr)
	}
	defer func() { _, _, _ = docker("rm", "-f", name) }()
	if _, stderr, err := dockerIn(&buf, "cp", "-", name+":/v"); err != nil {
		infraFatalf(t, "fill volume: %v\n%s", err, stderr)
	}
	return name
}

// refServer is a running reference outstation container.
type refServer struct {
	adapter adapter
	name    string
	addr    string // host:port on loopback
}

// startServer runs the reference outstation of a with the baseline fixture
// and waits until it is ready.
func startServer(t testing.TB, a adapter, extra ...string) *refServer {
	t.Helper()
	return startServerSpec(t, a, serverSpec{args: extra})
}

// serverSpec says how to run a reference outstation.
type serverSpec struct {
	// args follow the server command.
	args []string
	// docker are extra options of docker run: volumes, a network, a name.
	docker []string
	// port is the container port published on loopback: "20000" when
	// empty, "-" for none (a test on a docker network).
	port string
	// script, when set, runs instead of the server command with /bin/sh;
	// it ends by exec'ing the server (the serial bridge).
	script string
}

// fixtureName is the fixture the server serves: the one of --fixture
// (/fixtures/NAME/fixture.json), the baseline otherwise.
func (spec serverSpec) fixtureName() string {
	for i, a := range spec.args {
		if a == "--fixture" && i+1 < len(spec.args) {
			parts := strings.Split(spec.args[i+1], "/")
			if len(parts) >= 3 {
				return parts[len(parts)-2]
			}
		}
	}
	return "baseline"
}

// startServerSpec runs a reference outstation as spec says and waits until
// it is ready.
func startServerSpec(t testing.TB, a adapter, spec serverSpec) *refServer {
	t.Helper()
	a.needRole(t, "server")
	a.needFixture(t, spec.fixtureName())
	name := fmt.Sprintf("go-dnp3-interop-%s-%d-%d", a.name, os.Getpid(), containerSeq.Add(1))
	args := append([]string{"run", "-d", "--name", name}, spec.docker...)
	s := &refServer{adapter: a, name: name}
	if spec.port != "-" {
		cport := spec.port
		if cport == "" {
			cport = "20000"
		}
		port := freePort(t)
		args = append(args, "-p", fmt.Sprintf("127.0.0.1:%d:%s", port, cport))
		s.addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	if spec.script != "" {
		args = append(args, "--entrypoint", "/bin/sh", a.image, "-c", spec.script)
	} else {
		args = append(append(args, a.image, "server"), spec.args...)
	}
	if _, stderr, err := docker(args...); err != nil {
		infraFatalf(t, "start %s server: %v\n%s", a.name, err, stderr)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, errOut, _ := docker("logs", "--tail", "80", name)
			t.Logf("%s server log:\n%s%s", a.name, out, errOut)
		}
		_, _, _ = docker("rm", "-f", name)
	})
	s.waitReady(t)
	return s
}

// waitReady waits for the readiness file: readiness is the file, never
// the open port or a delay.
func (s *refServer) waitReady(t testing.TB) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, _, err := docker("exec", s.name, "test", "-f", "/run/dnp3-interop/ready"); err == nil {
			return
		}
		if state, _, _ := docker("inspect", "--format", "{{.State.Status}}", s.name); strings.TrimSpace(state) != "running" {
			t.Fatalf("%s server is %q, not running", s.adapter.name, strings.TrimSpace(state))
		}
		if time.Now().After(deadline) {
			infraFatalf(t, "%s server not ready after 60s", s.adapter.name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// event is one line of the server's JSON Lines event stream.
type event map[string]any

func (s *refServer) events(t testing.TB) []event {
	t.Helper()
	out, _, err := docker("logs", s.name)
	if err != nil {
		infraFatalf(t, "logs of %s server: %v", s.adapter.name, err)
	}
	var evs []event
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var e event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%s server wrote a stdout line that is not JSON: %q", s.adapter.name, line)
		}
		evs = append(evs, e)
	}
	return evs
}

// waitEvent returns the last event that satisfies match, waiting for one.
func (s *refServer) waitEvent(t testing.TB, what string, match func(event) bool) event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs := s.events(t)
		for _, ev := range slices.Backward(evs) {
			if match(ev) {
				return ev
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s server reported no %s event; events: %v", s.adapter.name, what, evs)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// result is the document a reference client prints.
type result struct {
	OK        bool   `json:"ok"`
	Operation string `json:"operation"`
	Connected bool   `json:"connected"`
	Error     *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	IIN             []string     `json:"iin"`
	Objects         []resultObj  `json:"objects"`
	CommandStatus   *string      `json:"commandStatus"`
	RestartDelayMs  *float64     `json:"restartDelayMs"`
	CommandStatuses []*string    `json:"commandStatuses"`
	Attributes      []resultAttr `json:"attributes"`
	File            *fileEntry   `json:"file"`
	Files           []fileEntry  `json:"files"`
	FileStatus      *string      `json:"fileStatus"`

	exit int
}

type resultObj struct {
	Group       int      `json:"group"`
	Variation   int      `json:"variation"`
	Index       int      `json:"index"`
	Value       any      `json:"value"`
	Flags       []string `json:"flags"`
	Time        string   `json:"time"`
	Unsolicited bool     `json:"unsolicited"`
	// Contract 1.2.
	Status      string   `json:"status"`
	Units       *float64 `json:"units"`
	Association *float64 `json:"association"`
}

// resultAttr is a device attribute of attribute-read (contract 1.3).
type resultAttr struct {
	Set       int    `json:"set"`
	Variation int    `json:"variation"`
	Type      string `json:"type"`
	Value     any    `json:"value"`
}

// fileEntry is a file of a file operation's result.
type fileEntry struct {
	Name        string  `json:"name"`
	Type        string  `json:"type"`
	Size        float64 `json:"size"`
	Permissions string  `json:"permissions"`
	Content     string  `json:"content"`
}

func (r *result) errorCode() string {
	if r.Error == nil {
		return ""
	}
	return r.Error.Code
}

// runClient runs one operation of a's reference master against the
// outstation at port on the host. The container reaches the host as
// host.docker.internal.
func runClient(t testing.TB, a adapter, port int, op string, args ...string) *result {
	t.Helper()
	return runClientSpec(t, a, nil, append([]string{op, "--host", "host.docker.internal", "--port", strconv.Itoa(port)}, args...))
}

// clientArgs are the arguments of every client run: the baseline fixture's
// addresses.
var clientArgs = []string{"--local-addr", "1", "--remote-addr", "1024"}

// withDefaults returns the clientArgs that argv does not set itself.
func withDefaults(argv []string) []string {
	var out []string
	for i := 0; i < len(clientArgs); i += 2 {
		if !slices.Contains(argv, clientArgs[i]) {
			out = append(out, clientArgs[i], clientArgs[i+1])
		}
	}
	return out
}

// runClientSpec runs the reference master with argv after the client
// command (the operation first) and extra docker run options.
func runClientSpec(t testing.TB, a adapter, dockerArgs []string, argv []string) *result {
	t.Helper()
	a.needRole(t, "client")
	cmd := append(append([]string{"run", "--rm", "--add-host=host.docker.internal:host-gateway"}, dockerArgs...), a.image, "client")
	return runClientCmd(t, a, argv[0], append(append(cmd, argv...), withDefaults(argv)...))
}

// runClientScript runs the reference master from a /bin/sh script that
// ends by exec'ing "dnp3-interop client" with argv (the serial bridge).
func runClientScript(t testing.TB, a adapter, script string, argv []string) *result {
	t.Helper()
	a.needRole(t, "client")
	script += "\nexec dnp3-interop client " + shellJoin(append(argv, withDefaults(argv)...))
	return runClientCmd(t, a, argv[0], []string{"run", "--rm", "--add-host=host.docker.internal:host-gateway",
		"--entrypoint", "/bin/sh", a.image, "-c", script})
}

func runClientCmd(t testing.TB, a adapter, op string, cmd []string) *result {
	t.Helper()
	out, stderr, err := docker(cmd...)
	r := &result{}
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		r.exit = ee.ExitCode()
	} else if err != nil {
		infraFatalf(t, "run %s client: %v\n%s", a.name, err, stderr)
	}
	line := strings.TrimSpace(out)
	if i := strings.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	if err := json.Unmarshal([]byte(line), r); err != nil {
		t.Fatalf("%s client %s printed no result document: %v\nstdout: %s\nstderr: %s", a.name, op, err, out, stderr)
	}
	if !r.OK {
		msg := ""
		if r.Error != nil {
			msg = r.Error.Message
		}
		t.Logf("%s client %s: exit=%d error=%s %q; stderr:\n%s", a.name, op, r.exit, r.errorCode(), msg, lastLines(stderr, 15))
	}
	return r
}

// shellJoin quotes args for /bin/sh.
func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// dockerNetwork creates a network for the duration of the test, for
// containers that must see each other's addresses as they are.
func dockerNetwork(t testing.TB) string {
	t.Helper()
	name := fmt.Sprintf("go-dnp3-interop-%d-%d", os.Getpid(), containerSeq.Add(1))
	if _, stderr, err := docker("network", "create", name); err != nil {
		infraFatalf(t, "create network: %v\n%s", err, stderr)
	}
	t.Cleanup(func() { _, _, _ = docker("network", "rm", name) })
	return name
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// hostIP is the address of this host that the containers reach as
// host.docker.internal (--add-host=host.docker.internal:host-gateway).
// Docker Desktop forwards host-gateway to the host's loopback, so the
// listeners bind 127.0.0.1. Docker Engine on Linux maps host-gateway to the
// gateway of the default bridge network, so they bind that address. Either
// way nothing listens on all interfaces.
func hostIP(t testing.TB) string {
	t.Helper()
	hostIPOnce.Do(func() { hostIPVal, hostIPErr = findHostIP() })
	if hostIPErr != nil {
		infraFatalf(t, "the host address the containers reach: %v", hostIPErr)
	}
	return hostIPVal
}

var (
	hostIPOnce sync.Once
	hostIPVal  string
	hostIPErr  error
)

func findHostIP() (string, error) {
	osName, stderr, err := docker("info", "--format", "{{.OperatingSystem}}")
	if err != nil {
		return "", fmt.Errorf("docker info: %v\n%s", err, stderr)
	}
	if strings.Contains(osName, "Docker Desktop") {
		return "127.0.0.1", nil
	}
	out, stderr, err := docker("network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}")
	if err != nil {
		return "", fmt.Errorf("inspect the bridge network: %v\n%s", err, stderr)
	}
	for f := range strings.FieldsSeq(out) {
		if ip := net.ParseIP(f); ip != nil && ip.To4() != nil {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("the bridge network has no IPv4 gateway: %q", strings.TrimSpace(out))
}

// hostListenAddr is the address, with port 0, of a listener that the
// containers reach as host.docker.internal.
func hostListenAddr(t testing.TB) string {
	t.Helper()
	return net.JoinHostPort(hostIP(t), "0")
}

func freePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// requireDocker skips the suite when Docker is not available.
func requireDocker(t testing.TB) {
	t.Helper()
	if _, _, err := docker("version", "--format", "{{.Server.Version}}"); err != nil {
		// The job that provisions Docker sets it, so that it cannot pass
		// without having run the suite.
		if os.Getenv("DNP3_REQUIRE_INTEROP") == "1" {
			t.Fatalf("DNP3_REQUIRE_INTEROP=1 and Docker is not available: %v", err)
		}
		t.Skipf("Docker is not available (set DNP3_REQUIRE_INTEROP=1 to fail instead): %v", err)
	}
}

// waiver is a known bug of one version of a reference: a deviation from the
// fixture behaviour that dnp3-interop records in tests/known-bugs.tsv, or
// that this suite found, reported upstream. It applies only to the upstream
// version it names, as the image's print-capabilities reports it: against
// any other version the behaviour is checked as for every reference, so a
// new release that still has the bug fails until the waiver is moved on,
// and one that fixed it passes.
type waiver struct {
	// id is stable: the waiver id of the results (interop-result-v1).
	id string
	// adapter and role are the reference and the role of it that has the
	// bug: "server" (its outstation) or "client" (its master).
	adapter, role string
	// version is the upstream version that has the bug.
	version string
	// behaviour is the name the tests give the behaviour.
	behaviour string
	// what is wrong, and the upstream issue or commit that shows it.
	what, evidence string
}

// scope is the waiver's scope in the results: role@adapter.
func (w *waiver) scope() string { return w.role + "@" + w.adapter }

// knownBugs are the waivers of the pinned references. A waiver that no
// longer reproduces fails the test that expected it: the entry is stale and
// is removed (dnp3-interop's scripts/interop.sh does the same with its
// tests/known-bugs.tsv).
//
// DSC go-dnp3 v0.11.0 (dnp3-interop v0.13.3) fixed FREEZE AND CLEAR of a
// counter without a frozen counter (dscsystems/go-dnp3#12) and the name of
// the GET_FILE_INFO answer (dscsystems/go-dnp3#24); their waivers for
// v0.9.1 failed as stale against it and were removed.
var knownBugs = []waiver{
	// nfm-dnp3's defects are reported upstream (fxodell/dnp3py#5, #7, #10)
	// and fail its master against every outstation in dnp3-interop.
	{
		id: "nfmdnp3-static-objects", adapter: "nfmdnp3", role: "client", version: "1.0.1", behaviour: "static-objects",
		what:     "no decoder for g3v2 and g110, so an integrity poll or all-objects read loses them",
		evidence: "https://github.com/fxodell/dnp3py/issues/10",
	},
	{
		id: "nfmdnp3-controls", adapter: "nfmdnp3", role: "client", version: "1.0.1", behaviour: "controls",
		what:     "the CROB trip and close codes are swapped and qualifier 0x28 is written with a 1-octet count",
		evidence: "https://github.com/fxodell/dnp3py/issues/7",
	},
	{
		id: "nfmdnp3-prefixed-events", adapter: "nfmdnp3", role: "client", version: "1.0.1", behaviour: "prefixed-events",
		what:     "qualifier 0x28 is read with a 1-octet count, so the objects after the first prefixed event header are lost",
		evidence: "https://github.com/fxodell/dnp3py/issues/5",
	},
	{
		// nfm-dnp3 1.0.1 has no outstation. dnp3-interop known bug
		// nfmdnp3-confirm-link-service.
		id: "nfmdnp3-confirm-link-service", adapter: "nfmdnp3", role: "client", version: "1.0.1", behaviour: unsolicitedConfirm,
		what:     "the application confirm is sent as CONFIRMED_USER_DATA without a link reset (IEEE 1815-2012 clause 9), so the null unsolicited response of the baseline is never confirmed",
		evidence: "https://github.com/fxodell/dnp3py/commit/a89228af3ebc2354cac1e5029ee9f3c44fbeef24",
	},
}

// findWaiver returns the waiver of table for behaviour of adapter at
// version, nil when none applies. other is a waiver of the same behaviour
// for another version of adapter, nil when there is none.
func findWaiver(table []waiver, adapter, version, behaviour string) (w, other *waiver) {
	for i := range table {
		c := &table[i]
		if c.adapter != adapter || c.behaviour != behaviour {
			continue
		}
		if c.version == version {
			return c, nil
		}
		other = c
	}
	return nil, other
}

// activeWaiver returns the waiver of behaviour that applies to a at the
// upstream version its image reports, nil when none does.
func activeWaiver(t testing.TB, a adapter, behaviour string) *waiver {
	t.Helper()
	version := a.capabilities(t).Upstream.Version
	w, other := findWaiver(knownBugs, a.name, version, behaviour)
	if w == nil && other != nil {
		t.Logf("the waiver %s is for %s %s, not %s: checked as for every reference", other.id, a.name, other.version, version)
	}
	if w != nil {
		waivers.used(w)
	}
	return w
}

// waiverLedger records which waivers a run applied and which of them
// reproduced, for the results.
type waiverLedger struct {
	mu   sync.Mutex
	seen map[string]*waiverUse
}

type waiverUse struct {
	w          *waiver
	reproduced bool
}

var waivers waiverLedger

func (l *waiverLedger) used(w *waiver) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]*waiverUse{}
	}
	if l.seen[w.id] == nil {
		l.seen[w.id] = &waiverUse{w: w}
	}
}

func (l *waiverLedger) reproduced(w *waiver) {
	l.used(w)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen[w.id].reproduced = true
}

// list returns the waivers applied, sorted by id.
func (l *waiverLedger) list() []waiverUse {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]waiverUse, 0, len(l.seen))
	for _, u := range l.seen {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(x, y waiverUse) int { return strings.Compare(x.w.id, y.w.id) })
	return out
}

// knownBugCheck is a waiver that a test expects at one check: the check
// asks [knownBugCheck.shows] where the deviation shows.
type knownBugCheck struct {
	t    testing.TB
	w    *waiver
	seen atomic.Bool
}

// expectKnownBug returns the check of behaviour for a. When a waiver
// applies, the test fails at its end unless the deviation showed: the
// waiver is stale.
func expectKnownBug(t testing.TB, a adapter, behaviour string) *knownBugCheck {
	t.Helper()
	return newKnownBugCheck(t, activeWaiver(t, a, behaviour))
}

// newKnownBugCheck returns the check of the waiver w, nil for none.
func newKnownBugCheck(t testing.TB, w *waiver) *knownBugCheck {
	k := &knownBugCheck{t: t, w: w}
	if w != nil {
		t.Cleanup(func() { k.checkStale(t) })
	}
	return k
}

// checkStale fails t when the waiver applied, t passed and the deviation
// never showed.
func (k *knownBugCheck) checkStale(t testing.TB) {
	if k.w == nil || k.seen.Load() || t.Failed() || t.Skipped() {
		return
	}
	staleWaiver(t, k.w)
}

// shows reports whether the deviation at hand is the known bug, logging it.
// Call it only where the check found the deviation.
func (k *knownBugCheck) shows() bool {
	if k.w == nil {
		return false
	}
	if !k.seen.Swap(true) {
		k.t.Logf("known bug %s of %s %s: %s (%s)", k.w.id, k.w.adapter, k.w.version, k.w.what, k.w.evidence)
	}
	waivers.reproduced(k.w)
	note(k.t, outcomeKnownDifference, k.w.what, k.w.id)
	return true
}

// staleWaiver fails t for a waiver that did not reproduce.
func staleWaiver(t testing.TB, w *waiver) {
	t.Helper()
	msg := fmt.Sprintf("stale waiver %s: %s %s no longer shows %q (%s); remove the waiver", w.id, w.adapter, w.version, w.what, w.evidence)
	note(t, outcomeFail, msg, w.id)
	t.Error(msg)
}

// knownDifference runs body, a scenario that a known bug of a breaks as a
// whole. Without a waiver for a's version, body runs as it is. With one,
// body runs against a recorder: its failures are the known bug, logged,
// and the test is skipped as a known difference; a body that passes makes
// the waiver stale and fails the test. A skip of body (an unsupported
// feature) and a failure of the harness itself (infra) count as they are.
func knownDifference(t *testing.T, a adapter, behaviour string, body func(t testing.TB)) {
	t.Helper()
	knownDifferenceOf(t, activeWaiver(t, a, behaviour), body)
}

// knownDifferenceOf is knownDifference with the waiver w, nil for none.
func knownDifferenceOf(t testing.TB, w *waiver, body func(t testing.TB)) {
	t.Helper()
	if w == nil {
		body(t)
		return
	}
	r := runRecorded(t, body)
	switch {
	case r.skipped:
		t.Skip(r.skipReason)
	case hasNote(t.Name(), outcomeInfraError):
		for _, f := range r.failures {
			t.Error(f)
		}
		t.FailNow()
	case len(r.failures) == 0:
		staleWaiver(t, w)
	default:
		for _, f := range r.failures {
			t.Logf("known bug %s: %s", w.id, f)
		}
		waivers.reproduced(w)
		note(t, outcomeKnownDifference, w.what, w.id)
		t.Skipf("known bug %s of %s %s: %s (%s)", w.id, w.adapter, w.version, w.what, w.evidence)
	}
}

// recorder is a testing.TB whose failures and skips are recorded instead
// of ending the test; everything else goes to the test. A Fatal or Skip
// ends the goroutine of body, which [runRecorded] runs apart.
type recorder struct {
	testing.TB
	mu         sync.Mutex
	failures   []string
	skipped    bool
	skipReason string
}

// runRecorded runs body against a recorder of t on a goroutine of its own
// and returns the recorder once body has returned or stopped.
func runRecorded(t testing.TB, body func(t testing.TB)) *recorder {
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if p := recover(); p != nil {
				r.fail(fmt.Sprintf("panic: %v", p))
			}
		}()
		body(r)
	}()
	<-done
	return r
}

func (r *recorder) fail(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, msg)
}

func (r *recorder) skip(msg string) {
	r.mu.Lock()
	r.skipped, r.skipReason = true, msg
	r.mu.Unlock()
	runtime.Goexit()
}

func (r *recorder) Fail()                     { r.fail("failed") }
func (r *recorder) Error(args ...any)         { r.fail(fmt.Sprint(args...)) }
func (r *recorder) Errorf(f string, a ...any) { r.fail(fmt.Sprintf(f, a...)) }
func (r *recorder) FailNow()                  { r.fail("failed"); runtime.Goexit() }
func (r *recorder) Fatal(args ...any)         { r.fail(fmt.Sprint(args...)); runtime.Goexit() }
func (r *recorder) Fatalf(f string, a ...any) { r.fail(fmt.Sprintf(f, a...)); runtime.Goexit() }
func (r *recorder) SkipNow()                  { r.skip("skipped") }
func (r *recorder) Skip(args ...any)          { r.skip(fmt.Sprint(args...)) }
func (r *recorder) Skipf(f string, a ...any)  { r.skip(fmt.Sprintf(f, a...)) }

func (r *recorder) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.failures) > 0
}

func (r *recorder) Skipped() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.skipped
}

// len32 is the length n as a uint32 field, at most math.MaxUint32.
func len32(n int) uint32 { return uint32(min(uint64(max(n, 0)), math.MaxUint32)) }
