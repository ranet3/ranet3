// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// A node starting with an advertisement that counts as a default logs it
// after validating its signed trust, before it opens a device. Invalid
// steering and failed trust loading both refuse the start before the warning.
func TestNewLogsAnAdvertisementThatCountsAsADefault(t *testing.T) {
	netnstest.EnterEmpty(t)
	cfg, privateKey, reg := runtimeFixture(t)
	dir := t.TempDir()
	cfg.Link.Port = 13000
	cfg.Auth.Keys, cfg.Auth.Trust = []string{filepath.Join(dir, "key.pem")}, filepath.Join(dir, "trust.cose")
	cfg.Auth.Authority = []string{syntheticAuthority(t)}
	writeKey(t, cfg.Auth.Keys[0], privateKey)
	firstSignedRoster(t, cfg.Auth.Trust, reg)
	cfg.Cap.Route = &babel.Routes{Announce: announce("fd00::/8")}
	cfg.Cap.Segment = &srv6.Segments{Steer: []srv6.Steer{{}}}
	written := capturedLog(t)
	c, err := New(cfg, t.TempDir(), events.New())
	if err == nil {
		c.Close()
		t.Fatal("a node steering by an entry selecting nothing started")
	}
	if !strings.Contains(err.Error(), "cap.segment steer") {
		t.Fatalf("the start was refused before the warnings with %v", err)
	}
	if got := written.count(countedWarning("cap.route", "fd00::/8")); got != 0 {
		t.Errorf("the start rejected before trust verification logged the warning %d times, want none", got)
	}
	cfg.Cap.Segment = nil
	if err := os.WriteFile(cfg.Auth.Trust, []byte("not a signed trust document"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = New(cfg, t.TempDir(), events.New())
	if c != nil {
		c.Close()
	}
	if err == nil || c != nil || !strings.Contains(err.Error(), "trust: start refused") {
		t.Fatalf("a failed trust load started %+v, %v", c, err)
	}
	if got := written.count(countedWarning("cap.route", "fd00::/8")); got != 0 {
		t.Errorf("the trust-load refusal logged the warning %d times, want none", got)
	}
	firstSignedRoster(t, cfg.Auth.Trust, reg)
	c, err = New(cfg, t.TempDir(), events.New())
	if err != nil || c == nil {
		if c != nil {
			c.Close()
		}
		t.Fatalf("valid signed start returned %+v, %v", c, err)
	}
	c.Close()
	if got := written.count(countedWarning("cap.route", "fd00::/8")); got != 1 {
		t.Errorf("the valid signed start logged the warning %d times, want once", got)
	}
}

// A signed start reports a peer without a usable local address family once.
func TestNewLogsSkippedTrustPeerOnce(t *testing.T) {
	netnstest.EnterEmpty(t)
	cfg, privateKey, document := runtimeFixture(t)
	document.Nodes = append(document.Nodes, trustdoc.Node{Name: "example/v6only", Key: document.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{syntheticEndpoint("0", "ip6", nil, 13000)}})
	cfg.Dial.To = []identity.Identity{identity.MustParse("example/v6only")}
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	written := capturedLog(t)
	c, err := New(cfg, filepath.Join(dir, "state"), events.New())
	if err != nil || c == nil {
		if c != nil {
			c.Close()
		}
		t.Fatalf("valid signed start returned %+v, %v", c, err)
	}
	c.Close()
	const warning = "config: peer example/v6only has no endpoint matching a local address family"
	if got := written.count(warning); got != 1 || len(written.lines("config: peer")) != 1 {
		t.Errorf("startup warned %d times for the skipped peer, lines %q", got, written.lines("config: peer"))
	}
}

// stopAtStartWarning records the warning and stops New there with a panic.
// Where links is set it first reads the links of the process's network
// namespace into atWarning, so a device New opened before the warning shows.
type stopAtStartWarning struct {
	*syncBuffer
	phrase    string
	links     func() ([]string, error)
	atWarning []string
	linksErr  error
}

type startWarningReached struct{}

func (w *stopAtStartWarning) Write(p []byte) (int, error) {
	n, err := w.syncBuffer.Write(p)
	if err == nil && strings.Contains(string(p), w.phrase) {
		if w.links != nil {
			w.atWarning, w.linksErr = w.links()
		}
		panic(startWarningReached{})
	}
	return n, err
}

// linkNames lists the links of the calling thread's network namespace by name.
func linkNames() ([]string, error) {
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(links))
	for i, link := range links {
		names[i] = link.Name
	}
	return names, nil
}

// startWarningNamespace hands the process of its own that runs
// TestNewWarnsAfterValidationBeforeOpeningADevice under root the network
// namespace of the process that started it.
const startWarningNamespace = "RANET3_CLIENT_START_WARNING_NAMESPACE"

// startWarningFenced reports true in a process that may run the test's body.
// That is a process without root, which can open no device, or the process of
// its own a root run starts in a new network namespace, once it has checked
// that the namespace is not its parent's and held nothing. A network namespace
// belongs to a thread and New's goroutines run on any thread, so the whole
// process is made in the namespace by clone rather than one thread moved there
// by unshare. A root run anywhere else starts that process, takes its end for
// the test's, and reports false. Where the process cannot be made the test
// fails, and the body never runs in the namespace the test was started in.
func startWarningFenced(t *testing.T) bool {
	t.Helper()
	parent, fenced := os.LookupEnv(startWarningNamespace)
	if !fenced && os.Getuid() != 0 {
		return true
	}
	here, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if fenced {
		if here == parent {
			t.Fatalf("refusing to run in %s, the network namespace of the process that started this one", here)
		}
		namespaceOnce.Do(func() { namespaceSkip, namespaceErr = netnstest.ClaimProcess() })
		if namespaceSkip != "" {
			t.Fatalf("refusing to run in the network namespace of its own without root: %s", namespaceSkip)
		}
		if namespaceErr != nil {
			t.Fatal(namespaceErr)
		}
		t.Logf("the body runs in %s, a new network namespace, and the process that started it in %s", here, parent)
		return true
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), startWarningNamespace+"="+here)
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err != nil && !errors.As(err, &exit):
		t.Fatalf("refusing to run under root in %s, since no process of its own was made in a new network namespace: %v", here, err)
	case err != nil:
		t.Fatalf("the run in a network namespace of its own ended with %v:\n%s", err, out)
	case !strings.Contains("\n"+string(out), "\n--- PASS: "+t.Name()+" ("):
		t.Fatalf("the run in a network namespace of its own passed no %s:\n%s", t.Name(), out)
	}
	t.Logf("the run in a network namespace of its own passed:\n%s", out)
	return false
}

// The real New path validates and selects signed trust before warning, and
// warns before opening a device. The log sink stops it at that boundary.
// Without root New cannot open a device, so a start that tries to before the
// warning fails. Under root the body runs in a process of its own in a new
// network namespace, and the namespace must hold at the warning the links it
// held before New.
func TestNewWarnsAfterValidationBeforeOpeningADevice(t *testing.T) {
	if !startWarningFenced(t) {
		return
	}
	cfg, privateKey, document := runtimeFixture(t)
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	cfg.Cap.Route = &babel.Routes{Announce: announce("fd00::/8")}
	warning := countedWarning("cap.route", "fd00::/8")
	written := &stopAtStartWarning{syncBuffer: &syncBuffer{}, phrase: warning}
	var before []string
	if _, fenced := os.LookupEnv(startWarningNamespace); fenced {
		var err error
		if before, err = linkNames(); err != nil {
			t.Fatal(err)
		}
		written.links = linkNames
	}
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(written, nil)))

	cfg.Link.Port = 0
	if node, err := New(cfg, filepath.Join(dir, "invalid-state"), events.New()); err == nil || node != nil || err.Error() != "config: link.port is required" {
		if node != nil {
			node.Close()
		}
		t.Fatalf("invalid config reached the start warnings: %+v, %v", node, err)
	}
	if got := written.count(warning); got != 0 {
		t.Fatalf("invalid config logged the start warning %d times", got)
	}

	cfg.Link.Port = 13000
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the signed start configuration is invalid: %v", err)
	}
	func() {
		defer func() {
			if got := recover(); got != nil {
				if _, ok := got.(startWarningReached); !ok {
					panic(got)
				}
			}
		}()
		node, err := New(cfg, filepath.Join(dir, "valid-state"), events.New())
		if node != nil {
			node.Close()
		}
		t.Fatalf("New returned before the start warning: %+v, %v", node, err)
	}()
	if got := written.count(warning); got != 1 {
		t.Errorf("validated signed start logged the warning %d times, want once", got)
	}
	if written.links != nil {
		if written.linksErr != nil {
			t.Fatalf("read the links at the start warning: %v", written.linksErr)
		}
		if !slices.Equal(written.atWarning, before) {
			t.Errorf("the namespace held the links %q at the start warning and %q before New, so New opened a device before it warned", written.atWarning, before)
		}
	}
}

// New reads auth.keys once, in the first membership check of its start, here a
// start that takes F over a stored S and so checks membership twice. The log
// sink stops New at the start warnings, before it opens a device. Under root
// the body runs in a process of its own in a new network namespace.
func TestNewReadsAuthKeyOnce(t *testing.T) {
	if !startWarningFenced(t) {
		return
	}
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.Cap.Route = &babel.Routes{Announce: announce("fd00::/8")}
	reads := 0
	previous := readAuthKey
	t.Cleanup(func() { readAuthKey = previous })
	readAuthKey = func(paths []string) ([]trustdoc.DeviceSigner, error) {
		reads++
		return previous(paths)
	}
	written := &stopAtStartWarning{syncBuffer: &syncBuffer{}, phrase: countedWarning("cap.route", "fd00::/8")}
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(written, nil)))
	func() {
		defer func() {
			if got := recover(); got != nil {
				if _, ok := got.(startWarningReached); !ok {
					panic(got)
				}
			}
		}()
		node, err := New(f.cfg, f.dir, events.New())
		if node != nil {
			node.Close()
		}
		t.Fatalf("New returned before the start warning: %+v, %v", node, err)
	}()
	if reads != 1 {
		t.Errorf("New read auth.keys %d times on a start that checks membership twice, want once", reads)
	}
}
