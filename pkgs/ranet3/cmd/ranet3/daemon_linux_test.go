// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/kernel/kerneltest"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// the tests in this file start the daemon as runDaemon does, its tun, its sockets, its nftables and its netlink opened from
// whatever thread a goroutine runs on, so they run as root in a network namespace the whole process started in and that held
// nothing, which unshare -rn starts, and skip anywhere without root

const (
	// daemonTUN is the tun of the daemon these tests start
	daemonTUN = "start0"
	// daemonQuiet is how long a test watches for what must not happen, long past a dial or a reload that would
	daemonQuiet = 500 * time.Millisecond
	// daemonPrompt bounds what the daemon does at once on a signal, well inside the first pass's wait it must not sit out
	daemonPrompt = firstPassWait / 5
	// daemonPort, daemonPprofPort and daemonMetricsPort are outside the namespace's automatic range, never handed to a bind of port 0
	// the tests run only in a network namespace the process owns, and no other test of the package binds these three
	daemonPort        = 20001
	daemonPprofPort   = 20002
	daemonMetricsPort = 20003
	daemonPeerWait    = 60 * time.Second
)

var (
	claimOnce sync.Once
	claimSkip string
	claimErr  error
	// unreturned counts the daemons runAsync started that have not returned, which a test that failed before their stop
	// leaves running
	unreturned atomic.Int32
)

// claimNamespace skips the test without root, refuses it in a namespace that held anything, and brings the loopback up. It
// skips the test where a daemon an earlier test started still runs, whose table, tun, port and goroutines the test would
// report as its own leftovers.
func claimNamespace(t *testing.T) {
	t.Helper()
	claimOnce.Do(func() {
		claimSkip, claimErr = netnstest.ClaimProcess()
		// the first registration starts os/signal's own goroutine, which outlives every start
		notifySignals().close()
	})
	if claimSkip != "" {
		t.Skip(claimSkip)
	}
	if claimErr != nil {
		t.Fatal(claimErr)
	}
	if left := unreturned.Load(); left != 0 {
		t.Skipf("%d daemons an earlier test started still run, holding what this test would read as its own start's", left)
	}
}

// daemonFiles is a node's files and flags in a directory of the test's own, and the socket its one peer's endpoint is, which
// counts each datagram the node sends it
type daemonFiles struct {
	opts  options
	peer  net.PacketConn
	dials atomic.Int64
	// marks counts the datagrams drained sends, which dials leaves out
	marks     atomic.Int64
	document  trustdoc.Document
	authority string
	signer    ed25519.PrivateKey
}

// peerMark is the datagram drained sends, which no node sends
const peerMark = "mark"

// drained waits until dials holds every datagram that reached the peer's socket before the call, since the socket hands them over in
// their order
func (f *daemonFiles) drained(t *testing.T) {
	t.Helper()
	marks := f.marks.Load()
	if _, err := f.peer.WriteTo([]byte(peerMark), f.peer.LocalAddr()); err != nil {
		t.Fatalf("precondition: mark the peer's socket: %v", err)
	}
	waitTill(t, "the count of what reached the peer", func() bool { return f.marks.Load() != marks })
}

func signDaemonTrust(t *testing.T, path string, signer ed25519.PrivateKey, document trustdoc.Document) {
	t.Helper()
	signed, err := trustdoc.SignPayload(trustdoc.Payload{
		Height: 1, Mesh: trustdoc.MeshID{6: 0x70, 8: 0x80}, Document: document,
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, signed, 0600); err != nil {
		t.Fatal(err)
	}
}

// With auto selected, fallback none makes the leaf wait for the first pass before dialing.
const leafCaps = `
  exit:
    default: auto
    fallback: none
`

// exitCaps is a node with cap.egress, whose start builds the exit
const exitCaps = `
  egress:
    advertise: [198.51.100.0/24]
`

// writeDaemon writes the key, the trust document and the file of a node that dials one peer, with overlay, cap.table and
// caps, and the flags that name them, pprof and metrics on the loopback and the control socket in the directory
func writeDaemon(t *testing.T, caps string) *daemonFiles {
	t.Helper()
	f := writeDaemonFiles(t, caps)
	if _, err := config.Load(f.opts.configPath); err != nil {
		t.Fatalf("the test's node file is refused: %v", err)
	}
	return f
}

// writeDaemonFiles leaves parsing to the caller, including malformed-input tests.
func writeDaemonFiles(t *testing.T, caps string) *daemonFiles {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f := &daemonFiles{signer: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize))}
	authorityDER, err := x509.MarshalPKIXPublicKey(f.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	f.authority = base64.StdEncoding.EncodeToString(authorityDER)
	if f.peer, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.peer.Close() })
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, _, err := f.peer.ReadFrom(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) == peerMark {
				f.marks.Add(1)
			} else {
				f.dials.Add(1)
			}
		}
	}()
	loopback, serial := "127.0.0.1", "0"
	key := base64.StdEncoding.EncodeToString(der)
	for _, name := range []string{"start", "peer"} {
		port := daemonPort
		if name == "peer" {
			port = f.peer.LocalAddr().(*net.UDPAddr).Port
		}
		f.document.Nodes = append(f.document.Nodes, trustdoc.Node{Name: "example/" + name, Key: &key,
			Endpoints: []trustdoc.Endpoint{{ID: &serial, Family: "ip4", Address: &loopback, Port: uint32(port)}}})
	}
	dir := t.TempDir()
	trust, keyPath := filepath.Join(dir, "trust.cose"), filepath.Join(dir, "key.pem")
	signDaemonTrust(t, trust, f.signer, f.document)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`node: example/start
auth:
  keys: [%q]
  trust: %s
  authority: [%q]
link:
  port: %d
  tun: %s
  endpoints:
    - serial: "0"
      family: ip4
dial:
  to: [example/peer:0]
overlay: [203.0.113.0/24, 3fff:a::/36]
cap:
  table:
    addresses: [203.0.113.10/32, 3fff:a::10/128]
%s`, keyPath, trust, f.authority, daemonPort, daemonTUN, caps)
	f.opts = options{
		configPath:  filepath.Join(dir, "config.yaml"),
		pprofAddr:   fmt.Sprintf("127.0.0.1:%d", daemonPprofPort),
		metricsAddr: fmt.Sprintf("127.0.0.1:%d", daemonMetricsPort),
		controlPath: socketPath(t),
		stateDir:    filepath.Join(dir, "state"),
		level:       slog.LevelInfo,
	}
	pprofAddr, metricsAddr := netip.MustParseAddrPort(f.opts.pprofAddr), netip.MustParseAddrPort(f.opts.metricsAddr)
	netnstest.OutsideAutomaticRange(t, daemonPort, pprofAddr.Port(), metricsAddr.Port())
	if err := os.WriteFile(f.opts.configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// unforced is s with a second signal's forced exit taken out, so a daemon whose stop hangs is reported by the test that
// started it and does not end the test binary
func unforced(s stages) stages {
	s.force = func() {}
	return s
}

// watched is production, unforced, with the node's bus kept, so a test reads what the daemon recorded
func watched(bus *atomic.Pointer[events.Bus]) stages {
	s := unforced(production)
	s.node = func(cfg *config.Config, dir string, b *events.Bus) (*client.Client, error) {
		bus.Store(b)
		return client.New(cfg, dir, b)
	}
	return s
}

// daemonParts is the bus, the node, the reconciler and the antispoof filter of one start, kept as the start builds them
type daemonParts struct {
	bus    atomic.Pointer[events.Bus]
	node   atomic.Pointer[client.Client]
	routes atomic.Pointer[kernel.Reconciler]
	border atomic.Pointer[kernelexit.BorderFilter]
}

// stages is watched with the parts the start builds kept in p
func (p *daemonParts) stages() stages {
	s := watched(&p.bus)
	node, border := s.node, s.border
	s.node = func(cfg *config.Config, dir string, b *events.Bus) (*client.Client, error) {
		c, err := node(cfg, dir, b)
		p.node.Store(c)
		return c, err
	}
	s.border = func(cfg *egress.Border, rt egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
		f, err := border(cfg, rt)
		p.border.Store(f)
		return f, err
	}
	s.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
		r, err := kernel.New(table, rt, src)
		p.routes.Store(r)
		return r, err
	}
	return s
}

// recorded is the events of kind the bus holds, none where the start built no bus yet
func recorded(bus *atomic.Pointer[events.Bus], kind string) int {
	b := bus.Load()
	if b == nil {
		return 0
	}
	return len(b.Recorded(func(k, _ string, _ []slog.Attr) bool { return k == kind }, 0))
}

// stopInTheBuild sends sig from a part of the start's build and holds the build daemonQuiet after it, long past the
// daemon's watcher taking it: the watcher reads it on a goroutine of its own, which a loaded host can run only after a short
// build has ended, and the start would then stop as one that ran its parts. The only handle on the watcher taking it is the
// watcher's own frame in a goroutine dump, which moves from its first select to its second once asked is closed, since the
// context and the node's stop mark come once the build has ended. A wait on that frame would tie these tests to the layout
// of watchSignals' selects, so they sleep instead, and on a host slower than daemonQuiet they fail by name.
func stopInTheBuild(t *testing.T, sig syscall.Signal) {
	t.Helper()
	signalSelf(t, sig)
	time.Sleep(daemonQuiet)
}

// beforeStart counts the goroutines and the open files, sockets among them, of the process before a start
type beforeStart struct{ goroutines, files int }

// before reads what the process runs and holds now
func before(t *testing.T) beforeStart {
	t.Helper()
	return beforeStart{runtime.NumGoroutine(), openFiles(t)}
}

// openFiles counts the process's open file descriptors
func openFiles(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// leftNothing fails t for any goroutine of the start still running once it settled, and for anything of the start's still
// bound or held: a listener, a socket or file open, the control socket, the node's port, the tun, an nftables table or a rule
// or route of the reconciler's protocol but the down set its stop leaves. The start's tun is one it made, which goes with the mesh, so an exit's shutdown
// withdraws its chains. One that outlives the daemon keeps the exit's stopped rules, which the exit nodes page tells.
func leftNothing(t *testing.T, f *daemonFiles, was beforeStart) {
	t.Helper()
	// the listeners are read before any wait, since the collector closes one the start leaked once it finalizes it
	for _, address := range []string{f.opts.pprofAddr, f.opts.metricsAddr} {
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Errorf("%s is still bound: %v", address, err)
			continue
		}
		_ = listener.Close()
	}
	if _, err := os.Stat(f.opts.controlPath); err == nil {
		t.Errorf("the control socket %s is still there", f.opts.controlPath)
	}
	deadline := time.Now().Add(daemonSettle)
	for (runtime.NumGoroutine() > was.goroutines || openFiles(t) > was.files) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if now := runtime.NumGoroutine(); now > was.goroutines {
		var stacks strings.Builder
		_ = pprof.Lookup("goroutine").WriteTo(&stacks, 1)
		t.Errorf("%d goroutines run, %d before the start:\n%s", now, was.goroutines, stacks.String())
	}
	if now := openFiles(t); now > was.files {
		t.Errorf("%d files are open, %d before the start", now, was.files)
	}
	conn, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", daemonPort))
	if err != nil {
		t.Errorf("the node's port %d is still bound: %v", daemonPort, err)
	} else {
		_ = conn.Close()
	}
	if _, err := net.InterfaceByName(daemonTUN); err == nil {
		t.Errorf("the tun %s is still there", daemonTUN)
	}
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer nft.Close()
	if held, err := nftables.Tables(nft, nftables.Table); err != nil || len(held) != 0 {
		t.Errorf("the table %s is held in the families %v (%v)", nftables.Table, held, err)
	}
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	// the tests of one binary share its namespace, so the down set an earlier test's stop left may be there or not
	extra, _ := kerneltest.NotDownSet(rules, daemonOverlay)
	for _, rule := range extra {
		t.Errorf("the rule %+v is still there", rule)
	}
	if routes := ownRoutes(t); routes != 0 {
		t.Errorf("%d routes of the reconciler's protocol are still there", routes)
	}
}

// daemonOverlay is the overlay writeDaemon writes
var daemonOverlay = []schema.Prefix{schema.MustPrefix("203.0.113.0/24"), schema.MustPrefix("3fff:a::/36")}

// ownRoutes counts the routes of the reconciler's protocol in every table
func ownRoutes(t *testing.T) int {
	t.Helper()
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		t.Fatal(err)
	}
	owned := 0
	for _, message := range messages {
		// rtm_protocol is the sixth byte of struct rtmsg
		if message.Header.Type == syscall.RTM_NEWROUTE && len(message.Data) > 5 && message.Data[5] == kernel.DefaultProtocol {
			owned++
		}
	}
	return owned
}

// refuseAt has a start with opts and s refused at part. It answers what the refusal the start logs holds, which names the part
// that refused rather than one before it, and what gives back an address it holds against the start.
func refuseAt(t *testing.T, opts *options, s *stages, part string) (want string, release func()) {
	t.Helper()
	refused := fmt.Errorf("refused at %s for the test", part)
	want, release = refused.Error(), func() {}
	switch part {
	case "config":
		s.load = func(string) (*config.Config, error) { return nil, refused }
	case "pprof", "metrics":
		address := map[string]string{"pprof": opts.pprofAddr, "metrics": opts.metricsAddr}[part]
		taken, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		want, release = part+": listen tcp "+address, func() { _ = taken.Close() }
	case "control":
		// a file where the socket's directory goes, which a real start refuses
		dir := filepath.Dir(opts.controlPath)
		if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		opts.controlPath = filepath.Join(dir, "file", "control.sock")
		want = "control: unsafe control directory " + filepath.Join(dir, "file")
	case "node":
		s.node = func(*config.Config, string, *events.Bus) (*client.Client, error) { return nil, refused }
	case "state":
		// a file where the state directory goes, which a real start refuses
		opts.stateDir = filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(opts.stateDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		want = "state: "
	case "antispoof":
		s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) { return nil, refused }
	case "exit":
		s.exit = func(*config.Config, *client.Client, *events.Bus) (egress.Exit, error) { return nil, refused }
	case "kernel":
		s.kernel = func(kernel.Table, kernel.Runtime, kernel.RouteSource) (*kernel.Reconciler, error) {
			return nil, refused
		}
	default:
		t.Fatalf("a start has no part %q", part)
	}
	return want, release
}

// startParts is each part of a start refuseAt refuses it at, in the order the start reaches them but for the control socket's,
// which it binds behind the file
var startParts = []string{"config", "pprof", "metrics", "control", "node", "state", "antispoof", "exit", "kernel"}

// A refusal at each part of the start, the first and the last of them included, is logged as that part's, closes what the
// start built before it, logs none of it started and returns 1 with no goroutine of the start running and nothing of it
// bound: the listeners, the control socket, the node's port, the tun, the antispoof filter's chains and the exit's chains. The
// listeners and the control socket refuse on an address already held and a path under a file.
func TestDaemonRefusedAtEachPartLeavesNothingRunningOrBound(t *testing.T) {
	claimNamespace(t)
	for _, part := range startParts {
		t.Run(part, func(t *testing.T) {
			var logged lockedLog
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			f := writeDaemon(t, exitCaps)
			s := unforced(production)
			want, release := refuseAt(t, &f.opts, &s, part)
			was := before(t)
			if code := startDaemon(f.opts, s); code != 1 {
				t.Errorf("a start refused at %s exited %d", part, code)
			}
			release()
			if !strings.Contains(logged.String(), want) {
				t.Errorf("a start refused at %s logged\n%s\nwant a refusal holding %q", part, logged.String(), want)
			}
			if strings.Contains(logged.String(), "started") {
				t.Errorf("a start refused at %s logged a part started:\n%s", part, logged.String())
			}
			leftNothing(t, f, was)
			f.drained(t)
			if dials := f.dials.Load(); dials != 0 {
				t.Errorf("a start refused at %s sent its peer %d datagrams", part, dials)
			}
		})
	}
}

// An exit's start hands its route reconciler the antispoof filter's route source over the mesh's table, which the
// reconciler tells what each pass may have left in the kernel, and not the mesh's table itself
func TestDaemonHandsItsReconcilerTheAntispoofFiltersRouteSource(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, exitCaps)
	s := production
	var node *client.Client
	s.node = func(cfg *config.Config, dir string, bus *events.Bus) (*client.Client, error) {
		c, err := production.node(cfg, dir, bus)
		node = c
		return c, err
	}
	var handed kernel.RouteSource
	lan := netip.MustParsePrefix("2001:db8:76:9::/64")
	var followed bool
	s.kernel = func(_ kernel.Table, _ kernel.Runtime, source kernel.RouteSource) (*kernel.Reconciler, error) {
		handed = source
		// an entry the mesh's table comes to hold reaches the reconciler through the source, itself or as a hold at its key
		node.Mesh.Routes.Set(netip.Prefix{}, lan, &netstack.Peer{ID: "example/router"})
		followed = slices.ContainsFunc(source.Snapshot(), func(entry sadr.Route[*netstack.Peer]) bool { return entry.Destination == lan })
		node.Mesh.Routes.Remove(netip.Prefix{}, lan)
		return nil, errors.New("refused at kernel for the test")
	}
	was := before(t)
	if code := startDaemon(f.opts, s); code != 1 {
		t.Errorf("a start refused at its reconciler exited %d", code)
	}
	if _, told := handed.(kernel.InstalledSink); !told {
		t.Errorf("the reconciler was handed %T, want the antispoof filter's route source", handed)
	}
	if !followed {
		t.Errorf("the source handed the reconciler did not hand %s once the mesh's table held it", lan)
	}
	leftNothing(t, f, was)
}

// SIGTERM or SIGINT while the start builds ends it there: it closes what it built as a refusal does and exits 0, with no
// goroutine of the start running, nothing of it bound, nothing dialed, and none of its parts run or logged as started
func TestDaemonStoppedWhileItBuildsStartsNothing(t *testing.T) {
	claimNamespace(t)
	for name, stop := range map[string]syscall.Signal{"SIGTERM": syscall.SIGTERM, "SIGINT": syscall.SIGINT} {
		t.Run(name, func(t *testing.T) {
			var logged lockedLog
			defer slog.SetDefault(slog.Default())
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			f := writeDaemon(t, leafCaps)
			var bus atomic.Pointer[events.Bus]
			s := watched(&bus)
			s.load = func(path string) (*config.Config, error) {
				stopInTheBuild(t, stop)
				return config.Load(path)
			}
			was := before(t)
			if code := exited(t, runAsync(f, s)); code != 0 {
				t.Errorf("a start stopped while it built exited %d", code)
			}
			leftNothing(t, f, was)
			if dials, started := f.dials.Load(), recorded(&bus, "daemon.started"); dials != 0 || started != 0 {
				t.Errorf("a start stopped while it built sent its peer %d datagrams and recorded %d starts", dials, started)
			}
			// daemon.stopping is the stop of a start that ran its parts, which this one never did
			if stops := recorded(&bus, "daemon.stopping"); stops != 0 {
				t.Errorf("a start stopped while it built ran its parts and recorded %d stops", stops)
			}
			if strings.Contains(logged.String(), "started") {
				t.Errorf("a start stopped while it built logged a part started:\n%s", logged.String())
			}
		})
	}
}

// A second SIGTERM while the start builds forces the exit there, as one during the stop does, and so does one a part's close
// sends while the start undoes a build the first stopped. The build's needs no root.
func TestDaemonForcedOutOfItsBuildByASecondSignal(t *testing.T) {
	t.Run("in the build", func(t *testing.T) {
		forced := make(chan struct{})
		s := production
		s.force = sync.OnceFunc(func() { close(forced) })
		refused := errors.New("refused once forced for the test")
		s.load = func(string) (*config.Config, error) {
			signalSelf(t, syscall.SIGTERM)
			signalSelf(t, syscall.SIGTERM)
			awaitForced(t, forced, "while the start built")
			return nil, refused
		}
		if code := startDaemon(options{configPath: "unread", stateDir: t.TempDir()}, s); code != 1 {
			t.Errorf("the start forced out of its build exited %d", code)
		}
	})
	t.Run("in the undo", func(t *testing.T) {
		claimNamespace(t)
		f := writeDaemon(t, exitCaps)
		forced := make(chan struct{})
		s := production
		s.force = sync.OnceFunc(func() { close(forced) })
		s.load = func(path string) (*config.Config, error) {
			stopInTheBuild(t, syscall.SIGTERM)
			return config.Load(path)
		}
		// the exit's Close runs only in the undo, a start that ran its parts stopping the exit through Run
		var undone atomic.Bool
		s.exit = func(cfg *config.Config, node *client.Client, bus *events.Bus) (egress.Exit, error) {
			exit, err := newExit(cfg, node, bus)
			if err != nil {
				return nil, err
			}
			return closingExit{exit, func() {
				undone.Store(true)
				signalSelf(t, syscall.SIGTERM)
				awaitForced(t, forced, "while the start undid its build")
			}}, nil
		}
		was := before(t)
		// the test's force returns, so the undo goes on and leaves nothing
		if code := exited(t, runAsync(f, s)); code != 0 {
			t.Errorf("the start forced out of its undo exited %d", code)
		}
		if !undone.Load() {
			t.Error("the start never undid its build, so the second signal was not sent in the undo")
		}
		leftNothing(t, f, was)
	})
}

// awaitForced fails t where forced is not closed within daemonSettle of a second SIGTERM sent when says
func awaitForced(t *testing.T, forced <-chan struct{}, when string) {
	t.Helper()
	select {
	case <-forced:
	case <-time.After(daemonSettle):
		t.Errorf("the second SIGTERM %s did not force the exit", when)
	}
}

// closingExit is an exit whose Close runs closing first
type closingExit struct {
	egress.Exit
	closing func()
}

func (e closingExit) Close() error {
	e.closing()
	return e.Exit.Close()
}

// A start refused after the antispoof filter's first pass, or stopped while it builds, leaves the antispoof filter's chains
// and the kill switch's that an earlier instance left, the antispoof filter's as that pass rewrote them, and withdraws
// neither, the filter's both where it found either. Where the earlier instance left the kill switch's chain alone, the
// filter's chains are the pass's, and go.
func TestDaemonEndedInItsBuildLeavesTheChainsItFound(t *testing.T) {
	claimNamespace(t)
	// the kill switch's with the comment of a daemon that has ended, as a start that asks for the switch is refused beside any other,
	// and the filter's empty, as no start writes it, so the antispoof filter's first pass rewrites its own
	switchChain := nftables.Chain{Table: nftables.Table, Name: "fallback", Type: "filter", Hook: unix.NF_INET_POST_ROUTING, Priority: 2147483646}
	mark, err := switchChain.Rule(unix.NFPROTO_INET, "counter drop, managed by the owner of table "+lockTable, nftables.CountedDrop())
	if err != nil {
		t.Fatal(err)
	}
	entryChain := nftables.Chain{Table: nftables.Table, Name: kernelexit.EntryChain, Hook: nftables.NoHook}
	found := []struct {
		what   string
		chains []nftables.Chain
		left   []string
	}{
		{"the kill switch's chain alone", []nftables.Chain{switchChain}, []string{"fallback"}},
		{"the kill switch's chain and the antispoof filter's entry chain", []nftables.Chain{switchChain, entryChain}, []string{kernelexit.BorderChain, "fallback", kernelexit.EntryChain}},
	}
	for name, arm := range map[string]struct {
		end  func(*stages)
		code int
	}{
		"refused at the reconciler": {func(s *stages) {
			s.kernel = func(kernel.Table, kernel.Runtime, kernel.RouteSource) (*kernel.Reconciler, error) {
				return nil, errors.New("refused at kernel for the test")
			}
		}, 1},
		"stopped while it builds": {func(s *stages) {
			s.load = func(path string) (*config.Config, error) {
				stopInTheBuild(t, syscall.SIGTERM)
				return config.Load(path)
			}
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			nft, err := nftables.Dial()
			if err != nil {
				t.Fatal(err)
			}
			defer nft.Close()
			for _, earlier := range found {
				f := writeDaemon(t, leafCaps)
				requests := []nftables.Request{nftables.NewTable(unix.NFPROTO_INET, nftables.Table)}
				for _, chain := range earlier.chains {
					requests = append(requests, chain.Create(unix.NFPROTO_INET))
				}
				if err := nft.Batch(append(requests, mark)); err != nil {
					t.Fatal(err)
				}
				was := before(t)
				s := unforced(production)
				arm.end(&s)
				if code := exited(t, runAsync(f, s)); code != arm.code {
					t.Errorf("a start %s over %s exited %d, want %d", name, earlier.what, code, arm.code)
				}
				chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table)
				slices.Sort(chains)
				want := slices.Sorted(slices.Values(earlier.left))
				if err != nil || !slices.Equal(chains, want) {
					t.Errorf("a start %s over %s left the chains %q in the table %s (%v), want %q", name, earlier.what, chains, nftables.Table, err, want)
				}
				if err := nft.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
					t.Errorf("delete the table %s: %v", nftables.Table, err)
				}
				leftNothing(t, f, was)
			}
		})
	}
}

// held is watched with the reconciler's passes held at their first read of the sessions until release is called, which
// the test's end calls too, and asked closed at the first pass's
func held(t *testing.T, bus *atomic.Pointer[events.Bus]) (s stages, asked <-chan struct{}, release func()) {
	s = watched(bus)
	ask, released := make(chan struct{}), make(chan struct{})
	release = sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	var once sync.Once
	s.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
		sessions := rt.Sessions
		rt.Sessions = func() int {
			once.Do(func() { close(ask) })
			<-released
			return sessions()
		}
		return kernel.New(table, rt, src)
	}
	return s, ask, release
}

// runAsync starts the daemon on a goroutine and answers its exit status once it returns
func runAsync(f *daemonFiles, s stages) <-chan int {
	code := make(chan int, 1)
	unreturned.Add(1)
	go func() {
		got := startDaemon(f.opts, s)
		// before the answer, so a test that read it finds the daemon gone
		unreturned.Add(-1)
		code <- got
	}()
	return code
}

// exited is the daemon's exit status once code answers it. Where that takes longer than daemonSettle it fails t at once,
// before it sends anything, then sends a SIGTERM, which ends a daemon that never took the first and which the tests'
// unforced stages take as no forced exit, and where the daemon has not returned daemonSettle after that either it answers
// -1 and leaves the daemon running, so the test reports by its name and the binary goes on
func exited(t *testing.T, code <-chan int) int {
	t.Helper()
	select {
	case got := <-code:
		return got
	case <-time.After(daemonSettle):
	}
	t.Errorf("the daemon did not return within %s", daemonSettle)
	signalSelf(t, syscall.SIGTERM)
	select {
	case got := <-code:
		return got
	case <-time.After(daemonSettle):
		t.Errorf("the daemon did not return within %s of a SIGTERM more either, and is left running", daemonSettle)
		return -1
	}
}

func TestDaemonStoppedInTheFirstPassWaitDialsNothing(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	s, asked, release := held(t, &bus)
	build := s.kernel
	s.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
		if mode := table.Mode(); table.Sourced != nil || mode == nil || mode.Fallback != kernel.FallbackNone {
			t.Errorf("the leaf needs an unsourced table with active fallback none, got sourced %v and mode %v", table.Sourced, mode)
		}
		return build(table, rt, src)
	}
	code := runAsync(f, s)
	select {
	case <-asked:
	case <-time.After(daemonSettle):
		t.Fatal("the reconciler's first pass did not start")
	}
	within, cancel := context.WithTimeout(context.Background(), daemonQuiet)
	defer cancel()
	if _, err := control.Dial(f.opts.controlPath).StatusWithin(within); err == nil {
		t.Error("the control socket answered while the start waited for the first pass")
	}
	signalSelf(t, syscall.SIGTERM)
	waitWithin(t, "the stop", daemonPrompt, func() bool { return recorded(&bus, "daemon.stopping") != 0 })
	release()
	if got := exited(t, code); got != 0 {
		t.Errorf("the start stopped in its wait exited %d", got)
	}
	leftNothing(t, f, was)
	time.Sleep(daemonQuiet)
	if dials, started := f.dials.Load(), recorded(&bus, "daemon.started"); dials != 0 || started != 0 {
		t.Errorf("the start stopped in its wait sent its peer %d datagrams and recorded %d starts", dials, started)
	}
}

// The exit waits for the mesh to close even when the daemon stops before its first dial.
func TestDaemonExitStoppedInTheFirstPassWaitReturns(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, leafCaps+exitCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	s, asked, release := held(t, &bus)
	var built atomic.Int32
	s.exit = func(cfg *config.Config, node *client.Client, b *events.Bus) (egress.Exit, error) {
		want := netip.MustParsePrefix("198.51.100.0/24")
		if got := cfg.Advertised(); len(got) != 1 || got[0] != want {
			t.Errorf("the exit received advertisements %v, want only %v", got, want)
		}
		if !want.Addr().Is4() || want.Bits() < schema.MinSubnetBits4 || want.Contains(netip.AddrFrom4([4]byte{})) {
			t.Errorf("%v must be an IPv4 subnet that excludes the unspecified address", want)
		}
		if schema.CapturesTheMachine(want, cfg.Overlay) || cfg.ExitReason(cfg.Overlay).Is() {
			t.Errorf("advertising %v made the leaf an exit", want)
		}
		exit, err := production.exit(cfg, node, b)
		if err == nil && exit != nil {
			built.Add(1)
		}
		return exit, err
	}
	code := runAsync(f, s)
	select {
	case <-asked:
		if n := built.Load(); n != 1 {
			t.Errorf("the daemon built %d exits before the first pass, want one", n)
		}
	case got := <-code:
		leftNothing(t, f, was)
		t.Fatalf("the daemon with egress exited %d before the first pass", got)
	case <-time.After(daemonSettle):
		t.Fatal("the reconciler's first pass did not start")
	}
	within, cancel := context.WithTimeout(context.Background(), daemonQuiet)
	defer cancel()
	if _, err := control.Dial(f.opts.controlPath).StatusWithin(within); err == nil {
		t.Error("the daemon with egress answered while the first pass was held")
	}
	signalSelf(t, syscall.SIGTERM)
	waitWithin(t, "the stop", daemonPrompt, func() bool { return recorded(&bus, "daemon.stopping") != 0 })
	release()
	if got := exited(t, code); got != 0 {
		t.Errorf("the exit stopped in its wait exited %d", got)
	}
	leftNothing(t, f, was)
	if dials, started := f.dials.Load(), recorded(&bus, "daemon.started"); dials != 0 || started != 0 {
		t.Errorf("the exit stopped in its wait sent its peer %d datagrams and recorded %d starts", dials, started)
	}
}

// A stop keeps every chain of the exit's in place, its translation among them, until the mesh has closed: with the
// reconciler's pass held its withdrawal waits, and the mesh's close after it, while the exit reads the stop under way and
// holds the chains it wrote, and once the pass is let go the daemon returns 0 leaving nothing
func TestDaemonKeepsTheExitsChainsUntilTheMeshHasClosed(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, exitCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	s, asked, release := held(t, &bus)
	code := runAsync(f, s)
	select {
	case <-asked:
	case <-time.After(daemonSettle):
		t.Fatal("the reconciler's first pass did not start")
	}
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	nft, closeNft := dialTable(t)
	// held is the chains of the table, the antispoof filter's beside the exit's
	held := func() []string {
		t.Helper()
		chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(chains)
		return chains
	}
	waitTill(t, "the exit's chains", func() bool { return slices.Contains(held(), kernelexit.ChainName) })
	wrote := held()
	signalSelf(t, syscall.SIGTERM)
	waitTill(t, "the exit's stop", func() bool { return unready(t, f) == "the translator is stopping" })
	// past a withdrawal that would not wait
	time.Sleep(daemonQuiet)
	if got := held(); !slices.Equal(got, wrote) {
		t.Errorf("with the mesh open the stop left the chains %q, want those the exit wrote, %q", got, wrote)
	}
	closeNft()
	release()
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}

// A SIGHUP and a SIGUSR1 that came while the start built are read once the reconciler's first pass has ended, and reload
// and dump the routes then: nothing reloads, dumps or dials while the pass is held, and each happens once it ends
func TestDaemonActsOnTheSignalsOfTheStartOnceItDials(t *testing.T) {
	claimNamespace(t)
	var logged lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	// the dump's first line, with no route installed and with some
	dumped := func() bool {
		text := logged.String()
		return strings.Contains(text, `msg="routes: (none installed)"`) || strings.Contains(text, "msg=routes:\n")
	}
	f := writeDaemon(t, leafCaps)
	var bus atomic.Pointer[events.Bus]
	s, asked, release := held(t, &bus)
	load := s.load
	s.load = func(path string) (*config.Config, error) {
		signalSelf(t, syscall.SIGHUP)
		signalSelf(t, syscall.SIGUSR1)
		return load(path)
	}
	code := runAsync(f, s)
	select {
	case <-asked:
	case <-time.After(daemonSettle):
		t.Fatal("the reconciler's first pass did not start")
	}
	time.Sleep(daemonQuiet)
	if reloads, dials := recorded(&bus, "daemon.reload"), f.dials.Load(); reloads != 0 || dials != 0 || dumped() {
		t.Errorf("while the first pass was held the start reloaded %d times, sent its peer %d datagrams and dumped the routes %v", reloads, dials, dumped())
	}
	release()
	waitTill(t, "the reload", func() bool { return recorded(&bus, "daemon.reload") == 1 })
	waitTill(t, "the route dump", dumped)
	waitTill(t, "a dial", func() bool { return f.dials.Load() != 0 })
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
	if reloads := recorded(&bus, "daemon.reload"); reloads != 1 {
		t.Errorf("the daemon reloaded %d times, want the one SIGHUP of the start", reloads)
	}
}

// A SIGHUP whose file the node refuses leaves a warning with the reason, which a log at warn keeps, and the node runs on
func TestDaemonWarnsOfTheReloadItRefuses(t *testing.T) {
	claimNamespace(t)
	var logged lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	f := writeDaemon(t, leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	if err := os.WriteFile(f.opts.configPath, []byte("overlay: [not a prefix]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signalSelf(t, syscall.SIGHUP)
	waitTill(t, "the refusal's warning", func() bool {
		return strings.Contains(logged.String(), `level=WARN msg="reload failed" err=`)
	})
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon that refused a reload exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}

// The file is in force though the saved exit choice did not end, so the warning says that it was applied.
func TestDaemonWarnsOfTheReloadItAppliesWithAnError(t *testing.T) {
	claimNamespace(t)
	var logged lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	f := writeDaemon(t, leafCaps)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	if err := os.Mkdir(filepath.Join(f.opts.stateDir, "exit"), 0o700); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.opts.configPath, []byte(strings.Replace(string(text), leafCaps, "\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	signalSelf(t, syscall.SIGHUP)
	waitTill(t, "the reload", func() bool { return recorded(&bus, "daemon.reload") == 1 })
	waitTill(t, "the reload's warning", func() bool { return strings.Contains(logged.String(), "the saved exit choice did not end") })
	if got := logged.String(); !strings.Contains(got, `level=WARN msg="reload applied with an error" err=`) || strings.Contains(got, "reload failed") {
		t.Errorf("the daemon logged:\n%s", got)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
}

func TestDaemonRestartsFromStoredTrustWithoutUsableOffer(t *testing.T) {
	claimNamespace(t)
	for _, offer := range []string{"absent", "unverifiable"} {
		t.Run(offer, func(t *testing.T) {
			f := writeDaemon(t, leafCaps)
			was := before(t)
			var bus atomic.Pointer[events.Bus]
			code := runAsync(f, watched(&bus))
			waitTill(t, "first start", func() bool { return recorded(&bus, "daemon.started") != 0 })
			signalSelf(t, syscall.SIGTERM)
			if got := exited(t, code); got != 0 {
				t.Fatalf("first daemon exited %d", got)
			}
			store := filepath.Join(f.opts.stateDir, "trust.store")
			if info, err := os.Stat(store); err != nil || info.Size() == 0 {
				t.Fatalf("first start did not persist trust: %v, %v", info, err)
			}
			configuration, err := config.Load(f.opts.configPath)
			if err != nil {
				t.Fatal(err)
			}
			switch offer {
			case "absent":
				if err := os.Remove(configuration.Auth.Trust); err != nil {
					t.Fatal(err)
				}
			case "unverifiable":
				if err := os.WriteFile(configuration.Auth.Trust, []byte("not signed"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			bus.Store(nil)
			dials := f.dials.Load()
			code = runAsync(f, watched(&bus))
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					signalSelf(t, syscall.SIGTERM)
					_ = exited(t, code)
				}
			})
			waitTill(t, "stored-trust restart", func() bool { return recorded(&bus, "daemon.started") != 0 })
			status, err := control.Dial(f.opts.controlPath).Status()
			if err != nil || status.Trust == nil || status.Trust.Height == nil || *status.Trust.Height != 1 {
				t.Errorf("stored-trust restart status: %+v, %v", status.Trust, err)
			}
			waitTill(t, "stored-trust restart dial", func() bool { return f.dials.Load() > dials })
			signalSelf(t, syscall.SIGTERM)
			if got := exited(t, code); got != 0 {
				t.Errorf("stored-trust daemon exited %d", got)
			}
			stopped = true
			leftNothing(t, f, was)
		})
	}
}

// trust reset refuses while a daemon runs on the state directory, leaving the store the daemon holds, and reaches its own
// checks once the daemon stopped
func TestTrustResetRefusesBesideARunningDaemon(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	waitTill(t, "start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	store := filepath.Join(f.opts.stateDir, "trust.store")
	held, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("0", 64)
	const refused = "a running daemon or another reset holds the store"
	if _, err := client.ResetTrust(f.opts.configPath, f.opts.stateDir, digest); err == nil || !strings.Contains(err.Error(), refused) {
		t.Fatalf("reset beside the running daemon: %v", err)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Fatalf("daemon exited %d", got)
	}
	stopped = true
	if _, err := client.ResetTrust(f.opts.configPath, f.opts.stateDir, digest); err == nil || strings.Contains(err.Error(), refused) {
		t.Fatalf("reset after the daemon stopped: %v", err)
	}
	if after, err := os.ReadFile(store); err != nil || !bytes.Equal(after, held) {
		t.Fatalf("refused resets changed the store: %v", err)
	}
	leftNothing(t, f, was)
}

// A running sourced node refuses an oversized reload before changing any
// policy, then removes its own sourced rules when only that key leaves.
func TestDaemonSourcedReloadRefusalAndKeyOnlyRemoval(t *testing.T) {
	claimNamespace(t)
	const destination = "fd5e:db8:10:2::/96"
	const named = "    sourced:\n      to: [" + destination + "]\n"
	f := writeDaemon(t, named+leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	stopped := false
	t.Cleanup(func() {
		if stopped {
			return
		}
		select {
		case <-code:
		default:
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	waitTill(t, "the sourced start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	original, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	startRules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	standing := 0
	for _, rule := range startRules {
		if rule.To.String() == destination && (rule.Priority == 5401 || rule.Priority == 5404) &&
			rule.Protocol == kernel.DefaultProtocol {
			standing++
		}
	}
	if standing < 2 {
		t.Fatalf("the daemon did not install sourced protection before starting: %v", startRules)
	}
	routesBefore := ownRoutes(t)
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("fd5e:db8:%x::/64", 0x100+i)
	}
	oversized := strings.Replace(string(original), named, "    sourced:\n      to: ["+strings.Join(many, ", ")+"]\n", 1)
	if oversized == string(original) {
		t.Fatal("the sourced key was missing from the fixture")
	}
	if err := os.WriteFile(f.opts.configPath, []byte(oversized), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusBadRequest ||
		!strings.Contains(answer, "16 destinations") {
		t.Fatalf("oversized sourced reload answered %d %q", status, answer)
	}
	after, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	routesAfter := ownRoutes(t)
	if !slices.Equal(startRules, after) || routesAfter != routesBefore {
		t.Fatalf("refused reload changed kernel policy: rules before %v, after %v; routes before %d, after %d",
			startRules, after, routesBefore, routesAfter)
	}
	keyless := strings.Replace(string(original), named, "", 1)
	if err := os.WriteFile(f.opts.configPath, []byte(keyless), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
		t.Fatalf("key-only removal answered %d %q", status, answer)
	}
	held, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range startRules {
		if rule.Protocol != kernel.DefaultProtocol || rule.Priority == 5400 || rule.Priority < 5399 || rule.Priority > 5404 {
			continue
		}
		if slices.Contains(held, rule) {
			t.Fatalf("key-only removal left sourced rule %+v", rule)
		}
	}
	signalSelf(t, syscall.SIGTERM)
	got := exited(t, code)
	stopped = got >= 0
	if got != 0 {
		t.Errorf("the sourced daemon exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}

// A bound office datagram reaches the authenticated receiver through the
// sourced peer rule without a forwarded main exception when main has no route.
func TestDaemonSourcedOfficeDatagramReachesReceivingPeer(t *testing.T) {
	claimNamespace(t)
	const (
		named       = "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"
		office      = "fd5e:db8:10:1::/64"
		receiver    = "fd5e:db8:10:2::3/128"
		destination = "fd5e:db8:10:2::/96"
		peerPort    = 20004
		receivePort = 9000
	)
	officeHost := netip.MustParsePrefix("fd5e:db8:10:1::1/64")
	receiverHost := netip.MustParsePrefix(receiver)
	dest := netip.MustParsePrefix(destination)
	f := writeDaemon(t, named+leafCaps+
		"  babel:\n    hello: 200ms\n    update: 400ms\n"+
		"  route:\n    announce: ["+office+"]\n")
	if err := f.peer.Close(); err != nil {
		t.Fatal(err)
	}
	netnstest.OutsideAutomaticRange(t, peerPort, receivePort)
	peerNS := netnstest.StartThread(t)
	trustPath := filepath.Join(filepath.Dir(f.opts.configPath), "trust.cose")
	document := trustdoc.Document{Nodes: slices.Clone(f.document.Nodes)}
	peerPublic, peerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerDER, err := x509.MarshalPKIXPublicKey(peerPublic)
	if err != nil {
		t.Fatal(err)
	}
	peerKeyDER, err := x509.MarshalPKCS8PrivateKey(peerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	peerKeyPath := filepath.Join(filepath.Dir(f.opts.configPath), "receiver-key.pem")
	if err := os.WriteFile(peerKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: peerKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	var peerNode trustdoc.Node
	peerIP, daemonIP := "198.51.100.2", "198.51.100.1"
	foundPeer, foundDaemon := false, false
	for i := range document.Nodes {
		switch document.Nodes[i].Name {
		case "example/peer":
			peerNode = document.Nodes[i]
			peerNode.Endpoints = slices.Clone(peerNode.Endpoints)
			peerNode.Endpoints[0].Address = &peerIP
			peerNode.Endpoints[0].Port = peerPort
			peerKey := base64.StdEncoding.EncodeToString(peerDER)
			peerNode.Key = &peerKey
			foundPeer = true
		case "example/start":
			document.Nodes[i].Endpoints = slices.Clone(document.Nodes[i].Endpoints)
			document.Nodes[i].Endpoints[0].Address = &daemonIP
			foundDaemon = true
		}
	}
	if !foundPeer || !foundDaemon {
		t.Fatal("the fixture trust document does not name both endpoints")
	}
	document.Nodes = append(slices.DeleteFunc(document.Nodes, func(node trustdoc.Node) bool {
		return node.Name == "example/peer"
	}), peerNode)
	signDaemonTrust(t, trustPath, f.signer, document)
	peerConfig := filepath.Join(filepath.Dir(f.opts.configPath), "receiver.yaml")
	peerBody := fmt.Sprintf(`node: example/peer
auth:
  keys: [%s]
  trust: %s
  authority: [%q]
link:
  port: %d
  tun: receive0
  endpoints:
    - serial: "0"
      family: ip4
  listen: true
overlay: [203.0.113.0/24, 3fff:a::/36]
cap:
  babel:
    hello: 200ms
    update: 400ms
  route:
    announce:
      - prefix: %s
        from: %s
`, peerKeyPath, trustPath, f.authority, peerPort, destination, office)
	if err := os.WriteFile(peerConfig, []byte(peerBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(peerConfig)
	if err != nil {
		t.Fatalf("receiving peer configuration: %v", err)
	}
	conn, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	connClosed := false
	t.Cleanup(func() {
		if !connClosed {
			conn.Close()
		}
	})
	if err := conn.AddVeth("office0", "receive-link0", 0, peerNS.Path); err != nil {
		t.Fatal(err)
	}
	linkRemoved := false
	t.Cleanup(func() {
		if !linkRemoved {
			if err := netnstest.DelLink("office0"); err != nil {
				t.Errorf("remove the fixture link: %v", err)
			}
		}
	})
	if err := conn.AddAddresses("office0", netip.MustParsePrefix("198.51.100.1/30"), officeHost); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	connClosed = true
	if err := peerNS.Do(func() error {
		conn, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer conn.Close()
		return conn.AddAddresses("receive-link0", netip.MustParsePrefix("198.51.100.2/30"))
	}); err != nil {
		t.Fatal(err)
	}
	var receiving *client.Client
	was := before(t)
	if err := peerNS.Do(func() (err error) {
		receiving, err = client.New(cfg, t.TempDir(), events.New())
		if err != nil {
			return err
		}
		conn, err := netnstest.OpenNetlink()
		if err != nil {
			receiving.Close()
			return err
		}
		defer conn.Close()
		if err := conn.AddAddresses(receiving.Mesh.Name, receiverHost); err != nil {
			receiving.Close()
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("build receiving mesh peer: %v", err)
	}
	var listener *net.UDPConn
	if err := peerNS.Do(func() (err error) {
		listener, err = net.ListenUDP("udp6", &net.UDPAddr{IP: receiverHost.Addr().AsSlice(), Port: receivePort})
		return err
	}); err != nil {
		receiving.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	peerDone := make(chan error, 1)
	go func() {
		peerDone <- peerNS.Do(func() error { receiving.Run(ctx); return nil })
	}()
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close the receiving socket: %v", err)
		}
		if _, _, err := listener.ReadFromUDP(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("the receiving socket did not close: %v", err)
		}
		cancel()
		peerStopped := false
		select {
		case err := <-peerDone:
			peerStopped = true
			if err != nil {
				t.Errorf("the receiving peer failed: %v", err)
			}
		case <-time.After(daemonSettle):
			t.Error("the receiving peer did not terminate")
		}
		select {
		case got := <-code:
			if got != 0 {
				t.Errorf("the sourced daemon exited %d", got)
			}
		default:
			if recorded(&bus, "daemon.started") != 0 {
				body, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Error(err)
				} else if strings.Contains(string(body), named) {
					if err := os.WriteFile(f.opts.configPath, []byte(strings.Replace(string(body), named, "", 1)), 0o600); err != nil {
						t.Error(err)
					} else if _, err := control.Dial(f.opts.controlPath).Reload(); err != nil {
						t.Errorf("retire standing sourced policy: %v", err)
					} else if rules, err := kernel.DumpRules(); err != nil {
						t.Errorf("read back retired sourced rules: %v", err)
					} else if slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
						return rule.Protocol == kernel.DefaultProtocol &&
							(rule.Priority == 5399 || rule.Priority == 5401 || rule.Priority == 5403 || rule.Priority == 5404)
					}) {
						t.Errorf("key-only removal left sourced rules: %v", rules)
					}
				}
			}
			signalSelf(t, syscall.SIGTERM)
			if got := exited(t, code); got != 0 {
				t.Errorf("the sourced daemon exited %d", got)
			}
		}
		if err := netnstest.DelLink("office0"); err != nil {
			t.Errorf("remove the fixture link: %v", err)
		} else {
			linkRemoved = true
		}
		if peerStopped {
			if err := peerNS.Do(func() error {
				if _, err := net.InterfaceByName("receive0"); err == nil {
					return errors.New("the receiving peer left its tun")
				}
				if _, err := net.InterfaceByName("receive-link0"); err == nil {
					return errors.New("the receiving peer left its underlay link")
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
		}
		leftNothing(t, f, was)
	})
	waitWithin(t, "daemon startup", daemonPeerWait, func() bool {
		return recorded(&bus, "daemon.started") != 0
	})
	tun, err := net.InterfaceByName(daemonTUN)
	if err != nil {
		t.Fatal(err)
	}
	waitWithin(t, "the office peer's sourced route", daemonPeerWait, func() bool {
		route, err := kernel.RouteGet(officeHost.Addr(), receiverHost.Addr(), "")
		return err == nil && route.Table == 201 && route.Prefix == dest &&
			route.Source == netip.MustParsePrefix(office) &&
			route.Type == "unicast" &&
			slices.Contains(route.NextHops, kernel.NextHop{Device: daemonTUN})
	})
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Family == kernel.FamilyIPv6 && rule.Protocol == kernel.DefaultProtocol &&
			rule.Priority == 5403 && rule.To == dest && rule.From == netip.MustParsePrefix(office) &&
			rule.Table == 201 && rule.Action == "lookup"
	}) {
		t.Fatalf("the daemon's office admission rule did not read back: %v", rules)
	}
	if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Family == kernel.FamilyIPv6 && rule.Protocol == kernel.DefaultProtocol &&
			rule.Priority == 5401 && rule.To == dest && !rule.From.IsValid() &&
			rule.IIF == "lo" && rule.Table == 254 && rule.Action == "lookup" &&
			rule.Suppress == kernel.SuppressUpTo(dest.Bits()-1)
	}) {
		t.Fatalf("the daemon's host main exception did not read back: %v", rules)
	}
	if slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Family == kernel.FamilyIPv6 && rule.Priority == 5401 &&
			rule.From.IsValid() && rule.From.Contains(officeHost.Addr()) &&
			rule.To.IsValid() && rule.To.Contains(receiverHost.Addr())
	}) {
		t.Fatalf("a forwarded main exception without an installed main route read back: %v", rules)
	}
	for _, priority := range []uint32{5399, 5404} {
		if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
			if rule.Family != kernel.FamilyIPv6 || rule.Protocol != kernel.DefaultProtocol ||
				rule.Priority != priority {
				return false
			}
			if priority == 5399 {
				return rule.IIF == daemonTUN && rule.Action == "goto"
			}
			return rule.To == dest && rule.From == netip.MustParsePrefix(office) &&
				rule.Action == "unreachable"
		}) {
			t.Fatalf("the daemon's sourced protection rule %d did not read back: %v", priority, rules)
		}
	}
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_INET6)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		t.Fatal(err)
	}
	matches := 0
	for _, route := range routes {
		if route.Header.Type != syscall.RTM_NEWROUTE || len(route.Data) < unix.SizeofRtMsg ||
			route.Data[0] != unix.AF_INET6 || route.Data[1] != byte(dest.Bits()) ||
			route.Data[2] != byte(netip.MustParsePrefix(office).Bits()) ||
			route.Data[4] != 201 || route.Data[5] != kernel.DefaultProtocol {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&route)
		if err != nil {
			t.Fatal(err)
		}
		var target, source netip.Addr
		var device uint32
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case unix.RTA_DST:
				target, _ = netip.AddrFromSlice(attr.Value)
			case unix.RTA_SRC:
				source, _ = netip.AddrFromSlice(attr.Value)
			case unix.RTA_OIF:
				if len(attr.Value) == 4 {
					device = binary.NativeEndian.Uint32(attr.Value)
				}
			}
		}
		if target == dest.Addr() && source == netip.MustParsePrefix(office).Addr() && device == uint32(tun.Index) {
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("expected one daemon-owned source-specific mirror to the receiver, found %d", matches)
	}
	sender, err := net.ListenUDP("udp6", &net.UDPAddr{IP: officeHost.Addr().AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	payload := []byte("office delivery to receiving peer")
	peerAddress := &net.UDPAddr{IP: receiverHost.Addr().AsSlice(), Port: receivePort}
	if _, err := sender.WriteToUDP(payload, peerAddress); err != nil {
		t.Fatalf("send the bound office datagram: %v", err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(daemonPeerWait)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, from, err := listener.ReadFromUDP(buf)
	if err != nil || from == nil || from.AddrPort().Addr() != officeHost.Addr() ||
		!bytes.Equal(buf[:n], payload) || listener.LocalAddr().(*net.UDPAddr).AddrPort() !=
		netip.AddrPortFrom(receiverHost.Addr(), receivePort) {
		t.Fatalf("wrong receiving endpoint, source or payload: from %v, bytes %q, error %v", from, buf[:n], err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(daemonQuiet)); err != nil {
		t.Fatal(err)
	}
	n, from, err = listener.ReadFromUDP(buf)
	if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ambiguous or duplicate receipt: from %v, bytes %q, error %v", from, buf[:n], err)
	}
}

// An over-budget file must reach daemon startup, whose refusal precedes
// client.New and every tun or policy write.
func TestDaemonSourcedOversizeRefusesBeforeConstructingTheTun(t *testing.T) {
	claimNamespace(t)
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("fd5e:db8:%x::/64", 0x100+i)
	}
	f := writeDaemonFiles(t, "    sourced:\n      to: ["+strings.Join(many, ", ")+"]\n"+leafCaps)
	was := before(t)
	prior, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	routes := ownRoutes(t)
	s := unforced(production)
	s.node = func(cfg *config.Config, dir string, bus *events.Bus) (*client.Client, error) {
		t.Error("oversized sourced config constructed a tun before refusal")
		return client.New(cfg, dir, bus)
	}
	if code := startDaemon(f.opts, s); code != 1 {
		t.Errorf("oversized sourced start returned exit code %d", code)
	}
	after, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prior, after) || ownRoutes(t) != routes {
		t.Errorf("oversized first start changed rule or route policy: before %v, after %v", prior, after)
	}
	if _, err := net.InterfaceByName(daemonTUN); err == nil {
		t.Error("oversized sourced start created a tun")
	}
	leftNothing(t, f, was)
}

// Disable retires standing policy. Synchronous enable rearms it. Graceful
// stop retains only the standing protection, which the next daemon adopts
// before an explicit key-only removal retires it.
func TestDaemonSourcedDisableEnableStopRestartAndKeyRemoval(t *testing.T) {
	claimNamespace(t)
	const named = "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"
	f := writeDaemon(t, named+leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	stopped := false
	t.Cleanup(func() {
		if stopped {
			return
		}
		select {
		case <-code:
		default:
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	waitTill(t, "sourced daemon start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	owned := func() []kernel.DumpedRule {
		t.Helper()
		rules, err := kernel.DumpRules()
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(rules, func(rule kernel.DumpedRule) bool {
			return rule.Protocol != kernel.DefaultProtocol || rule.Priority == 5400 ||
				rule.Priority < 5399 || rule.Priority > 5404
		})
	}
	if len(owned()) == 0 {
		t.Fatal("the daemon did not install sourced protection")
	}
	request := &control.Request{Subsystem: control.SubsystemReconciler}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDisable, request); status != http.StatusOK {
		t.Fatalf("disable reconciler answered %d %q", status, answer)
	}
	waitTill(t, "retire sourced rules after disable", func() bool { return len(owned()) == 0 })
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathEnable, request); status != http.StatusOK {
		t.Fatalf("enable reconciler answered %d %q", status, answer)
	}
	restored := owned()
	if !slices.ContainsFunc(restored, func(rule kernel.DumpedRule) bool { return rule.Priority == 5399 }) ||
		!slices.ContainsFunc(restored, func(rule kernel.DumpedRule) bool { return rule.Priority == 5401 }) ||
		!slices.ContainsFunc(restored, func(rule kernel.DumpedRule) bool { return rule.Priority == 5404 }) {
		t.Errorf("enable replied before restoring sourced ingress and standing rules: %v", restored)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("sourced daemon exited %d after SIGTERM", got)
	}
	stopped = true
	standing := owned()
	if !slices.ContainsFunc(standing, func(rule kernel.DumpedRule) bool { return rule.Priority == 5401 }) ||
		!slices.ContainsFunc(standing, func(rule kernel.DumpedRule) bool { return rule.Priority == 5404 }) ||
		slices.ContainsFunc(standing, func(rule kernel.DumpedRule) bool {
			return rule.Priority == 5399 || rule.Priority == 5403
		}) || ownRoutes(t) != 0 {
		t.Errorf("stopped daemon did not retain only sourced refusal and main exception: %v", standing)
	}
	bus.Store(nil)
	code = runAsync(f, watched(&bus))
	stopped = false
	waitTill(t, "restart with adopted sourced protection", func() bool { return recorded(&bus, "daemon.started") != 0 })
	if !slices.ContainsFunc(owned(), func(rule kernel.DumpedRule) bool { return rule.Priority == 5399 }) {
		t.Error("the restarted daemon did not rearm its ingress rule")
	}
	original, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.opts.configPath, []byte(strings.Replace(string(original), named, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
		t.Errorf("key-only removal after restart answered %d %q", status, answer)
	}
	if left := owned(); len(left) != 0 {
		t.Errorf("key-only removal after restart left sourced rules: %v", left)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("keyless daemon exited %d after SIGTERM", got)
	}
	stopped = true
	leftNothing(t, f, was)
}

// A foreign 201 entry makes enable refuse before restoring any rule or route.
// Removing that entry permits the same daemon to enable on its next request.
func TestDaemonSourcedEnableRefusesForeignMirrorBeforeWrites(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"+leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	var reconciler atomic.Pointer[kernel.Reconciler]
	s := watched(&bus)
	s.kernel = func(table kernel.Table, runtime kernel.Runtime, source kernel.RouteSource) (*kernel.Reconciler, error) {
		value, err := production.kernel(table, runtime, source)
		reconciler.Store(value)
		return value, err
	}
	code := runAsync(f, s)
	stopped := false
	t.Cleanup(func() {
		if stopped {
			return
		}
		select {
		case <-code:
		default:
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	waitTill(t, "sourced daemon start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	request := &control.Request{Subsystem: control.SubsystemReconciler}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDisable, request); status != http.StatusOK {
		t.Fatalf("disable reconciler answered %d %q", status, answer)
	}
	waitTill(t, "sourced withdrawal", func() bool {
		rules, err := kernel.DumpRules()
		if err != nil {
			t.Fatal(err)
		}
		return !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
			return rule.Protocol == kernel.DefaultProtocol && rule.Priority >= 5399 && rule.Priority <= 5404 &&
				rule.Priority != 5400
		})
	})
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = conn.Close()
		}
	})
	destination := netip.MustParsePrefix("fd5e:db8:10:2::/96")
	foreign := []byte{unix.AF_INET6, 96, 0, 0, 201, unix.RTPROT_STATIC, unix.RT_SCOPE_UNIVERSE, unix.RTN_THROW, 0, 0, 0, 0}
	foreign = netlink.PutAttr(foreign, unix.RTA_DST, netlink.AddressBytes(destination.Addr()))
	if _, err := conn.Execute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, foreign); err != nil {
		t.Fatalf("seed foreign table-201 throw: %v", err)
	}
	seeded := true
	t.Cleanup(func() {
		if seeded {
			_, _ = conn.Execute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign)
		}
	})
	prior, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	routes := ownRoutes(t)
	watch, err := netlink.Subscribe("sourced-enable", unix.NETLINK_ROUTE,
		uint32(unix.RTMGRP_IPV4_RULE|1<<(unix.RTNLGRP_IPV6_RULE-1)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	watching := true
	t.Cleanup(func() {
		if watching {
			_ = watch.Close()
		}
	})
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathEnable, request); status != http.StatusBadRequest ||
		!strings.Contains(answer, "foreign routes") {
		t.Fatalf("enable with foreign 201 replied %d %q", status, answer)
	}
	active := reconciler.Load()
	if active == nil {
		t.Fatal("the daemon did not construct its reconciler")
	}
	active.NetworkChanged(kernel.NetworkChange{})
	time.Sleep(daemonQuiet)
	var message [64 << 10]byte
	for {
		n, _, err := unix.Recvfrom(int(watch.Fd()), message[:], unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		updates, err := netlink.ParseMessages(message[:n])
		if err != nil {
			t.Fatal(err)
		}
		for _, update := range updates {
			if update.Kind == unix.RTM_NEWRULE || update.Kind == unix.RTM_DELRULE {
				t.Fatalf("refused enable changed a kernel rule: %v", update)
			}
		}
	}
	if err := watch.Close(); err != nil {
		t.Fatal(err)
	}
	watching = false
	after, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prior, after) || ownRoutes(t) != routes {
		t.Fatalf("refused enable wrote policy: rules before %v, after %v; owned routes before %d, after %d",
			prior, after, routes, ownRoutes(t))
	}
	if _, err := conn.Execute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign); err != nil {
		t.Fatalf("remove foreign table-201 throw: %v", err)
	}
	seeded = false
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathEnable, request); status != http.StatusOK {
		t.Fatalf("enable after removing foreign 201 replied %d %q", status, answer)
	}
	restored, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(restored, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == kernel.DefaultProtocol && rule.Priority == 5404 && rule.To == destination
	}) {
		t.Fatalf("successful enable replied before sourced refusal readback: %v", restored)
	}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDisable, request); status != http.StatusOK {
		t.Fatalf("second disable answered %d %q", status, answer)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("sourced daemon exited %d after SIGTERM", got)
	}
	stopped = true
	leftNothing(t, f, was)
}

// sourcedKey is the cap.table.sourced key of the sourced admission tests below, and sourcedNone that key with cap.exit under
// fallback = "none", whose start dials only past a first pass that read the kill switch back as written
const (
	sourcedKey  = "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"
	sourcedNone = sourcedKey + leafCaps
)

// heldSetFault is the kill switch's fault while a rule of another writer's reads the switch's set forwarded, which that writer
// made with a size the switch does not write: the switch's write keeps that set for the rule, so the switch still does not read
// back as written after its own write, as sharing a host gives
const heldSetFault = `its set forwarded reads back with key type 41 of 16 bytes, flags 0x0, size 65535 and comment "", where key type 41 of 16 bytes, flags 0x0, size 0 and comment "" were written, and chain other holds a rule using it, so it stays until that rule goes`

// holdSizedSet makes, as another writer would, the table with the set forwarded of size 65535 and the chain other holding a
// rule that reads it, and answers the heal, which deletes that chain so the switch's next write makes the set again. A cleanup
// deletes the table where the test left it.
func holdSizedSet(t *testing.T) (heal func()) {
	t.Helper()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("another writer's set is made through nft, which is not on the path")
	}
	run := func(script string) {
		t.Helper()
		if out, err := exec.Command(nft, script).CombinedOutput(); err != nil {
			t.Fatalf("nft %s: %v\n%s", script, err, out)
		}
	}
	run(fmt.Sprintf("add table inet %[1]s; add set inet %[1]s forwarded { type ifname; size 65535; }; "+
		"add chain inet %[1]s other; add rule inet %[1]s other iifname @forwarded accept", nftables.Table))
	t.Cleanup(func() { _ = exec.Command(nft, "delete", "table", "inet", nftables.Table).Run() })
	return func() { run(fmt.Sprintf("delete chain inet %s other", nftables.Table)) }
}

// ownNamespace runs body as t in a process of its own, in a network namespace netnstest.RunIsolated makes for it that held
// no route before its loopback came up, so each sourced admission case starts over no rule, table, tun or daemon an earlier
// case left, one that failed among them. The claim there registers os/signal's goroutine alone, since the namespace is the
// process's own already and its loopback up, which ClaimProcess refuses. cleanAtStart then reads the namespace, as a
// precondition apart from the case's assertions.
func ownNamespace(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	netnstest.RunIsolated(t, func(t *testing.T) {
		claimOnce.Do(func() { notifySignals().close() })
		claimNamespace(t)
		cleanAtStart(t)
		body(t)
	})
}

// cleanAtStart fails t, as a precondition and apart from the case's assertions, where the namespace holds before the case's
// first start a rule of the reconciler's protocol, an nftables table of the kill switch's name or the daemon's tun
func cleanAtStart(t *testing.T) {
	t.Helper()
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatalf("precondition: dump the case's namespace's rules: %v", err)
	}
	for _, rule := range rules {
		if rule.Protocol == kernel.DefaultProtocol {
			t.Fatalf("precondition: the case's namespace holds %+v before its first start", rule)
		}
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("precondition: the case's namespace's tables are read through nft, which is not on the path")
	}
	tables, err := exec.Command(nft, "list", "tables").CombinedOutput()
	if err != nil {
		t.Fatalf("precondition: nft list tables: %v\n%s", err, tables)
	}
	if strings.Contains(string(tables), nftables.Table) {
		t.Fatalf("precondition: the case's namespace holds a table of the kill switch's name before its first start:\n%s", tables)
	}
	if _, err := net.InterfaceByName(daemonTUN); err == nil {
		t.Fatalf("precondition: the case's namespace holds the daemon's tun %s before its first start", daemonTUN)
	}
}

// switchAtStart is the state the last kernel.fallback event before the first daemon.started on bus names, empty where the start
// recorded no such event or no start
func switchAtStart(bus *events.Bus) string {
	state := ""
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool {
		return kind == "kernel.fallback" || kind == "daemon.started"
	}, 0) {
		if event.Kind == "daemon.started" {
			return state
		}
		state = event.Attrs["state"]
	}
	return ""
}

// firstKernelError is the first line of text that logs the kernel as the part whose failure makes the exit status 1, empty where
// none does
func firstKernelError(text string) string {
	for line := range strings.Lines(text) {
		if strings.Contains(line, `msg="daemon part failed, so the exit status is 1" part=kernel`) {
			return line
		}
	}
	return ""
}

// unverifiedSwitch leads the error of a start whose first pass left the kill switch not reading back as written, before the
// switch's fault (startUnverified)
const unverifiedSwitch = "kernel: the first pass left the kill switch not reading back as written, so the sourced start does not dial: "

// routesHeld is the failure of a first pass that protects the routes while the kill switch does not read back as written, which
// leaves them unchanged: a fresh start's first pass protects, and a restart's over the rules an earlier start left stages them
const routesHeld = "kernel: leave routes unchanged until exit refusal is installed"

// refused fails t unless the start code answers for exits 1, recording no start on bus and sending f's peer nothing past dialed,
// and the first error line it logs for the kernel holds the kill switch's fault alone, followed by routesHeld where held. A pass
// failure logged before that line fails t unless held and it is routesHeld, so the refusal rests on the switch alone.
func refused(t *testing.T, f *daemonFiles, bus *atomic.Pointer[events.Bus], code <-chan int, logged *lockedLog, dialed int64, fault string, held bool) {
	t.Helper()
	if got := exited(t, code); got != 1 {
		t.Errorf("the start exited %d, want 1", got)
	}
	time.Sleep(daemonQuiet)
	if sent, started := f.dials.Load()-dialed, recorded(bus, "daemon.started"); sent != 0 || started != 0 {
		t.Errorf("the start sent its peer %d datagrams and recorded %d starts, want neither", sent, started)
	}
	text := logged.String()
	line := firstKernelError(text)
	want := unverifiedSwitch + fault
	if held {
		want += "\n" + routesHeld
	}
	if !strings.HasSuffix(line, " err="+strconv.Quote(want)+"\n") {
		t.Errorf("the start's first error for the kernel is %q, want its error %q:\n%s", line, want, text)
	}
	prior, _, _ := strings.Cut(text, line)
	for passed := range strings.Lines(prior) {
		if strings.Contains(passed, `msg="kernel reconcile failed, retrying"`) && !(held && strings.Contains(passed, " err="+strconv.Quote(routesHeld)+" ")) {
			t.Errorf("a pass failed before the refusal for a reason other than the kill switch: %s", passed)
		}
	}
}

// admitted starts f's daemon with s and waits for its start, failing t where the daemon exits first, or unless the last
// kernel.fallback event before the start names state and the daemon then sends its peer a datagram past dialed, and answers
// the daemon's exit
func admitted(t *testing.T, f *daemonFiles, s stages, bus *atomic.Pointer[events.Bus], state kernel.FallbackState) <-chan int {
	t.Helper()
	dialed := f.dials.Load()
	code := runAsync(f, s)
	// a start that did not dial is stopped here, its status unread, and one that dialed is the caller's to stop
	settled := false
	t.Cleanup(func() {
		if !settled {
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	early, exit := false, 0
	waitTill(t, "the start", func() bool {
		select {
		case exit = <-code:
			early = true
			return true
		default:
			return recorded(bus, "daemon.started") != 0
		}
	})
	if early {
		settled = true
		t.Fatalf("the start exited %d before it started, want it admitted over a kill switch reading %q", exit, state)
	}
	if got := switchAtStart(bus.Load()); got != string(state) {
		t.Errorf("the kill switch read %q at the start, want %q", got, state)
	}
	waitTill(t, "a dial", func() bool { return f.dials.Load() > dialed })
	settled = true
	return code
}

// stopRetiring reloads f's daemon from its file with the sourced key taken out, which retires that key's rules, and stops it on
// SIGTERM, failing t unless it exits 0, so a sourced test ends on leftNothing
func stopRetiring(t *testing.T, f *daemonFiles, code <-chan int) {
	t.Helper()
	original, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	keyless := strings.Replace(string(original), sourcedKey, "", 1)
	if keyless == string(original) {
		t.Fatal("the sourced key was missing from the file")
	}
	if err := os.WriteFile(f.opts.configPath, []byte(keyless), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
		t.Errorf("the reload without the sourced key answered %d %q", status, answer)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
}

// warnLog sends the default logger's lines at warn and above to the log it answers until the test ends
func warnLog(t *testing.T) *lockedLog {
	t.Helper()
	logged := &lockedLog{}
	was := slog.Default()
	t.Cleanup(func() { slog.SetDefault(was) })
	slog.SetDefault(slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	return logged
}

// A sourced first start under fallback = "none", over a namespace holding no rule of the reconciler's protocol, whose first pass
// leaves the kill switch not reading back as written after its own write, a rule of another writer's reading a set that write
// leaves, refuses to dial and exits 1 with the switch's fault leading its error, that pass failing only as its protection of the
// routes gives (routesHeld). Once that rule goes, the next start's first pass reads the switch back holding and the start dials.
func TestDaemonSourcedFirstStartRefusesAKillSwitchThatDoesNotReadBack(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := warnLog(t)
		f := writeDaemon(t, sourcedNone)
		heal := holdSizedSet(t)
		was := before(t)
		var bus atomic.Pointer[events.Bus]
		refused(t, f, &bus, runAsync(f, watched(&bus)), logged, 0, heldSetFault, true)
		heal()
		var healed atomic.Pointer[events.Bus]
		stopRetiring(t, f, admitted(t, f, watched(&healed), &healed, kernel.FallbackHolding))
		leftNothing(t, f, was)
	})
}

// A sourced restart under fallback = "none" over the rules the stop of an earlier start left, its down set and its held sourced
// protection, whose first pass leaves the kill switch not reading back as written after its own write, refuses to dial and exits 1
// with the switch's fault in its error, though that pass wrote its routes and failed nothing else. The earlier start dialed past
// a first pass that read the switch back holding, and once the other writer's rule goes the next restart does too.
func TestDaemonSourcedRestartOverItsRulesRefusesAKillSwitchThatDoesNotReadBack(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := warnLog(t)
		f := writeDaemon(t, sourcedNone)
		was := before(t)
		var first atomic.Pointer[events.Bus]
		code := admitted(t, f, watched(&first), &first, kernel.FallbackHolding)
		signalSelf(t, syscall.SIGTERM)
		if got := exited(t, code); got != 0 {
			t.Fatalf("precondition of the restart: the first start exited %d after SIGTERM", got)
		}
		rules, err := kernel.DumpRules()
		if err != nil {
			t.Fatal(err)
		}
		if _, missing := kerneltest.NotDownSet(rules, daemonOverlay); len(missing) != 0 ||
			!slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
				return rule.Protocol == kernel.DefaultProtocol && rule.Priority == 5404
			}) {
			t.Fatalf("precondition of the restart: the first start's stop left %+v, want its down set and its sourced refusal 5404 among them", rules)
		}
		heal := holdSizedSet(t)
		time.Sleep(daemonQuiet)
		var second atomic.Pointer[events.Bus]
		refused(t, f, &second, runAsync(f, watched(&second)), logged, f.dials.Load(), heldSetFault, false)
		heal()
		var healed atomic.Pointer[events.Bus]
		stopRetiring(t, f, admitted(t, f, watched(&healed), &healed, kernel.FallbackHolding))
		leftNothing(t, f, was)
	})
}

// A sourced first start under fallback = "none" whose first pass reads the kill switch back holding, no exit being live, dials,
// and so does its restart over the rules that start's stop left, whose first pass writes the switch again and reads it holding
func TestDaemonSourcedStartAndRestartDialOverAHoldingKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		f := writeDaemon(t, sourcedNone)
		was := before(t)
		var first atomic.Pointer[events.Bus]
		code := admitted(t, f, watched(&first), &first, kernel.FallbackHolding)
		signalSelf(t, syscall.SIGTERM)
		if got := exited(t, code); got != 0 {
			t.Fatalf("precondition of the restart: the first start exited %d after SIGTERM", got)
		}
		rules, err := kernel.DumpRules()
		if err != nil {
			t.Fatal(err)
		}
		if _, missing := kerneltest.NotDownSet(rules, daemonOverlay); len(missing) != 0 {
			t.Fatalf("precondition of the restart: the first start's stop left %+v, want its down set among them", rules)
		}
		var second atomic.Pointer[events.Bus]
		stopRetiring(t, f, admitted(t, f, watched(&second), &second, kernel.FallbackHolding))
		leftNothing(t, f, was)
	})
}

// A sourced start under fallback = "none" whose first pass finds an exit live, a session the capture counts live and the mesh's
// default through a peer, which no start has before it dials and which the test gives it, installs that default, reads the kill
// switch back passing and dials
func TestDaemonSourcedStartDialsOverAPassingKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		f := writeDaemon(t, sourcedNone)
		was := before(t)
		var bus atomic.Pointer[events.Bus]
		s := watched(&bus)
		var node *client.Client
		built := s.node
		s.node = func(cfg *config.Config, dir string, b *events.Bus) (*client.Client, error) {
			c, err := built(cfg, dir, b)
			node = c
			return c, err
		}
		s.kernel = func(table kernel.Table, runtime kernel.Runtime, source kernel.RouteSource) (*kernel.Reconciler, error) {
			node.Mesh.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("0.0.0.0/0"), &netstack.Peer{ID: "example/peer"})
			runtime.Sessions = func() int { return 1 }
			return production.kernel(table, runtime, source)
		}
		stopRetiring(t, f, admitted(t, f, s, &bus, kernel.FallbackPassing))
		leftNothing(t, f, was)
	})
}

// tableless is watched over the file without its cap.table
func tableless(bus *atomic.Pointer[events.Bus]) stages {
	s := watched(bus)
	s.load = func(path string) (*config.Config, error) {
		cfg, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		cfg.Cap.Table = nil
		return cfg, nil
	}
	return s
}

// A start with no cap.table over the down set an earlier start's stop left warns once naming each of its rules with the command
// that deletes it, and leaves it, since no reconciler runs to take it
func TestDaemonWithNoReconcilerWarnsOfTheDownSetLeft(t *testing.T) {
	claimNamespace(t)
	var logged lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	f := writeDaemon(t, "")
	was := before(t)
	var first atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&first))
	waitTill(t, "the start", func() bool { return recorded(&first, "daemon.started") != 0 })
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Fatalf("the start with a reconciler exited %d after SIGTERM", got)
	}
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if extra, missing := kerneltest.NotDownSet(rules, daemonOverlay); len(extra)+len(missing) != 0 {
		t.Fatalf("the stop left %+v beside the down set and lacks %+v of it", extra, missing)
	}
	var second atomic.Pointer[events.Bus]
	code = runAsync(f, tableless(&second))
	waitTill(t, "the start with no reconciler", func() bool { return recorded(&second, "daemon.started") != 0 })
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the start with no reconciler exited %d after SIGTERM", got)
	}
	text := logged.String()
	if n := strings.Count(text, "kernel found rules an earlier instance left to hold overlay prefixes"); n != 1 {
		t.Errorf("the start with no reconciler warned of the down set %d times, want once:\n%s", n, text)
	}
	for _, want := range []string{"ip -4 rule del priority 32765 to 203.0.113.0/24 protocol 155", "ip -6 rule del priority 32764 to 3fff:a::/36 protocol 155"} {
		if !strings.Contains(text, want) {
			t.Errorf("the warning does not name %q:\n%s", want, text)
		}
	}
	if rules, err = kernel.DumpRules(); err != nil {
		t.Fatal(err)
	}
	if extra, missing := kerneltest.NotDownSet(rules, daemonOverlay); len(extra)+len(missing) != 0 {
		t.Errorf("the start with no reconciler left %+v beside the down set and lacks %+v of it", extra, missing)
	}
	leftNothing(t, f, was)
}

// Another writer's rule reads a set of the kill switch an earlier instance left, so the kernel refuses a start with no cap.table its
// deletion, with one warning whether it comes up or down. The status then names the switch with that refusal alone and not the uplink,
// and a stop does not wait for the next try. The next start deletes the switch once that rule goes, and its status names the uplink.
func TestDaemonWithNoReconcilerTriesAgainToDeleteTheKillSwitchLeft(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := warnLog(t)
		f := writeDaemon(t, "")
		was := before(t)
		exit := func() control.ExitStatus {
			t.Helper()
			answered, body := ask(t, f.opts.controlPath, http.MethodGet, control.PathStatus, nil)
			var status control.Status
			if err := json.Unmarshal([]byte(body), &status); answered != http.StatusOK || err != nil {
				t.Fatalf("status answered %d %q (%v)", answered, body, err)
			}
			return status.Exit
		}
		var heal func()
		for starts, start := range []struct {
			state  string
			healed bool
		}{{"up", false}, {"up", true}, {"down", false}, {"down", true}} {
			if !start.healed {
				heal = holdSizedSet(t)
				// with this version's mark, since a start leaves a switch without it alone
				nft(t, fmt.Sprintf("add chain inet %[1]s fallback; add rule inet %[1]s fallback counter drop comment \"counter drop, managed by the owner of table %[2]s\"", nftables.Table, lockTable))
			}
			if start.state == "down" {
				flag := []byte(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
				if err := os.WriteFile(filepath.Join(f.opts.stateDir, "down"), flag, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var bus atomic.Pointer[events.Bus]
			code := runAsync(f, tableless(&bus))
			waitTill(t, "the start with no reconciler", func() bool { return recorded(&bus, "daemon.started") != 0 })
			got := exit()
			if want := (control.ExitPending{Step: "kill switch", Error: syscall.EBUSY.Error()}); got.Traffic != "" ||
				got.Switch != string(kernel.ExitSwitchDeletionFailed) || got.Pending == nil || *got.Pending != want {
				t.Errorf("on a node that starts %s with the switch left the status says %+v waiting for %+v, want the switch with the kernel's refusal", start.state, got, got.Pending)
			}
			if chains := switchChains(t); len(chains) != 1 {
				t.Errorf("the start left the kill switch's chains %q, want the one it could not delete", chains)
			}
			changes := 1
			if start.healed {
				changes = 2
				heal()
				// the node changes its status first and records the event after it
				waitTill(t, "the switch's deletion", func() bool { return recorded(&bus, "kernel.fallback") >= changes })
				if got := exit(); got.Traffic != control.ExitTrafficUplink || got.Switch != "" || got.Pending != nil {
					t.Errorf("with the switch deleted the status says %+v waiting for %+v, want the uplink alone", got, got.Pending)
				}
				if chains := switchChains(t); len(chains) != 0 {
					t.Errorf("a later try left the kill switch's chains %q", chains)
				}
			}
			if got := recorded(&bus, "kernel.fallback"); got != changes {
				t.Errorf("the node recorded %d changes of the switch, want %d", got, changes)
			}
			signalSelf(t, syscall.SIGTERM)
			if got := exited(t, code); got != 0 {
				t.Errorf("the start with no reconciler exited %d after SIGTERM", got)
			}
			if n := strings.Count(logged.String(), "kernel could not delete a kill switch"); n != starts+1 {
				t.Fatalf("%d starts, the last one %s, warned of the switch %d times, want once each:\n%s", starts+1, start.state, n, logged.String())
			}
		}
		leftNothing(t, f, was)
	})
}

// failingExit withdraws as the exit does and then reports the withdrawal failed
type failingExit struct{ egress.Exit }

func (e failingExit) Run(ctx context.Context) error {
	return errors.Join(e.Exit.Run(ctx), errors.New("withdrawal failed for the test"))
}

// a part that fails while the daemon stops exits 1 with an error line naming the part, which a log at warn keeps
func TestDaemonPartFailureSurvivesALogAtWarn(t *testing.T) {
	claimNamespace(t)
	var logged lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	f := writeDaemon(t, exitCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	s := watched(&bus)
	s.exit = func(cfg *config.Config, node *client.Client, b *events.Bus) (egress.Exit, error) {
		exit, err := newExit(cfg, node, b)
		if err != nil {
			return nil, err
		}
		return failingExit{exit}, nil
	}
	code := runAsync(f, s)
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 1 {
		t.Errorf("the daemon whose exit failed its withdrawal exited %d, want 1", got)
	}
	if want := `level=ERROR msg="daemon part failed, so the exit status is 1" part=egress`; !strings.Contains(logged.String(), want) {
		t.Errorf("a log at warn kept %q, want it to carry %q", logged.String(), want)
	}
	leftNothing(t, f, was)
}

// budgetedExit is an exit sized within a memory budget, as darwin's userspace exit is, holding Go's limit at limit beside any
// node heap
type budgetedExit struct {
	egress.Exit
	limit int64
}

func (e budgetedExit) MemoryLimit(node int64) int64 { return e.limit + node }

// a node that set Go's memory limit for a budgeted exit puts it back to none once the exit's Run has returned in the stop, so
// the process outlives the exit with no limit sized for it
func TestDaemonStopPutsTheLimitForItsExitBack(t *testing.T) {
	claimNamespace(t)
	given := debug.SetMemoryLimit(-1)
	if given != math.MaxInt64 {
		t.Skipf("this process was given Go's memory limit %d, beside which the node sets none", given)
	}
	t.Cleanup(func() { debug.SetMemoryLimit(given) })
	f := writeDaemon(t, exitCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	s := watched(&bus)
	const limit = 3 << 30
	s.exit = func(cfg *config.Config, node *client.Client, b *events.Bus) (egress.Exit, error) {
		exit, err := newExit(cfg, node, b)
		if err != nil {
			return nil, err
		}
		return budgetedExit{exit, limit}, nil
	}
	code := runAsync(f, s)
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	if set := debug.SetMemoryLimit(-1); set < limit || set == math.MaxInt64 {
		t.Errorf("the running node holds Go's memory limit at %d, want its exit's %d and its own heap", set, int64(limit))
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
	if set := debug.SetMemoryLimit(-1); set != math.MaxInt64 {
		t.Errorf("Go's memory limit is %d once the daemon stopped, want none", set)
	}
	leftNothing(t, f, was)
}

// ask sends the daemon's control socket one request on a connection of its own, which closes once answered so nothing of
// the exchange outlives it, and answers the status and the body
func ask(t *testing.T, socket, method, path string, request *control.Request) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: daemonSettle, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}}}
	var body io.Reader
	if request != nil {
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	asked, err := http.NewRequest(method, "http://control"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	asked.Header.Set("Content-Type", "application/json")
	answer, err := client.Do(asked)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer answer.Body.Close()
	text, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer.StatusCode, string(text)
}

// unready is why the status f's daemon answers says its exit does not serve
func unready(t *testing.T, f *daemonFiles) string {
	t.Helper()
	return daemonEgressStatus(t, f).Unready
}

func daemonEgressStatus(t *testing.T, f *daemonFiles) control.EgressStatus {
	t.Helper()
	answered, body := ask(t, f.opts.controlPath, http.MethodGet, control.PathStatus, nil)
	var status control.Status
	if err := json.Unmarshal([]byte(body), &status); answered != http.StatusOK || err != nil {
		t.Fatalf("status answered %d %q (%v)", answered, body, err)
	}
	return status.Egress
}

// dialTable opens the socket a test reads the table by, and answers its close, which the test calls before leftNothing
// counts the files open and which runs at the test's end where it did not
func dialTable(t *testing.T) (*nftables.Conn, func()) {
	t.Helper()
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	closeNft := sync.OnceFunc(func() { _ = nft.Close() })
	t.Cleanup(closeNft)
	return nft, closeNft
}

// heldExit is the exit a start builds with its run held from the stop's start until release is closed, so the stop waits
type heldExit struct {
	egress.Exit
	release <-chan struct{}
}

func (e heldExit) Run(ctx context.Context) error {
	<-ctx.Done()
	<-e.release
	return e.Exit.Run(ctx)
}

// Once the stop has begun, up, reload and redial over the control socket are refused as the node stopping and a read still
// answers, while the stop waits for the exit's withdrawal
func TestDaemonRefusesUpReloadAndRedialOnceItStops(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, exitCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	s := watched(&bus)
	released := make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	s.exit = func(cfg *config.Config, node *client.Client, b *events.Bus) (egress.Exit, error) {
		exit, err := newExit(cfg, node, b)
		if err != nil {
			return nil, err
		}
		return heldExit{exit, released}, nil
	}
	code := runAsync(f, s)
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	signalSelf(t, syscall.SIGTERM)
	waitTill(t, "the stop", func() bool { return recorded(&bus, "daemon.stopping") != 0 })
	for path, request := range map[string]control.Request{control.PathUp: {}, control.PathReload: {}, control.PathRedial: {All: true}} {
		if code, answer := ask(t, f.opts.controlPath, http.MethodPost, path, &request); code != http.StatusBadRequest || !strings.Contains(answer, "is stopping") {
			t.Errorf("%s once the stop began answered %d %q, want the node stopping", path, code, answer)
		}
	}
	if code, answer := ask(t, f.opts.controlPath, http.MethodGet, control.PathStatus, nil); code != http.StatusOK {
		t.Errorf("status once the stop began answered %d %q", code, answer)
	}
	release()
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}

// The mesh failing, its tun deleted under it, stops the daemon for that cause with 1, leaving the antispoof filter's chains
// and the kill switch's: the next start takes the antispoof filter's over without a write, and its SIGTERM withdraws both with the table
func TestDaemonStoppedForTheMeshsFailureLeavesTheAntispoofChains(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, leafCaps)
	was := before(t)
	var failed atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&failed))
	waitTill(t, "the start", func() bool { return recorded(&failed, "daemon.started") != 0 })
	if err := netnstest.DelLink(daemonTUN); err != nil {
		t.Fatalf("delete the tun: %v", err)
	}
	if got := exited(t, code); got != 1 {
		t.Errorf("the daemon whose mesh failed exited %d", got)
	}
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table)
	for _, chain := range []string{kernelexit.EntryChain, "fallback", "output"} {
		if err != nil || !slices.Contains(chains, chain) {
			t.Errorf("the stop for the mesh's failure left the chains %q in the table %s (%v), want %s among them", chains, nftables.Table, err, chain)
		}
	}
	_ = nft.Close()
	var again atomic.Pointer[events.Bus]
	code = runAsync(f, watched(&again))
	waitTill(t, "the next start", func() bool { return recorded(&again, "daemon.started") != 0 })
	if passes := recorded(&again, "antispoof.pass"); passes != 0 {
		t.Errorf("the next start wrote the antispoof filter's chains in %d passes, want them taken over as they were left", passes)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the next start exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}

// holdFilterSet has another writer empty the antispoof filter's chains and make the filter's set owned4 again as one the filter
// does not write, which a rule of the chain other then holds, so no write of the filter's reads back until heal deletes that
// chain. The kill switch's chains stay as they were.
func holdFilterSet() (heal func() error, err error) {
	run := func(script string) error {
		if out, err := exec.Command("nft", script).CombinedOutput(); err != nil {
			return fmt.Errorf("nft %s: %w\n%s", script, err, out)
		}
		return nil
	}
	return func() error { return run(fmt.Sprintf("delete chain inet %s other", nftables.Table)) },
		run(fmt.Sprintf("flush chain inet %[1]s %[2]s; flush chain inet %[1]s %[3]s; delete set inet %[1]s owned4; add set inet %[1]s owned4 { type ipv4_addr; }; "+
			"add chain inet %[1]s other; add rule inet %[1]s other ip saddr @owned4 counter", nftables.Table, kernelexit.BorderChain, kernelexit.EntryChain))
}

// switchChains lists each chain of the kill switch in the table with the handle the kernel gave it, which a chain deleted and
// made again does not keep
func switchChains(t *testing.T) []string {
	t.Helper()
	listing, err := exec.Command("nft", "-a", "list", "table", "inet", nftables.Table).CombinedOutput()
	if err != nil {
		t.Errorf("list the table %s: %v\n%s", nftables.Table, err, listing)
	}
	return regexp.MustCompile(`chain (?:fallback|output|routed) \{ # handle \d+`).FindAllString(string(listing), -1)
}

// exempt is a cap.antispoof block for the end of leafCaps' cap, whose change a reload hands the antispoof filter alone
const exempt = "  antispoof:\n    exempt: [203.0.113.192/26]\n"

// A request of a reload that the antispoof filter took and its host did not read back stops the daemon with 1 and a line that
// says why, whether or not cap.table moves with it, and the kill switch stays. While the host still reads nothing back each
// start is refused with 1 and leaves the switch. The start after that takes the switch over, and its SIGTERM leaves nothing.
func TestDaemonStoppedOnAnUnreadFilterRequestKeepsTheKillSwitch(t *testing.T) {
	wide := strings.NewReplacer("overlay: [", "overlay: [198.51.100.0/24, ")
	for _, test := range []struct {
		name string
		// starts makes the file the daemon starts on of the one it reloads
		starts func(file string) string
		// tables is how many the reload hands the reconciler. The fault comes with the first, or ahead of a reload that hands none
		tables int
		// refusal is the reconciler's answer to a table, none where it takes it
		refusal error
	}{
		{name: "no table moving", starts: func(file string) string { return file + exempt }},
		{name: "ahead of the table", starts: wide.Replace},
		{name: "behind the table", tables: 1, starts: func(file string) string {
			return strings.Replace(file, "addresses: [", "addresses: [203.0.113.11/32, ", 1) + exempt
		}},
		{name: "back behind a refused table", tables: 1, refusal: errors.New("kernel: retable refused"), starts: wide.Replace},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				logged := warnLog(t)
				f := writeDaemon(t, leafCaps)
				file, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				write := func(text string) {
					t.Helper()
					if err := os.WriteFile(f.opts.configPath, []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				write(test.starts(string(file)))
				was := before(t)
				var parts daemonParts
				code := admitted(t, f, parts.stages(), &parts.bus, kernel.FallbackHolding)
				held := switchChains(t)
				if len(held) != 3 {
					t.Fatalf("the running daemon's kill switch holds the chains %q, want three", held)
				}
				var heal func() error
				fault := func() {
					var err error
					if heal, err = holdFilterSet(); err != nil {
						t.Error(err)
					}
				}
				tables := 0
				reconciler := client.ReconcilerOf(parts.routes.Load())
				hand := reconciler.Table
				reconciler.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
					if tables++; tables == test.tables {
						fault()
					}
					if test.refusal != nil {
						return nil, test.refusal
					}
					return hand(table, overlay, announced)
				}
				parts.node.Load().SetReconciler(reconciler)
				if test.tables == 0 {
					fault()
				}
				write(string(file))
				signalSelf(t, syscall.SIGHUP)
				if got := exited(t, code); got != 1 {
					t.Errorf("the daemon whose filter request went unread exited %d, want 1", got)
				}
				failed := slices.Collect(strings.Lines(logged.String()))
				failed = slices.DeleteFunc(failed, func(line string) bool {
					return !strings.Contains(line, `level=ERROR msg="daemon part failed, so the exit status is 1" part=client `)
				})
				if len(failed) != 1 || !strings.Contains(failed[0], "config: antispoof readback failed, node stopped: ") || test.refusal != nil && !strings.Contains(failed[0], test.refusal.Error()) {
					t.Errorf("the stop logged the node's failure as %q, want one line that names the unread request:\n%s", failed, logged.String())
				}
				if !strings.Contains(logged.String(), `level=WARN msg="kernel is leaving its kill switch after the mesh failed"`) {
					t.Errorf("the stop logged no warning of the kill switch it leaves:\n%s", logged.String())
				}
				if got := switchChains(t); !slices.Equal(got, held) {
					t.Errorf("the stop left the kill switch's chains %q, want %q kept", got, held)
				}
				if tables != test.tables || heal == nil {
					t.Fatalf("the reload handed the reconciler %d tables, want %d", tables, test.tables)
				}

				var faulted atomic.Pointer[events.Bus]
				logs := len(logged.String())
				if got := exited(t, runAsync(f, watched(&faulted))); got != 1 || recorded(&faulted, "daemon.started") != 0 {
					t.Errorf("a start while the fault stands exited %d after %d starts, want 1 and none", got, recorded(&faulted, "daemon.started"))
				}
				if text := logged.String()[logs:]; !strings.Contains(text, "level=ERROR") || !strings.Contains(text, "antispoof") {
					t.Errorf("the refused start logged no error that names the antispoof filter:\n%s", text)
				}
				if got := switchChains(t); !slices.Equal(got, held) {
					t.Errorf("the refused start left the kill switch's chains %q, want %q kept", got, held)
				}

				if err := heal(); err != nil {
					t.Fatal(err)
				}
				var again atomic.Pointer[events.Bus]
				code = admitted(t, f, watched(&again), &again, kernel.FallbackHolding)
				if got := switchChains(t); !slices.Equal(got, held) {
					t.Errorf("the next start runs the kill switch's chains %q, want %q taken over", got, held)
				}
				signalSelf(t, syscall.SIGTERM)
				if got := exited(t, code); got != 0 {
					t.Errorf("the next start exited %d after SIGTERM", got)
				}
				leftNothing(t, f, was)
			})
		})
	}
}

// unreadFilter is the running antispoof filter whose host reads back no request a reload makes of it, answered once held returns
type unreadFilter struct {
	*kernelexit.BorderFilter
	held func()
}

func (f unreadFilter) Apply(ctx context.Context, cfg egress.Border) error {
	f.held()
	return errors.Join(f.BorderFilter.Apply(ctx, cfg), errors.New("the host read nothing back"))
}

// saysUnread is whether logged holds the failure of a request unreadFilter answered. It looks for the two parts of it by
// themselves, since the filter's own error stands between them where its pass outlasts the request.
func saysUnread(logged string) bool {
	return strings.Contains(logged, "config: antispoof readback failed, node stopped: ") && strings.Contains(logged, "the host read nothing back")
}

// Behind a reload's table a filter request its host did not read back stops the node while it still serves the file before. The
// stop then treats the kill switch as the reconciler's table asks, which is the reload's first. From uplink to none that is its only
// one, and the stop keeps the chains its pass wrote and warns of them. From none to uplink the reload hands over two. The first still
// has the exit and the switch in force before it, and the second, which lets go of the switch, follows the filter's request. So the
// chains stay here as well, and the host's traffic stays held until a start. That the stop itself deletes chains a table does not ask
// for is held in internal/kernel, by TestFailedMeshsStopLeavesATableWhereTheSwitchIsAskedFor. The next start reads the reload's file
// and runs the switch as that asks, which from none to uplink takes the chains away, and its SIGTERM leaves nothing.
func TestDaemonStoppedBehindAReloadsTableTreatsTheKillSwitchAsThatTableAsks(t *testing.T) {
	const none, uplink = "none", "uplink"
	// added is an address of the reload alone, which its first table's pass puts on the tun
	const added = "203.0.113.11/32"
	onTUN := func() bool {
		tun, err := net.InterfaceByName(daemonTUN)
		if err != nil {
			return false
		}
		addresses, err := tun.Addrs()
		return err == nil && slices.ContainsFunc(addresses, func(address net.Addr) bool { return address.String() == added })
	}
	chains := map[string]int{none: 3, uplink: 0}
	states := map[string]kernel.FallbackState{none: kernel.FallbackHolding, uplink: ""}
	for _, test := range []struct{ serves, reloads string }{{none, uplink}, {uplink, none}} {
		t.Run(test.serves+" to "+test.reloads, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				logged := warnLog(t)
				f := writeDaemon(t, strings.Replace(leafCaps, none, test.serves, 1))
				file, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				was := before(t)
				var parts daemonParts
				code := admitted(t, f, parts.stages(), &parts.bus, states[test.serves])
				if got := switchChains(t); len(got) != chains[test.serves] {
					t.Fatalf("the daemon that serves fallback = %q runs the kill switch's chains %q, want %d", test.serves, got, chains[test.serves])
				}
				reached, passed := make(chan struct{}), make(chan struct{})
				reach := sync.OnceFunc(func() { close(reached) })
				answer := sync.OnceFunc(func() { close(passed) })
				defer answer()
				parts.node.Load().SetBorder(unreadFilter{BorderFilter: parts.border.Load(), held: func() { reach(); <-passed }})
				// exempt has the reload ask the filter, which a change of the fallback alone does not
				reload := strings.Replace(string(file), "fallback: "+test.serves, "fallback: "+test.reloads, 1) + exempt
				reload = strings.Replace(reload, "addresses: [", "addresses: ["+added+", ", 1)
				if err := os.WriteFile(f.opts.configPath, []byte(reload), 0o600); err != nil {
					t.Fatal(err)
				}
				signalSelf(t, syscall.SIGHUP)
				waitClosed(t, "the reload's request of the filter", reached)
				waitTill(t, "the pass of the reload's first table", func() bool { return onTUN() && len(switchChains(t)) == chains[none] })
				written := switchChains(t)
				answer()
				if got := exited(t, code); got != 1 {
					t.Errorf("the daemon whose filter request went unread exited %d, want 1", got)
				}
				if !saysUnread(logged.String()) {
					t.Errorf("the stop logged no unread request:\n%s", logged.String())
				}
				if mode := parts.routes.Load().Table().Mode(); mode == nil || !mode.Refuses() {
					t.Errorf("the reconciler ended on the table with cap.exit %+v, want the reload's first, which asks for the kill switch", mode)
				}
				if got := switchChains(t); !slices.Equal(got, written) {
					t.Errorf("the stop left the kill switch's chains %q, want %q kept", got, written)
				}
				if !strings.Contains(logged.String(), `level=WARN msg="kernel is leaving its kill switch after the mesh failed"`) {
					t.Errorf("the stop logged no warning of the kill switch it leaves:\n%s", logged.String())
				}

				var again atomic.Pointer[events.Bus]
				code = admitted(t, f, watched(&again), &again, states[test.reloads])
				if test.reloads == uplink {
					waitTill(t, "the next start's end of the kill switch", func() bool { return len(switchChains(t)) == 0 })
				} else if got := switchChains(t); !slices.Equal(got, written) {
					t.Errorf("the next start runs the kill switch's chains %q, want %q taken over", got, written)
				}
				signalSelf(t, syscall.SIGTERM)
				if got := exited(t, code); got != 0 {
					t.Errorf("the next start exited %d after SIGTERM", got)
				}
				leftNothing(t, f, was)
			})
		})
	}
}

// heldLog runs held behind the first write that holds line
type heldLog struct {
	*lockedLog
	line string
	held func()
}

func (l heldLog) Write(p []byte) (int, error) {
	n, err := l.lockedLog.Write(p)
	if l.line != "" && strings.Contains(string(p), l.line) {
		l.held()
	}
	return n, err
}

// heldRecord runs held ahead of each record of message, outside the lock of the handler that writes it
type heldRecord struct {
	slog.Handler
	message string
	held    func()
}

func (h heldRecord) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == h.message {
		h.held()
	}
	return h.Handler.Handle(ctx, record)
}

// A SIGTERM beside a filter request its host did not read back takes the kill switch as the stop somebody asked for, whichever
// of the two came first, until the daemon has begun to stop for the failure, behind which the switch stays. The exit status is
// 0 only where the signal came first.
func TestDaemonAskedToStopBesideAnUnreadFilterRequest(t *testing.T) {
	const (
		request = "with the request outstanding"
		running = "behind the failure, the client yet to return"
		stop    = "behind the stop for the failure"
	)
	for _, test := range []struct {
		held string
		exit int
		// stays says the switch outlives the daemon
		stays bool
	}{
		{held: request},
		{held: running, exit: 1},
		{held: stop, exit: 1, stays: true},
	} {
		t.Run(test.held, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				reached, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				hold := func() { once.Do(func() { close(reached); <-release }) }
				logged := heldLog{lockedLog: &lockedLog{}, held: hold}
				if test.held == stop {
					logged.line = "kernel is leaving its kill switch after the mesh failed"
				}
				defer slog.SetDefault(slog.Default())
				slog.SetDefault(slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
				f := writeDaemon(t, leafCaps)
				file, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				was := before(t)
				var parts daemonParts
				code := admitted(t, f, parts.stages(), &parts.bus, kernel.FallbackHolding)
				chains := switchChains(t)
				filter := unreadFilter{BorderFilter: parts.border.Load(), held: func() {}}
				if test.held == request {
					filter.held = hold
				}
				parts.node.Load().SetBorder(filter)
				if test.held == running {
					// the client returns once its reader of the network has, which waits here for the reconciler to take a change
					reconciler := client.ReconcilerOf(parts.routes.Load())
					reconciler.Network = func(kernel.NetworkChange) { hold() }
					parts.node.Load().SetReconciler(reconciler)
					persistentTUN(t, "other0")
					if err := netnstest.BringUp("other0"); err != nil {
						t.Fatal(err)
					}
					waitClosed(t, "a change of the network", reached)
				}
				if err := os.WriteFile(f.opts.configPath, append(file, exempt...), 0o600); err != nil {
					t.Fatal(err)
				}
				signalSelf(t, syscall.SIGHUP)
				if test.held == running {
					waitTill(t, "the failure", func() bool { return saysUnread(logged.String()) })
				} else {
					waitClosed(t, test.held, reached)
				}
				signalSelf(t, syscall.SIGTERM)
				if !test.stays {
					waitTill(t, "the signal's withdrawal of the kill switch", func() bool { return len(switchChains(t)) == 0 })
				}
				close(release)
				if got := exited(t, code); got != test.exit {
					t.Errorf("the daemon exited %d, want %d:\n%s", got, test.exit, logged.String())
				}
				if test.stays {
					if got := switchChains(t); len(got) != 3 || !slices.Equal(got, chains) {
						t.Errorf("the stop left the kill switch's chains %q, want %q kept", got, chains)
					}
					var again atomic.Pointer[events.Bus]
					code = admitted(t, f, watched(&again), &again, kernel.FallbackHolding)
					signalSelf(t, syscall.SIGTERM)
					if got := exited(t, code); got != 0 {
						t.Errorf("the next start exited %d after SIGTERM", got)
					}
				}
				leftNothing(t, f, was)
			})
		})
	}
}

// A down beside a failure of the mesh releases the kill switch or says it stands. One taken while a pass runs has the stop for
// the failure delete the switch, though the pass that owed it never ran. One behind that stop answers with an error that names
// the switch left. Its flag outlives both, and the next start deletes the switch ahead of the antispoof filter, which a fault
// still standing has it refuse, and otherwise comes up down.
func TestDaemonDownBesideAFailedMeshReleasesTheKillSwitchOrSaysItStands(t *testing.T) {
	for _, failure := range []string{"an unread filter request", "a lost tun"} {
		for _, when := range []string{"during a pass", "behind the stop"} {
			t.Run(failure+", "+when, func(t *testing.T) {
				ownNamespace(t, func(t *testing.T) {
					logged := warnLog(t)
					f := writeDaemon(t, leafCaps)
					was := before(t)
					var armed atomic.Bool
					var once sync.Once
					reached, release := make(chan struct{}), make(chan struct{})
					var parts daemonParts
					s := parts.stages()
					reconciler := s.kernel
					s.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
						sessions := rt.Sessions
						rt.Sessions = func() int {
							if armed.Load() {
								once.Do(func() { close(reached); <-release })
							}
							return sessions()
						}
						return reconciler(table, rt, src)
					}
					code := admitted(t, f, s, &parts.bus, kernel.FallbackHolding)
					chains := switchChains(t)
					heal := func() error { return nil }
					fail := func() {
						if failure == "a lost tun" {
							if err := netnstest.DelLink(daemonTUN); err != nil {
								t.Fatalf("delete the tun: %v", err)
							}
							return
						}
						file, err := os.ReadFile(f.opts.configPath)
						if err != nil {
							t.Fatal(err)
						}
						if heal, err = holdFilterSet(); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(f.opts.configPath, append(file, exempt...), 0o600); err != nil {
							t.Fatal(err)
						}
						signalSelf(t, syscall.SIGHUP)
					}
					if when == "during a pass" {
						armed.Store(true)
						parts.routes.Load().NetworkChanged(kernel.NetworkChange{})
						waitClosed(t, "a pass", reached)
						if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); status != http.StatusOK {
							t.Errorf("a down during a pass answered %d %q", status, answer)
						}
						fail()
						waitTill(t, "the stop for the failure", func() bool { return recorded(&parts.bus, "daemon.stopping") != 0 })
						close(release)
					} else {
						fail()
					}
					if got := exited(t, code); got != 1 {
						t.Errorf("the daemon whose mesh failed exited %d, want 1", got)
					}
					if when == "during a pass" {
						if got := switchChains(t); len(got) != 0 {
							t.Errorf("the stop left the kill switch's chains %q behind a down that answered success:\n%s", got, logged.String())
						}
					} else {
						for range 2 {
							if result, err := parts.node.Load().Down(context.Background()); err == nil || !strings.Contains(err.Error(), "stopping after a failure: its kill switch still stands, nftables table inet ranet3") {
								t.Errorf("a down behind the stop answered %+v and %v, want an error that names the switch left", result, err)
							}
						}
						if got := switchChains(t); !slices.Equal(got, chains) {
							t.Errorf("the stop left the kill switch's chains %q, want %q kept", got, chains)
						}
					}
					var again atomic.Pointer[events.Bus]
					if failure != "a lost tun" {
						if got := exited(t, runAsync(f, watched(&again))); got != 1 || recorded(&again, "daemon.started") != 0 {
							t.Errorf("a start while the fault stands exited %d after %d starts, want 1 and none", got, recorded(&again, "daemon.started"))
						}
						if got := switchChains(t); len(got) != 0 {
							t.Errorf("the refused start of a node taken down left the kill switch's chains %q", got)
						}
					}
					if err := heal(); err != nil {
						t.Fatal(err)
					}
					code = runAsync(f, watched(&again))
					waitTill(t, "the next start", func() bool { return recorded(&again, "daemon.started") != 0 })
					if downs := recorded(&again, "node.down"); downs != 1 {
						t.Errorf("the next start recorded %d downs, want the flag's", downs)
					}
					if got := switchChains(t); len(got) != 0 {
						t.Errorf("the next start of a node taken down runs the kill switch's chains %q", got)
					}
					signalSelf(t, syscall.SIGTERM)
					if got := exited(t, code); got != 0 {
						t.Errorf("the next start exited %d after SIGTERM", got)
					}
					leftNothing(t, f, was)
				})
			})
		}
	}
}

// An up without a key that a failure of the mesh overtakes during its start of the reconciler is refused, though that start
// waits for no pass. The down's flag stays, so the next start comes up down and runs no kill switch.
func TestUpOvertakenByAFailedMeshWithNoKey(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		warnLog(t)
		f := writeDaemon(t, leafCaps)
		was := before(t)
		var parts daemonParts
		code := admitted(t, f, parts.stages(), &parts.bus, kernel.FallbackHolding)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); status != http.StatusOK {
			t.Fatalf("down answered %d %q", status, answer)
		}
		waitTill(t, "the down's withdrawal", func() bool { return len(switchChains(t)) == 0 })
		reached, release := make(chan struct{}), make(chan struct{})
		reconciler := client.ReconcilerOf(parts.routes.Load())
		enable := reconciler.Enable
		reconciler.Enable = func(ctx context.Context, on bool) error {
			if on {
				close(reached)
				<-release
			}
			return enable(ctx, on)
		}
		node := parts.node.Load()
		node.SetReconciler(reconciler)
		replied := make(chan error, 1)
		go func() {
			_, err := node.Up(context.Background())
			replied <- err
		}()
		waitClosed(t, "the up's start of the reconciler", reached)
		if err := netnstest.DelLink(daemonTUN); err != nil {
			t.Fatal(err)
		}
		waitTill(t, "the stop for the failure behind the up", func() bool {
			return slices.ContainsFunc(goroutines(), func(g string) bool {
				status, _, _ := strings.Cut(g, "\n")
				return strings.Contains(status, "[sync.Mutex.Lock") && strings.Contains(g, stackName((*client.Client).BeginStop))
			})
		})
		close(release)
		if err := <-replied; err == nil || !strings.Contains(err.Error(), "this node is stopping, so it cannot go up") {
			t.Errorf("the up the failure overtook answered %v, want the refusal of a node that is stopping", err)
		}
		if got := exited(t, code); got != 1 {
			t.Errorf("the daemon whose mesh failed exited %d, want 1", got)
		}
		if _, err := os.Stat(filepath.Join(f.opts.stateDir, "down")); err != nil {
			t.Errorf("the up the failure overtook did not keep the down's flag: %v", err)
		}
		var again atomic.Pointer[events.Bus]
		code = runAsync(f, watched(&again))
		waitTill(t, "the next start", func() bool { return recorded(&again, "daemon.started") != 0 })
		if downs, chains := recorded(&again, "node.down"), switchChains(t); downs != 1 || len(chains) != 0 {
			t.Errorf("the next start recorded %d downs and runs the kill switch's chains %q, want the flag's down and none", downs, chains)
		}
		signalSelf(t, syscall.SIGTERM)
		if got := exited(t, code); got != 0 {
			t.Errorf("the next start exited %d after SIGTERM", got)
		}
		leftNothing(t, f, was)
	})
}

// A pending reload that resumes and stops the node on its last filter request has its end recorded, and the stop announced,
// before the daemon exits. The reconciler, the exit and the antispoof filter wait for neither.
func TestDaemonExitsBehindTheEndOfThePendingReloadThatStoppedIt(t *testing.T) {
	const refused = "reload that outlasted its wait for the reconciler is refused"
	ownNamespace(t, func(t *testing.T) {
		logged := &lockedLog{}
		reached, resume := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(heldRecord{Handler: slog.NewTextHandler(logged, nil), message: refused, held: func() { close(reached); <-resume }}))
		f := writeDaemon(t, exitCaps)
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		was := before(t)
		var parts daemonParts
		code := runAsync(f, parts.stages())
		waitTill(t, "the start", func() bool { return recorded(&parts.bus, "daemon.started") != 0 })
		node := parts.node.Load()
		answer := make(chan error, 1)
		reconciler := client.ReconcilerOf(parts.routes.Load())
		hand := reconciler.Table
		reconciler.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
			if _, err := hand(table, overlay, announced); err != nil {
				return nil, err
			}
			// the reconciler owes a table without a sourced key no answer, so this one is the test's
			return answer, nil
		}
		node.SetReconciler(reconciler)
		// an exit's node takes no reload that moves its mesh addresses, so the sweep moves cap.table
		moved := strings.Replace(string(file), "addresses: [", "reconcile: 45s\n    addresses: [", 1) + exempt
		if err := os.WriteFile(f.opts.configPath, []byte(moved), 0o600); err != nil {
			t.Fatal(err)
		}
		signalSelf(t, syscall.SIGHUP)
		reloads := func() []control.Event {
			return parts.bus.Load().Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
		}
		waitWithin(t, "the reload's first event", 2*control.PassWait, func() bool { return len(reloads()) != 0 })
		if first := reloads()[0]; first.Attrs["state"] != control.ReloadPending {
			t.Fatalf("the reload was recorded as %v, want it pending:\n%s", first.Attrs, logged.String())
		}
		node.SetBorder(unreadFilter{BorderFilter: parts.border.Load(), held: func() {}})
		answer <- nil
		waitClosed(t, "the reload's end", reached)
		waitTill(t, "the withdrawals while the reload's end is held", func() bool {
			return !slices.ContainsFunc([]string{"kernel reconciler withdrawn", "egress translator withdrawn", "antispoof filter is leaving its chains after the mesh failed"},
				func(line string) bool { return !strings.Contains(logged.String(), line) })
		})
		waitTill(t, "the daemon to return or to wait for the reload's end", func() bool { return len(code) != 0 || waitsIn((*daemon).run) })
		if len(code) != 0 {
			t.Error("the daemon returned while the end of the reload that stopped it was held")
		}
		release()
		if got := exited(t, code); got != 1 {
			t.Errorf("the daemon that stopped itself exited %d, want 1", got)
		}
		if ends, stops := len(reloads()), recorded(&parts.bus, "daemon.stopping"); ends != 2 || stops != 1 || !strings.Contains(logged.String(), refused) {
			t.Errorf("the daemon returned with %d of the reload's 2 events and %d stops recorded:\n%s", ends, stops, logged.String())
		}
		if reload := node.Status().Reload; reload == nil || reload.State != control.ReloadRefused || !strings.Contains(reload.Error, "the host read nothing back") {
			t.Errorf("the status shows the reload as %+v, want it refused for the unread request", reload)
		}
		var again atomic.Pointer[events.Bus]
		code = runAsync(f, watched(&again))
		waitTill(t, "the next start", func() bool { return recorded(&again, "daemon.started") != 0 })
		signalSelf(t, syscall.SIGTERM)
		if got := exited(t, code); got != 0 {
			t.Errorf("the next start exited %d after SIGTERM", got)
		}
		leftNothing(t, f, was)
	})
}

// waitsIn reports whether a goroutine waits for a channel in the function fn itself, not in what fn calls
func waitsIn(fn any) bool {
	return slices.ContainsFunc(goroutines(), func(g string) bool {
		status, frames, _ := strings.Cut(g, "\n")
		return strings.Contains(status, " [chan receive") && strings.HasPrefix(frames, stackName(fn)+"(")
	})
}

// waitClosed waits for reached to close, failing t after daemonSettle
func waitClosed(t *testing.T, what string, reached <-chan struct{}) {
	t.Helper()
	select {
	case <-reached:
	case <-time.After(daemonSettle):
		t.Fatalf("%s did not come within %s", what, daemonSettle)
	}
}

// A node with an exit over a tun made before its start, left persistent with its maker's descriptor closed as
// systemd-networkd leaves the device a netdev of kind tun makes, exits 0 on SIGTERM, and the device outlives its mesh.
// The exit leaves its stopped rules over it, the table holding nothing else, and warns why, and the rest of the daemon
// leaves nothing: once the table and the device are deleted, as whoever retires the device deletes them, no listener,
// socket, file, goroutine, route or rule of the start is left.
func TestDaemonShutdownOverATunMadeBeforeIt(t *testing.T) {
	claimNamespace(t)
	persistentTUN(t, daemonTUN)
	var logged lockedLog
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	f := writeDaemon(t, exitCaps)
	// opened before the count of open files the start is held to
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table); err == nil && len(chains) != 0 {
			_ = nft.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)})
		}
		_ = nft.Close()
	})
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
	if _, err := net.InterfaceByName(daemonTUN); err != nil {
		t.Fatalf("the tun made before the start is gone after the stop: %v", err)
	}
	// The form below is the one place this test says what a shutdown leaves over a tun that outlives the mesh. The
	// table holds the exit's chains, its sets of flows and of untranslated sources and its timeouts and nothing of the
	// antispoof filter's. Among its
	// rules are the hold in place of the limit and each family's labelled drop, and none of them is a limit of the
	// running pass. The log holds the warning that names why.
	left := tableContents{
		chains:  []string{kernelexit.LimitChain, "forward6", kernelexit.ChainName},
		sets:    []string{"flows4", "untranslated4"},
		objects: []string{"icmp4", "tcp4", "udp4"},
	}
	stopped := []string{
		kernelexit.LimitChain + ": out via " + daemonTUN + " ipv4 dropped while stopped",
		kernelexit.LimitChain + ": translated via " + daemonTUN + " ipv4 leaving by another link dropped while stopped",
		"forward6: translated via " + daemonTUN + " ipv6 leaving by another link dropped while stopped",
	}
	line := `level=WARN msg="egress left its stopped rules at shutdown" why="the mesh device ` + daemonTUN + ` outlives the mesh"`
	held := readTable(t, nft)
	if !slices.Equal(held.chains, left.chains) || !slices.Equal(held.sets, left.sets) || !slices.Equal(held.objects, left.objects) {
		t.Errorf("the shutdown left the chains %q, the sets %q and the objects %q in the table %s, want %q, %q and %q",
			held.chains, held.sets, held.objects, nftables.Table, left.chains, left.sets, left.objects)
	}
	for _, rule := range stopped {
		if !slices.Contains(held.rules, rule) {
			t.Errorf("the shutdown left the rules %q, want %q among them", held.rules, rule)
		}
	}
	if i := slices.IndexFunc(held.rules, func(rule string) bool { return strings.Contains(rule, " limit ") }); i >= 0 {
		t.Errorf("the shutdown left the running pass's limit %q among the rules %q", held.rules[i], held.rules)
	}
	if !strings.Contains(logged.String(), line) {
		t.Errorf("the shutdown logged no line %s:\n%s", line, logged.String())
	}
	if len(held.chains) != 0 {
		if err := nft.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
			t.Fatalf("delete the table the shutdown left: %v", err)
		}
	}
	if err := netnstest.DelLink(daemonTUN); err != nil {
		t.Fatalf("delete the tun: %v", err)
	}
	leftNothing(t, f, was)
}

// persistentTUN makes the tun name as systemd-networkd makes a netdev of kind tun with MultiQueue and VNetHeader, the
// flags the mesh attaches with, persistent, and closes its descriptor, so the device stays with no queue until the
// test deletes it, which a cleanup does where the test has not
func persistentTUN(t *testing.T, name string) {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_MULTI_QUEUE)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("make the tun %s: %v", name, err)
	}
	t.Cleanup(func() { _ = netnstest.DelLink(name) })
	if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		t.Fatalf("make the tun %s persistent: %v", name, err)
	}
}

// tableContents holds, of the inet table named nftables.Table, the name of each chain, named set and object, each
// sorted, and each rule as its chain and its comment, in the order of its chain
type tableContents struct {
	chains, sets, objects, rules []string
}

// readTable reads what the table holds through nft, none where the table is not there
func readTable(t *testing.T, nft *nftables.Conn) tableContents {
	t.Helper()
	var out tableContents
	if held, err := nftables.Tables(nft, nftables.Table); err != nil {
		t.Fatal(err)
	} else if _, there := held[unix.NFPROTO_INET]; !there {
		return out
	}
	chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	out.chains = slices.Sorted(slices.Values(chains))
	sets, err := nft.Dump(nftables.Command(unix.NFT_MSG_GETSET), netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_TABLE, nftables.Table))
	if err != nil {
		t.Fatalf("dump the sets of the table %s: %v", nftables.Table, err)
	}
	for _, reply := range sets {
		if set := nftables.DecodeSet(reply); set.Table == nftables.Table && set.Flags&unix.NFT_SET_ANONYMOUS == 0 {
			out.sets = append(out.sets, set.Name)
		}
	}
	slices.Sort(out.sets)
	objects, err := nft.Dump(nftables.Command(unix.NFT_MSG_GETOBJ), netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_OBJ_TABLE, nftables.Table))
	if err != nil {
		t.Fatalf("dump the objects of the table %s: %v", nftables.Table, err)
	}
	for _, reply := range objects {
		var table, name string
		for kind, value := range reply.Attributes(nftables.SizeofNfgenmsg) {
			switch kind {
			case unix.NFTA_OBJ_TABLE:
				table = unix.ByteSliceToString(value)
			case unix.NFTA_OBJ_NAME:
				name = unix.ByteSliceToString(value)
			}
		}
		if table == nftables.Table {
			out.objects = append(out.objects, name)
		}
	}
	slices.Sort(out.objects)
	rules, err := nftables.TableRules(nft, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		out.rules = append(out.rules, rule.Chain+": "+rule.Spec)
	}
	return out
}

// A reload while the node is down leaves the chains of its stopped exit, the translation's chain kept beside the stop's
// drops, as the stop wrote them: the node takes a file whose cap.egress is unchanged and refuses one that changes it as a
// restart's to apply, and for neither does the exit write or read anything but stopped
func TestDaemonReloadWhileDownLeavesTheStoppedExitsChains(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, exitCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	nft, closeNft := dialTable(t)
	held := func() []string {
		t.Helper()
		rules, err := nftables.TableRules(nft, unix.NFPROTO_INET, nftables.Table)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, rule := range rules {
			lines = append(lines, rule.Chain+": "+rule.Spec)
		}
		return lines
	}
	const stopped = "the translator is stopped"
	if answered, body := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); answered != http.StatusOK {
		t.Fatalf("down answered %d %q", answered, body)
	}
	var status control.EgressStatus
	waitTill(t, "the stop", func() bool {
		status = daemonEgressStatus(t, f)
		return status.Unready == stopped
	})
	// the stopped layout drops more running rules than it adds in this fixture
	installed := fmt.Sprint(status.Installed)
	waitTill(t, "the recorded stop", func() bool {
		passes := bus.Load().Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0)
		return slices.ContainsFunc(passes, func(pass control.Event) bool {
			return pass.Attrs["installed"] == installed && pass.Attrs["err"] == ""
		})
	})
	lines, passes := held(), recorded(&bus, "egress.pass")
	for _, line := range []string{
		kernelexit.ChainName + ": out via " + daemonTUN + " ipv4 masquerade",
		kernelexit.LimitChain + ": out via " + daemonTUN + " ipv4 dropped while stopped",
		kernelexit.LimitChain + ": translated via " + daemonTUN + " ipv4 leaving by another link dropped while stopped",
	} {
		if !slices.Contains(lines, line) {
			t.Errorf("the stopped exit's table holds %q, want %q among them", lines, line)
		}
	}
	file, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(file), "198.51.100.0/24", "198.51.100.0/25", 1)
	for _, reload := range []struct {
		what, file string
		answered   int
		answer     string
	}{
		{"the same file", string(file), http.StatusOK, ""},
		{"a file changing cap.egress", changed, http.StatusBadRequest, "cap.egress changed, restart to apply"},
	} {
		if err := os.WriteFile(f.opts.configPath, []byte(reload.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if answered, body := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); answered != reload.answered || !strings.Contains(body, reload.answer) {
			t.Errorf("a reload of %s while down answered %d %q, want %d holding %q", reload.what, answered, body, reload.answered, reload.answer)
		}
		// past any pass a wake would run
		time.Sleep(daemonQuiet)
		if got, wrote, why := held(), recorded(&bus, "egress.pass")-passes, unready(t, f); !slices.Equal(got, lines) || wrote != 0 || why != stopped {
			t.Errorf("after a reload of %s while down the table holds %q after %d writes of the exit, which reads %q, want %q after none and %q",
				reload.what, got, wrote, why, lines, stopped)
		}
	}
	// the test's own socket is no file of the start's
	closeNft()
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the daemon exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}
