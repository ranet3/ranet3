// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

const (
	// instanceDaemon names, in the environment of the process startInstance starts, the daemon's node file, control socket,
	// state directory and antispoof filter, each on a line of its own
	instanceDaemon = "RANET3_TEST_INSTANCE_DAEMON"
	// noFilter runs an instance without an antispoof filter and refusedFilter refuses its start at one. An instance of neither
	// builds the filter its file asks for.
	noFilter, refusedFilter = "none", "refused"

	// ownerCaps is a node that asks for the kill switch and announces a prefix outside the overlay, which 5445 is for
	ownerCaps = leafCaps + "  route:\n    announce: [198.51.100.0/24]\n"
	// uplinkCaps is a node that takes an exit without the kill switch, and asks for the switch once its fallback is none, which a file
	// without a default does not
	uplinkCaps = "\n  exit:\n    default: auto\n    fallback: uplink\n"

	// secondTUN and secondPort are the tun and the port of a second daemon beside the one of daemonTUN and daemonPort
	secondTUN  = "start1"
	secondPort = 20011
	// ownedElsewhere stands in the one line a daemon logs of a kill switch it leaves to the instance that owns it
	ownedElsewhere = "another instance owns the kill switch"

	// uplinkLink is the host's link to the far end and farLink its other end there
	uplinkLink, farLink = "uplink0", "far0"
	// sendEvery is the time between two datagrams of one sender, so each sends about 250 in daemonQuiet
	sendEvery = 2 * time.Millisecond
	// arrivals is how many datagrams of a sender show that what it sends arrives
	arrivals = 10
)

var (
	// uplinkAddress is the host's on its uplink, gatewayAddress the far end's there, and farAddress the far end's behind that
	// gateway, which the host's default route alone reaches. uplinkAddress6 and gatewayAddress6 are the same two in IPv6, where the
	// host has no default route.
	uplinkAddress   = netip.MustParsePrefix("192.0.2.1/25")
	uplinkAddress6  = netip.MustParsePrefix("2001:db8:1::1/64")
	gatewayAddress  = netip.MustParsePrefix("192.0.2.2/25")
	gatewayAddress6 = netip.MustParsePrefix("2001:db8:1::2/64")
	farAddress      = netip.MustParsePrefix("192.0.2.129/32")
)

// TestInstanceDaemon is the daemon of the process startInstance starts, and skips in any other
func TestInstanceDaemon(t *testing.T) {
	value, asked := os.LookupEnv(instanceDaemon)
	if !asked {
		t.Skip("only a test that runs a daemon in a process of its own starts this one")
	}
	lines := strings.Split(value, "\n")
	if len(lines) != 4 {
		t.Fatalf("%s is %q, want four lines", instanceDaemon, value)
	}
	s := production
	switch lines[3] {
	case "":
	case noFilter:
		s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) { return nil, nil }
	case refusedFilter:
		s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
			return nil, errors.New("refused at the antispoof filter for the test")
		}
	default:
		t.Fatalf("%s names the antispoof filter %q", instanceDaemon, lines[3])
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	os.Exit(startDaemon(options{configPath: lines[0], controlPath: lines[1], stateDir: lines[2], level: slog.LevelInfo}, s))
}

// instance is a daemon in a process of its own, in the test's network namespace
type instance struct {
	name   string
	files  *daemonFiles
	socket *control.Client
	child  *exec.Cmd
	said   *lockedLog
	// ended is closed once the process has ended and all it logged is in said
	ended chan struct{}
}

// startInstance starts a daemon on f with the antispoof filter filter names, and kills it with the test
func startInstance(t *testing.T, name string, f *daemonFiles, filter string) *instance {
	t.Helper()
	// the death signal follows the thread that starts the process, which this goroutine keeps until the test ends
	runtime.LockOSThread()
	i := &instance{name: name, files: f, socket: control.Dial(f.opts.controlPath), said: &lockedLog{}, ended: make(chan struct{})}
	i.child = exec.Command("/proc/self/exe", "-test.run=^TestInstanceDaemon$", "-test.count=1")
	i.child.Args[0] = os.Args[0]
	i.child.Env = append(os.Environ(), instanceDaemon+"="+strings.Join([]string{f.opts.configPath, f.opts.controlPath, f.opts.stateDir, filter}, "\n"))
	i.child.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	i.child.Stdout, i.child.Stderr = i.said, i.said
	if err := i.child.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	go func() {
		_ = i.child.Wait()
		close(i.ended)
	}()
	t.Cleanup(func() {
		_ = i.child.Process.Kill()
		<-i.ended
		if t.Failed() {
			t.Logf("%s logged:\n%s", name, i.said)
		}
	})
	return i
}

// over is whether the instance has ended
func (i *instance) over() bool {
	select {
	case <-i.ended:
		return true
	default:
		return false
	}
}

// runs waits for the instance to answer its control socket or to end, and is whether it answers. One whose file asks for the
// kill switch answers only past its first pass.
func (i *instance) runs(t *testing.T) bool {
	t.Helper()
	answers := false
	waitTill(t, "the start or the end of "+i.name, func() bool {
		if i.over() {
			return true
		}
		_, err := i.socket.Status()
		answers = err == nil
		return answers
	})
	return answers
}

// passes waits until the instance has reported n passes of its reconciler
func (i *instance) passes(t *testing.T, n int) {
	t.Helper()
	seen := map[int64]bool{}
	waitTill(t, fmt.Sprintf("pass %d of %s", n, i.name), func() bool {
		if status, err := i.socket.Status(); err == nil && !status.Kernel.PassAt.IsZero() {
			seen[status.Kernel.PassAt.UnixNano()] = true
		}
		return len(seen) >= n
	})
}

func (i *instance) signal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := i.child.Process.Signal(sig); err != nil {
		t.Fatalf("send %s %s: %v", i.name, sig, err)
	}
}

// hold stops every thread of the instance where it is, so it lives, keeps open what it holds and repairs nothing
func (i *instance) hold(t *testing.T) {
	t.Helper()
	i.signal(t, syscall.SIGSTOP)
	waitTill(t, "the hold of "+i.name, func() bool {
		threads, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/stat", i.child.Process.Pid))
		return err == nil && len(threads) != 0 && !slices.ContainsFunc(threads, func(path string) bool {
			stat, err := os.ReadFile(path)
			// the state follows the command name, which may hold spaces and parentheses
			return err != nil || !bytes.HasPrefix(stat[bytes.LastIndexByte(stat, ')')+1:], []byte(" T "))
		})
	})
}

// status waits for the instance's end and answers its exit status
func (i *instance) status(t *testing.T) int {
	t.Helper()
	waitTill(t, "the end of "+i.name, i.over)
	return i.child.ProcessState.ExitCode()
}

// end has the instance go on where it was held, stops it on SIGTERM and answers its exit status
func (i *instance) end(t *testing.T) int {
	t.Helper()
	i.signal(t, syscall.SIGCONT)
	i.signal(t, syscall.SIGTERM)
	return i.status(t)
}

// loads fails t unless the loader takes f's node file
func loads(t *testing.T, f *daemonFiles) {
	t.Helper()
	if _, err := config.Load(f.opts.configPath); err != nil {
		t.Fatalf("precondition: the node file is refused: %v", err)
	}
}

// secondFiles is the files of a second daemon on the host, a node of caps with each old of pairs in its node file replaced by
// the new after it. Its tun, port and addresses are its own, as are the control socket and the state directory.
func secondFiles(t *testing.T, caps string, pairs ...string) *daemonFiles {
	t.Helper()
	netnstest.OutsideAutomaticRange(t, secondPort)
	f := writeDaemon(t, caps)
	f.document.Nodes[0].Endpoints[0].Port = secondPort
	signDaemonTrust(t, filepath.Join(filepath.Dir(f.opts.configPath), "trust.cose"), f.signer, f.document)
	rewrite(t, f.opts.configPath, append([]string{
		fmt.Sprintf("port: %d", daemonPort), fmt.Sprintf("port: %d", secondPort),
		"tun: " + daemonTUN, "tun: " + secondTUN,
		"203.0.113.10/32", "203.0.113.11/32",
		"3fff:a::10/128", "3fff:a::11/128",
	}, pairs...)...)
	loads(t, f)
	return f
}

// withoutTable takes cap out of f's node file, and cap.table and cap.exit with it
func withoutTable(t *testing.T, f *daemonFiles) {
	t.Helper()
	body, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	node, _, found := strings.Cut(string(body), "cap:\n")
	if !found {
		t.Fatalf("precondition: the node file holds no cap:\n%s", body)
	}
	if err := os.WriteFile(f.opts.configPath, []byte(node), 0o600); err != nil {
		t.Fatal(err)
	}
	loads(t, f)
}

// takeDown leaves in f's state directory the flag of a node taken down
func takeDown(t *testing.T, f *daemonFiles) {
	t.Helper()
	if err := os.MkdirAll(f.opts.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.opts.stateDir, "down"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// sender sends numbered datagrams from the host to a socket of its own at the far end, which keeps each number that arrives
type sender struct {
	name        string
	here, there net.PacketConn
	// sent is the number of the last datagram begun, and returned that of the last whose send has returned
	sent, returned atomic.Uint64
	// marks counts the datagrams numbered 0, which drained alone sends
	marks   atomic.Int64
	mu      sync.Mutex
	arrived []uint64
}

func (s *sender) send(done <-chan struct{}) {
	tick := time.NewTicker(sendEvery)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		number := s.sent.Add(1)
		// the kernel answers an error for a datagram the switch holds, and the next goes out all the same
		_, _ = s.here.WriteTo(binary.BigEndian.AppendUint64(nil, number), s.there.LocalAddr())
		s.returned.Store(number)
	}
}

func (s *sender) receive() {
	number := make([]byte, 8)
	for {
		if _, _, err := s.there.ReadFrom(number); err != nil {
			return
		}
		arrived := binary.BigEndian.Uint64(number)
		if arrived == 0 {
			s.marks.Add(1)
			continue
		}
		s.mu.Lock()
		s.arrived = append(s.arrived, arrived)
		s.mu.Unlock()
	}
}

// drained waits until the far end has read every datagram that reached the sender's socket there before the call. The mark comes
// from that socket itself, so the kill switch does not hold it.
func (s *sender) drained(t *testing.T) {
	t.Helper()
	marks := s.marks.Load()
	if _, err := s.there.WriteTo(make([]byte, 8), s.there.LocalAddr()); err != nil {
		t.Fatalf("precondition: mark the far end's socket: %v", err)
	}
	waitTill(t, "the far end's read of what the "+s.name+" sender sent", func() bool { return s.marks.Load() != marks })
}

// from counts the datagrams numbered first or later that arrived
func (s *sender) from(first uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, number := range s.arrived {
		if number >= first {
			count++
		}
	}
	return count
}

// farEnd is a host in a network namespace of its own behind the uplink's gateway, and the two senders whose datagrams it counts.
// One is bound to the uplink's address, which rule 5405 sends past 5450, so the kill switch's chains alone hold it. The other is
// bound to no address and meets 5450 as well. So the first shows lost chains while the rules stand, and the second the loss of both.
type farEnd struct {
	there   *netnstest.Thread
	senders [2]*sender
}

// newFarEnd joins the test's network namespace to a far end by an uplink with the host's default route and starts the senders.
// It fails t unless what both send arrives, as it has to with no kill switch.
func newFarEnd(t *testing.T) *farEnd {
	t.Helper()
	there := netnstest.StartThread(t)
	here, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	if err := here.AddVeth(uplinkLink, farLink, 0, there.Path); err != nil {
		t.Fatalf("precondition: make the uplink: %v", err)
	}
	if err := here.AddAddresses(uplinkLink, uplinkAddress, uplinkAddress6); err != nil {
		t.Fatalf("precondition: address the uplink: %v", err)
	}
	e := &farEnd{there: there, senders: [2]*sender{{name: "bound"}, {name: "unbound"}}}
	if err := there.Do(func() error {
		conn, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.AddAddresses(farLink, gatewayAddress, gatewayAddress6, farAddress); err != nil {
			return err
		}
		for _, s := range e.senders {
			if s.there, err = net.ListenPacket("udp4", netip.AddrPortFrom(farAddress.Addr(), 0).String()); err != nil {
				return err
			}
			t.Cleanup(func() { _ = s.there.Close() })
		}
		return nil
	}); err != nil {
		t.Fatalf("precondition: set up the far end: %v", err)
	}
	link, err := net.InterfaceByName(uplinkLink)
	if err != nil {
		t.Fatal(err)
	}
	if err := here.RouteVia(link.Index, netip.PrefixFrom(netip.IPv4Unspecified(), 0), gatewayAddress.Addr()); err != nil {
		t.Fatalf("precondition: route the host's default by the far end: %v", err)
	}
	done := make(chan struct{})
	for n, address := range []netip.Addr{uplinkAddress.Addr(), netip.IPv4Unspecified()} {
		s := e.senders[n]
		if s.here, err = net.ListenPacket("udp4", netip.AddrPortFrom(address, 0).String()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.here.Close() })
		go s.receive()
		go s.send(done)
	}
	t.Cleanup(func() { close(done) })
	if silent := e.silent(); len(silent) != 0 {
		t.Fatalf("precondition: with no kill switch nothing arrives of the senders %q", silent)
	}
	return e
}

// next is the number of each sender's next datagram
func (e *farEnd) next() (first [2]uint64) {
	for n, s := range e.senders {
		first[n] = s.sent.Load() + 1
	}
	return first
}

// silent waits up to daemonSettle for datagrams both senders send from now on to arrive, and names each sender whose do not
func (e *farEnd) silent() []string {
	first := e.next()
	for deadline := time.Now().Add(daemonSettle); ; time.Sleep(10 * time.Millisecond) {
		var names []string
		for n, s := range e.senders {
			if s.from(first[n]) < arrivals {
				names = append(names, s.name)
			}
		}
		if len(names) == 0 || time.Now().After(deadline) {
			return names
		}
	}
}

// leaks has both senders go on for daemonQuiet, and each until a send begun in that time or behind it has returned, whose silence
// alone shows anything. Once the far end has read what reached it, it answers a line for each sender of which a datagram numbered
// first or later arrived.
func (e *farEnd) leaks(t *testing.T, first [2]uint64) []string {
	t.Helper()
	was := e.next()
	time.Sleep(daemonQuiet)
	now := e.next()
	var lines []string
	for n, s := range e.senders {
		last := max(was[n], now[n]-1)
		waitTill(t, "the end of a send of the "+s.name+" sender", func() bool { return s.returned.Load() >= last })
		s.drained(t)
		if got := s.from(first[n]); got != 0 {
			lines = append(lines, fmt.Sprintf("%d of the %d datagrams the %s sender sent past the kill switch's first pass arrived, want none", got, last+1-first[n], s.name))
		}
	}
	return lines
}

// reachesLAN fails t unless the host opens a connection to the gateway on its LAN in both families
func (e *farEnd) reachesLAN(t *testing.T, when string) {
	t.Helper()
	for _, gateway := range []netip.Prefix{gatewayAddress, gatewayAddress6} {
		var lan net.Listener
		if err := e.there.Do(func() (err error) {
			lan, err = net.Listen("tcp", netip.AddrPortFrom(gateway.Addr(), 0).String())
			return err
		}); err != nil {
			t.Fatalf("precondition: listen at the gateway: %v", err)
		}
		if conn, err := net.DialTimeout("tcp", lan.Addr().String(), daemonSettle); err != nil {
			t.Errorf("%s the host does not reach its LAN: %v", when, err)
		} else {
			_ = conn.Close()
		}
		_ = lan.Close()
	}
}

// reaches is reachesLAN, and fails t too unless the far end opens a connection from beyond that LAN to the host's service at port,
// whose answer takes the host's default route
func (e *farEnd) reaches(t *testing.T, when string, port uint16) {
	t.Helper()
	e.reachesLAN(t, when)
	if err := e.there.Do(func() error {
		dialer := net.Dialer{Timeout: daemonSettle, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(farAddress.Addr(), 0))}
		conn, err := dialer.Dial("tcp4", netip.AddrPortFrom(uplinkAddress.Addr(), port).String())
		if err != nil {
			return err
		}
		return conn.Close()
	}); err != nil {
		t.Errorf("%s the host's service at %d does not answer beyond the LAN: %v", when, port, err)
	}
}

// heldSwitch is the kill switch of an owner in a process of its own, as read found it
type heldSwitch struct {
	owner *instance
	end   *farEnd
	// first is the number of each sender's first datagram past the owner's first pass
	first [2]uint64
	// chains are the switch's with their handles, rules every policy rule, and table the whole table as listed gives it
	chains []string
	rules  []kernel.DumpedRule
	table  string
}

// startOwner starts a far end and then a daemon on caps, which ask for the kill switch, and waits past its first pass
func startOwner(t *testing.T, caps string) *heldSwitch {
	t.Helper()
	s := &heldSwitch{end: newFarEnd(t)}
	s.owner = startInstance(t, "the owner", writeDaemon(t, caps), "")
	if !s.owner.runs(t) {
		t.Fatal("precondition: the owner ended before it ran")
	}
	s.first = s.end.next()
	return s
}

// heldOwner is the switch of an owner that lives and is held, so a chain or a rule another process takes stays gone and what
// the host sends shows it
func heldOwner(t *testing.T) *heldSwitch {
	t.Helper()
	s := startOwner(t, ownerCaps)
	s.owner.hold(t)
	s.read(t)
	return s
}

// read keeps the switch as it stands now, and fails t unless it is whole and closed since the owner's first pass
func (s *heldSwitch) read(t *testing.T) {
	t.Helper()
	s.chains, s.rules, s.table = standingChains(t), dumpRules(t), listed()
	if len(s.chains) != len(switchNames) || len(switchRules(s.rules)) != 3 {
		t.Fatalf("precondition: the kill switch stands with the chains %q and the rules %+v, want three chains, 5445 in IPv4 and 5450 in both families",
			s.chains, switchRules(s.rules))
	}
	if leaks := s.end.leaks(t, s.first); len(leaks) != 0 {
		t.Fatalf("precondition: the kill switch is open: %q", leaks)
	}
}

// standingChains is switchChains, and none where the table is gone
func standingChains(t *testing.T) []string {
	t.Helper()
	if len(chainsHeld(t, switchNames...)) == 0 {
		return nil
	}
	return switchChains(t)
}

// listed is the table's listing with every handle and without the counts, empty where there is no table
func listed() string {
	listing, err := exec.Command("nft", "-a", "list", "table", "inet", nftables.Table).Output()
	if err != nil {
		return ""
	}
	return string(counted.ReplaceAll(listing, []byte("counted")))
}

// ownerRules is those of rules that carry the owner's protocol
func ownerRules(rules []kernel.DumpedRule) []kernel.DumpedRule {
	return slices.DeleteFunc(slices.Clone(rules), func(rule kernel.DumpedRule) bool { return rule.Protocol != kernel.DefaultProtocol })
}

// switchRules is those of ownerRules that belong to the kill switch
func switchRules(rules []kernel.DumpedRule) []kernel.DumpedRule {
	return slices.DeleteFunc(ownerRules(rules), func(rule kernel.DumpedRule) bool { return rule.Priority != 5445 && rule.Priority != 5450 })
}

// deletedNone fails t unless each of the rules before stands. A stop that leaves them all adds the down set behind them.
func deletedNone(t *testing.T, when string, before []kernel.DumpedRule) {
	t.Helper()
	after := dumpRules(t)
	if gone := slices.DeleteFunc(slices.Clone(before), func(rule kernel.DumpedRule) bool { return slices.Contains(after, rule) }); len(gone) != 0 {
		t.Errorf("%s the rules %+v are gone, want each to stand", when, gone)
	}
}

// keeps fails t unless the kill switch stands as read found it and is closed since the owner's first pass: the chains with their
// handles and the rules at 5445 and 5450, or every rule of the owner's protocol where every
func (s *heldSwitch) keeps(t *testing.T, when string, every bool) {
	t.Helper()
	if got := standingChains(t); !slices.Equal(got, s.chains) {
		t.Errorf("%s the kill switch's chains are %q, want the owner's %q", when, got, s.chains)
	}
	of := switchRules
	if every {
		of = ownerRules
	}
	if got, want := of(dumpRules(t)), of(s.rules); !slices.Equal(got, want) {
		t.Errorf("%s the owner's rules are %+v, want %+v", when, got, want)
	}
	for _, leak := range s.end.leaks(t, s.first) {
		t.Errorf("%s %s", when, leak)
	}
}

// refuses fails t unless the start of a second daemon on f is refused for the switch's owner and changes no chain, set or rule. A
// second daemon that runs instead is stopped, so the test shows what its stop takes from the owner too.
func (s *heldSwitch) refuses(t *testing.T, f *daemonFiles) {
	t.Helper()
	second := startInstance(t, "the second daemon", f, "")
	if second.runs(t) {
		t.Error("the second daemon runs beside the owner, want its start refused")
		second.end(t)
	} else if code := second.status(t); code != 1 {
		t.Errorf("the second daemon's start exited %d, want 1", code)
	}
	if !strings.Contains(second.said.String(), ownedElsewhere) {
		t.Errorf("the second daemon's start did not say that %s", ownedElsewhere)
	}
	s.keeps(t, "past the second daemon", true)
	if got := listed(); got != s.table {
		t.Errorf("past the second daemon the table is\n%s\nwant\n%s", got, s.table)
	}
	s.release(t)
}

// outlasts fails t unless a second daemon on f, with the antispoof filter filter names, runs, warns once of the switch's owner,
// ends well on SIGTERM and leaves the switch as keeps reads it, every rule of the owner's where every, both past its given
// number of passes and once it has stopped
func (s *heldSwitch) outlasts(t *testing.T, f *daemonFiles, filter string, passes int, every bool) {
	t.Helper()
	second := startInstance(t, "the second daemon", f, filter)
	if !second.runs(t) {
		t.Fatalf("the second daemon exited %d before it ran, want it to run beside the owner", second.status(t))
	}
	if passes != 0 {
		second.passes(t, passes)
	}
	s.keeps(t, "beside the second daemon", every)
	if code := second.end(t); code != 0 {
		t.Errorf("the second daemon exited %d after SIGTERM, want 0", code)
	}
	s.keeps(t, "past the second daemon", every)
	if n := strings.Count(second.said.String(), ownedElsewhere); n != 1 {
		t.Errorf("the second daemon said %d times that %s, want once", n, ownedElsewhere)
	}
	s.release(t)
}

// release lets the held owner go on, stops it, and fails t unless it ends well and what both senders send arrives again
func (s *heldSwitch) release(t *testing.T) {
	t.Helper()
	if code := s.owner.end(t); code != 0 {
		t.Errorf("the owner exited %d after SIGTERM, want 0", code)
	}
	if silent := s.end.silent(); len(silent) != 0 {
		t.Errorf("once the owner stopped nothing arrives of the senders %q, want both to arrive", silent)
	}
}

// A second daemon of a node taken down leaves the kill switch of a live owner standing and closed. It is refused where its file
// asks for the switch, and warns and runs where its file asks for none.
func TestSecondDaemonTakenDownKeepsALiveOwnersKillSwitch(t *testing.T) {
	t.Run("asks for the switch", func(t *testing.T) {
		ownNamespace(t, func(t *testing.T) {
			s := heldOwner(t)
			f := secondFiles(t, leafCaps)
			takeDown(t, f)
			s.refuses(t, f)
		})
	})
	t.Run("asks for none", func(t *testing.T) {
		ownNamespace(t, func(t *testing.T) {
			s := heldOwner(t)
			f := secondFiles(t, uplinkCaps)
			takeDown(t, f)
			s.outlasts(t, f, "", 1, false)
		})
	})
}

// A second daemon on a file without cap.table, which runs no reconciler, leaves the kill switch of a live owner standing and
// closed, and every rule of the owner's
func TestSecondDaemonWithNoTableKeepsALiveOwnersKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := heldOwner(t)
		f := secondFiles(t, "")
		withoutTable(t, f)
		s.outlasts(t, f, "", 0, true)
	})
}

// otherProtocol gives a second daemon's cap.table a table and a protocol the owner's does not have
var otherProtocol = []string{"  table:\n", "  table:\n    id: 201\n    proto: 201\n"}

// A second daemon whose reconciler asks for no kill switch leaves that of a live owner standing and closed through three passes and
// its stop, under the owner's protocol and under another. A stand-in that writes nothing takes the place of the second daemon's
// antispoof filter, so the datagrams show the kill switch alone, and the test shows nothing about two antispoof filters on one host.
func TestSecondDaemonsPassesKeepALiveOwnersKillSwitch(t *testing.T) {
	for _, test := range []struct {
		name  string
		pairs []string
		// every has the test read every rule of the owner's, which a reconciler of another protocol leaves alone
		every bool
	}{
		{name: "same protocol", pairs: []string{"  table:\n", "  table:\n    reconcile: 1s\n"}},
		{name: "other protocol", pairs: []string{otherProtocol[0], otherProtocol[1] + "    reconcile: 1s\n"}, every: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s := heldOwner(t)
				s.outlasts(t, secondFiles(t, uplinkCaps, test.pairs...), noFilter, 3, test.every)
			})
		})
	}
}

// A second daemon that asks for the kill switch beside a live owner is refused, under the owner's protocol and under another, and
// leaves the owner's switch standing and closed
func TestSecondDaemonThatAsksIsRefusedBesideALiveOwnersKillSwitch(t *testing.T) {
	for _, test := range []struct {
		name  string
		pairs []string
	}{
		{name: "same protocol"},
		{name: "other protocol", pairs: otherProtocol},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s := heldOwner(t)
				s.refuses(t, secondFiles(t, leafCaps, test.pairs...))
			})
		})
	}
}
