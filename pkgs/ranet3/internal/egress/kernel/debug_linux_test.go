// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/egress/egresstest"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// debugSweep is a sweep no test outlasts, so a counter that moves after the
	// first pass moves without one
	debugSweep = time.Hour
	// debugPasses is the passes a test reads across at the shortest sweep a
	// configuration takes, each seen by a poll of heldPoll and all within
	// heldWait
	debugPasses = 3
	// debugReaders is how many goroutines read at once
	debugReaders = 2
)

// debugExit is the kernel exit translating 0.0.0.0/0 in a namespace of its own
// with sweep, whose uplink up0 routes 203.0.113.0/24, whose mesh device ranet0
// is a dummy link and whose loopback holds its mesh address, and the exit's
// debug read on a thread joined to that
// namespace, which the daemon's process runs in whole. A read never runs on
// host, whose thread the read's own sysctl reads take. Its Run is the
// caller's.
func debugExit(t *testing.T, sweep time.Duration) (exit egress.Exit, debug func(*netnstest.Thread) egress.ExitDebug, host *netnstest.Thread, mesh netip.Addr) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	host = netnstest.StartThread(t)
	mesh = netip.MustParseAddr("192.0.2.1")
	if err := host.Do(func() error {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		kind := netnstest.Attr(unix.IFLA_LINKINFO, netnstest.Attr(unix.IFLA_INFO_KIND, netnstest.CString("dummy")))
		for _, name := range []string{"up0", "ranet0"} {
			if err := netlink.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(netnstest.IfInfo(0, 0), netnstest.Attr(unix.IFLA_IFNAME, netnstest.CString(name)), kind)); err != nil {
				return err
			}
		}
		if err := netnstest.BringUp("up0"); err != nil {
			return err
		}
		if err := netlink.AddAddresses("up0", netip.MustParsePrefix("198.51.100.2/24")); err != nil {
			return err
		}
		if err := netlink.AddAddresses("lo", netip.PrefixFrom(mesh, 32)); err != nil {
			return err
		}
		up, err := net.InterfaceByName("up0")
		if err != nil {
			return err
		}
		return netlink.RouteVia(up.Index, netip.MustParsePrefix("203.0.113.0/24"), netip.Addr{})
	}); err != nil {
		t.Fatalf("make the uplink: %v", err)
	}
	cfg := egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")}, Sweep: schema.Duration(sweep)}
	exit = newKernelExit(t, egresstest.Host{Do: host.Do, TUN: "ranet0", Write: func([][]byte, netstack.Hold) {}, Mesh: []netip.Addr{mesh}}, cfg, unheard)
	debugged, ok := exit.(interface{ Debug() egress.ExitDebug })
	if !ok {
		t.Fatal("the kernel exit answers no debug read")
	}
	debug = func(on *netnstest.Thread) (read egress.ExitDebug) {
		_ = on.Do(func() error { read = debugged.Debug(); return nil })
		return read
	}
	return exit, debug, host, mesh
}

// runDebugExit runs exit until the test ends or stop is called, which waits
// for Run to return and reports its error, and waits for its first pass
func runDebugExit(t *testing.T, exit egress.Exit) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- exit.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("stop the exit: %v", err)
		}
	})
	t.Cleanup(stop)
	for deadline := time.Now().Add(heldWait); exit.Status().PassAt.IsZero(); time.Sleep(heldPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("no pass within %s", heldWait)
		}
	}
	return stop
}

// awaitPasses waits for debugPasses passes of exit to follow the last one,
// each with no error
func awaitPasses(t *testing.T, exit egress.Exit) {
	t.Helper()
	passes, last := 0, exit.Status().PassAt
	for deadline := time.Now().Add(heldWait); passes < debugPasses && time.Now().Before(deadline); time.Sleep(heldPoll) {
		status := exit.Status()
		if status.Err != "" {
			t.Errorf("a pass failed: %s", status.Err)
		}
		if !status.PassAt.Equal(last) {
			passes, last = passes+1, status.PassAt
		}
	}
	if passes < debugPasses {
		t.Errorf("%d passes ran within %s, want %d", passes, heldWait, debugPasses)
	}
}

// readDebug calls debug from debugReaders threads, each joined to host's
// namespace and reading in a loop until the returned function is called,
// which answers each read error by the reads that answered it, no error under
// "", and the reads that found no rule held
func readDebug(t *testing.T, host *netnstest.Thread, debug func(*netnstest.Thread) egress.ExitDebug) (stop func() (map[string]int, int)) {
	var mu sync.Mutex
	errs, bare := map[string]int{}, 0
	done := make(chan struct{})
	var readers sync.WaitGroup
	for range debugReaders {
		reader := netnstest.JoinThread(t, host.Path)
		readers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				read := debug(reader)
				mu.Lock()
				errs[read.ReadErr]++
				if !slices.ContainsFunc(read.Rules, held) {
					bare++
				}
				mu.Unlock()
			}
		})
	}
	return func() (map[string]int, int) {
		close(done)
		readers.Wait()
		return errs, bare
	}
}

func held(rule egress.RuleReading) bool { return rule.Held }

// A datagram this host sends from its mesh address out of its uplink crosses
// the rule translating that address, and a debug read finds the rule's
// counter moved while the last pass, and Status with it, still reads none
func TestDebugReadsARulesCounterWithoutAPass(t *testing.T) {
	exit, debug, host, mesh := debugExit(t, debugSweep)
	runDebugExit(t, exit)
	pass := exit.Status()
	if err := host.Do(func() error {
		conn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(mesh, 0)), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.9:9")))
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.Write([]byte("a flow"))
		return err
	}); err != nil {
		t.Fatalf("send from the mesh address: %v", err)
	}
	read := debug(netnstest.JoinThread(t, host.Path))
	spec := "local via ranet0 ipv4 from 192.0.2.1/32 masquerade"
	at := slices.IndexFunc(read.Rules, func(rule egress.RuleReading) bool { return rule.Spec == spec })
	if read.ReadErr != "" || at < 0 || !read.Rules[at].Held || read.Rules[at].Counter != "flows" || read.Rules[at].Packets != 1 {
		t.Fatalf("the debug read holds %q and the rules %+v, want %s held with 1 flow", read.ReadErr, read.Rules, spec)
	}
	if now := exit.Status(); !now.PassAt.Equal(pass.PassAt) || now.Rules == nil || now.Rules.Flows != 0 {
		t.Fatalf("a pass ran or counted the flow: %v then %v, %+v", pass.PassAt, now.PassAt, now.Rules)
	}
}

// Two readers read the exit's rules at once while one pass follows another,
// each read and each pass with no error: a read takes no socket a pass writes
// through, and no reader the socket another reads through
func TestDebugReadsBesidePassesAndAnotherReader(t *testing.T) {
	exit, debug, host, _ := debugExit(t, schema.MinPassInterval)
	runDebugExit(t, exit)
	stop := readDebug(t, host, debug)
	awaitPasses(t, exit)
	if errs, _ := stop(); errs[""] == 0 || len(errs) != 1 {
		t.Errorf("the reads answered %v by their read error, want every one read", errs)
	}
}

// Reads go on while the exit stops and after Run has returned, which closed
// the backend's sockets. Where the mesh device goes ahead of the stop, as a tun
// goes with the mesh, the stop withdraws: each read reads the rules or finds a
// table the stop removed between the read's look at the tables and its read of
// one, and a read after the stop finds no rule held. Where the device stays, the
// stop leaves its stopped rules and removes the source guard's table alone, and
// every read, those across that removal too, finds rules held.
func TestDebugReadsAcrossTheExitsStop(t *testing.T) {
	for _, withdraws := range []bool{true, false} {
		t.Run(fmt.Sprintf("withdraws %t", withdraws), func(t *testing.T) {
			exit, debug, host, _ := debugExit(t, schema.MinPassInterval)
			stopExit := runDebugExit(t, exit)
			stopReads := readDebug(t, host, debug)
			awaitPasses(t, exit)
			if withdraws {
				if err := host.Do(func() error { return netnstest.DelLink("ranet0") }); err != nil {
					t.Fatalf("delete the mesh device: %v", err)
				}
			}
			stopExit()
			errs, bare := stopReads()
			after := debug(netnstest.JoinThread(t, host.Path))
			if after.ReadErr != "" || slices.ContainsFunc(after.Rules, held) == withdraws {
				t.Fatalf("a debug read after Run returned answers %q and the rules %+v, want no error and rules held %t", after.ReadErr, after.Rules, !withdraws)
			}
			if !withdraws && bare != 0 {
				t.Errorf("%d reads found no rule held, where the stop leaves its stopped rules", bare)
			}
			want := "the rules"
			if withdraws {
				want += " or that the translator's table went"
			}
			for err, reads := range errs {
				removed := withdraws && strings.HasPrefix(err, "egress: read table ") && strings.HasSuffix(err, ": "+syscall.ENOENT.Error())
				if err != "" && !removed {
					t.Errorf("%d reads across the stop answered %q, want %s", reads, err, want)
				}
			}
		})
	}
}
