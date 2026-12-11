// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// crashRole names, in the crash helper's environment, the part it plays
const crashRole = "RANET3_KERNEL_CRASH_ROLE"

// the crash helper's parts: the sourced key's loop in mode 0, the same loop in
// mode 2 under fallback = "none", and the first pass of exit mode under the
// fallback that follows crashExit
const (
	crashSourced       = "the sourced loop in mode 0"
	crashSourcedSwitch = "the sourced loop in mode 2"
	crashExit          = "exit mode under fallback "
)

// scopeDevice is the tun of the exit mode the crash helper holds
const scopeDevice = "ranetscope1"

const (
	// crashHandshakeBudget bounds the wait for the crash helper to print
	// written
	crashHandshakeBudget = 30 * time.Second
	// crashHelperTimeout is the crash helper's -test.timeout, which ends one
	// its parent never killed
	crashHelperTimeout = 2 * time.Minute
)

// TestReconcilerCrashHelper plays the part crashRole names in a process a test
// of this file starts, in the network namespace that test runs in, prints
// written once the part's state stands and waits to be killed. Without a part
// it passes.
func TestReconcilerCrashHelper(t *testing.T) {
	role := os.Getenv(crashRole)
	fallback, exit := strings.CutPrefix(role, crashExit)
	switch {
	case role == "":
		return
	case role == crashSourced || role == crashSourcedSwitch:
		r, _ := sourcedLoopHere(t, role == crashSourcedSwitch, nil)
		awaitSourced(t, r, time.Now(), waitBudget, "no healthy status over an enforced filter", func(s sourcedSample) bool { return s.healthy() && s.enforcing })
	case exit:
		r, plat := scopeExitStart(t, Fallback(fallback), unix.RT_SCOPE_UNIVERSE)
		if err := r.reconcile(); err != nil {
			t.Fatal(err)
		}
		rules, err := plat.Rules()
		if err != nil {
			t.Fatal(err)
		}
		checkScopeHostRules(t, rules, nil, Fallback(fallback))
	default:
		t.Fatalf("no part %q", role)
	}
	if t.Failed() {
		t.FailNow()
	}
	fmt.Println("written")
	// the parent kills this process, and a parent gone before it closes stdin
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// startCrashHelper runs TestReconcilerCrashHelper as role in a process of its
// own, in the network namespace this process runs in, until it printed written,
// and answers what kills it with SIGKILL and waits for its tun device to go
// with it. A helper that prints no written within crashHandshakeBudget fails
// t, and the helper dies with the thread that started it.
func startCrashHelper(t *testing.T, role, device string) func() {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(executable, "-test.run=^TestReconcilerCrashHelper$", "-test.v", "-test.timeout="+crashHelperTimeout.String())
	helper.Env = append(os.Environ(), crashRole+"="+role)
	helper.Stderr = os.Stderr
	// the death signal follows the starting thread, which stays this test's
	runtime.LockOSThread()
	helper.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: unix.SIGKILL}
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatalf("start the crash helper: %v", err)
	}
	kill := sync.OnceFunc(func() {
		_ = helper.Process.Signal(unix.SIGKILL)
		_ = helper.Wait()
		_ = stdin.Close()
	})
	t.Cleanup(kill)
	pipe, ok := stdout.(interface{ SetReadDeadline(time.Time) error })
	if !ok {
		t.Fatalf("the crash helper's output %T takes no deadline", stdout)
	}
	if err := pipe.SetReadDeadline(time.Now().Add(crashHandshakeBudget)); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	var written []string
	for !slices.Contains(written, "written") && lines.Scan() {
		written = append(written, lines.Text())
	}
	if !slices.Contains(written, "written") {
		kill()
		t.Fatalf("the crash helper playing %s did not write its state within %s (%v):\n%s", role, crashHandshakeBudget, lines.Err(), strings.Join(written, "\n"))
	}
	return func() {
		t.Helper()
		kill()
		for deadline := time.Now().Add(waitBudget); ; time.Sleep(sourcedPoll) {
			if _, err := net.InterfaceByName(device); err != nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the tun %s outlived the killed crash helper by %s", device, waitBudget)
			}
		}
	}
}

// scopeExitStart opens the platform and the reconciler of exit mode under
// fallback on a fresh tun scopeDevice, which another writer gives an overlay
// address of each family, the IPv4 one at scope, ahead of the first pass
func scopeExitStart(t *testing.T, fallback Fallback, scope byte) (*Reconciler, *netlinkPlatform) {
	t.Helper()
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	createTUN(t, scopeDevice)
	link, err := conn.link(0, scopeDevice)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, link.index, unix.IFF_UP)
	tbl, rt := platformFor(scopeDevice)
	rt.Overlay = exitPassOverlay
	mode := tbl.WithMode(&ExitMode{Fallback: fallback})
	opened, err := newPlatform(mode, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)
	for _, overlay := range exitPassOverlay {
		address := netip.PrefixFrom(overlay.Addr().Next(), overlay.Addr().BitLen())
		body := plat.addrMessage(address)
		if address.Addr().Is4() {
			body[3] = scope
		}
		if _, err := conn.execute(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, body); err != nil {
			t.Fatal(err)
		}
	}
	_, routes, _ := harness(t, mode, rt)
	r := newReconciler(mode, rt, nil, routes, opened)
	t.Cleanup(func() { _ = r.withdraw(nil) })
	return r, plat
}

// A node in mode 0, or in mode 2 under fallback = "none", killed with SIGKILL
// leaves the kernel enforcing the sourced filter, and in mode 2 leaves the kill
// switch's chains in table inet ranet3. Once another writer sets the table
// dormant, before any next start, the kernel enforces no filter. The next
// start's first pass ends without error, the kernel then enforces the filter
// in a table with no flag and the status reads it held, and a sample taken
// within sourcedRestoreBudget of a time read just before another writer's
// flush of the filter's check finds the kernel enforcing the filter again and
// the status reading it held beside a pass time later than that time.
func TestNetlinkSourcedFilterAKilledNodeLeftIsWokenAndWatchedByTheNextStart(t *testing.T) {
	for _, mode := range []int{0, 2} {
		t.Run(fmt.Sprintf("mode%d", mode), func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				role := crashSourced
				if mode == 2 {
					role = crashSourcedSwitch
				}
				startCrashHelper(t, role, sourcedLoopDevice)()
				if enforcing, held := sourcedEnforced(); !enforcing {
					t.Fatalf("after kill -9 the kernel does not enforce the filter, %s", held)
				}
				another, err := nftables.Dial()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = another.Close() })
				if mode == 2 {
					chains, err := nftables.TableChains(another, unix.NFPROTO_INET, nftables.Table)
					if err != nil {
						t.Fatal(err)
					}
					for _, chain := range fallbackChains {
						if !slices.Contains(chains, chain.Name) {
							t.Fatalf("after kill -9 the table holds the chains %v, want the kill switch's %s among them", chains, chain.Name)
						}
					}
				}
				flaggedTable(t, unix.NFT_TABLE_F_DORMANT, false, nil)
				if enforcing, held := sourcedEnforced(); enforcing {
					t.Fatalf("the dormant flag left the filter enforced, %s", held)
				}
				r, _ := sourcedLoop(t, mode == 2, nil)
				if err := r.FirstPassError(); err != nil {
					t.Fatalf("the next start's first pass over the dormant table: %v", err)
				}
				awaitSourced(t, r, time.Now(), waitBudget, "the next start left no healthy status over an enforced filter", func(s sourcedSample) bool { return s.healthy() && s.enforcing })
				quietSourced(t, r)
				// every sample awaitSourced takes follows the flush and only a pass writes
				// the filter, so an enforcing one taken within the budget shows a write
				// within it, whatever pass time it carries
				changed := time.Now()
				if err := another.Batch([]nftables.Request{sourcedCheck.Flush(unix.NFPROTO_INET)}); err != nil {
					t.Fatalf("another writer's flush of the filter's check: %v", err)
				}
				s := awaitSourced(t, r, changed, sourcedRestoreBudget, "no sample taken within the budget of the time read just before the flush found the filter written again", func(s sourcedSample) bool {
					return s.enforcing && s.healthy() && s.passAt.After(changed)
				})
				t.Logf("written again and read held %s after the time read just before the flush", s.taken.Sub(changed).Round(time.Millisecond))
			})
		})
	}
}

// A node in exit mode killed with SIGKILL, its tun holding an overlay address
// of each family at scope universe, leaves the catch-all of each family, and
// under fallback = "none" the refusal of each. The next start's tun holds the
// IPv4 one at scope host: after its first pass the exit status leaves IPv4
// unaddressed, and the rules hold the IPv6 catch-all alone and, under "none",
// the refusal of each family.
func TestNetlinkScopeHostFamilyLosesTheCatchAllAKilledNodeLeft(t *testing.T) {
	for _, fallback := range []Fallback{FallbackUplink, FallbackNone} {
		t.Run(string(fallback), func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				startCrashHelper(t, crashExit+string(fallback), scopeDevice)()
				r, plat := scopeExitStart(t, fallback, unix.RT_SCOPE_HOST)
				rules, err := plat.Rules()
				if err != nil {
					t.Fatal(err)
				}
				checkScopeHostRules(t, rules, nil, fallback)
				if err := r.reconcile(); err != nil {
					t.Fatal(err)
				}
				want := []Family{FamilyIPv4}
				if status := r.Stats().Exit; status == nil || !slices.Equal(status.Unaddressed, want) {
					t.Errorf("after the next start's first pass the exit status is %+v, want unaddressed %v", status, want)
				}
				if rules, err = plat.Rules(); err != nil {
					t.Fatal(err)
				}
				checkScopeHostRules(t, rules, want, fallback)
			})
		})
	}
}

// A node in exit mode under fallback = "none" with no sourced key, killed with
// SIGKILL, leaves the kill switch's chains in table inet ranet3. Another writer
// then holds own4, a set of fallbackRetired, by a rule of a chain of its own,
// and sets the table dormant. The next start's first pass returns the error
// that keeps the routes until the exit refusal is installed, the table carries
// no flag after it and the switch reads not holding with the held set as its
// fault, and once the other writer lets go the pass after reads it holding.
func TestNetlinkKillSwitchAKilledNodeLeftIsWokenOverAnEarlierSetAnotherWriterHolds(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		startCrashHelper(t, crashExit+string(FallbackNone), scopeDevice)()
		another, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = another.Close() })
		chains, err := nftables.TableChains(another, unix.NFPROTO_INET, nftables.Table)
		if err != nil {
			t.Fatal(err)
		}
		for _, chain := range fallbackChains {
			if !slices.Contains(chains, chain.Name) {
				t.Fatalf("after kill -9 the table holds the chains %v, want the kill switch's %s among them", chains, chain.Name)
			}
		}
		run := nftRunner(t)
		held := fallbackRetired.Sets[0]
		run(fmt.Sprintf("add set inet %[1]s %[2]s { type ipv4_addr; }; add chain inet %[1]s other; add rule inet %[1]s other ip saddr @%[2]s counter; add table inet %[1]s { flags dormant; }", nftables.Table, held))
		if tables, err := nftables.Tables(another, nftables.Table); err != nil || !nftables.Dormant(tables, unix.NFPROTO_INET) {
			t.Fatalf("another writer left the table with %v (%v), want it dormant", tables, err)
		}
		r, _ := scopeExitStart(t, FallbackNone, unix.RT_SCOPE_UNIVERSE)
		release := sync.OnceFunc(func() {
			run(fmt.Sprintf("flush chain inet %[1]s other; delete chain inet %[1]s other", nftables.Table))
		})
		t.Cleanup(release)
		fallback := func() *FallbackStatus {
			if exit := r.Stats().Exit; exit != nil {
				return exit.Fallback
			}
			return nil
		}
		const routesHeld = "kernel: leave routes unchanged until exit refusal is installed"
		if err := r.reconcile(); err == nil || err.Error() != routesHeld {
			t.Errorf("the next start's first pass returned %v, want %q", err, routesHeld)
		}
		if tables, err := nftables.Tables(another, nftables.Table); err != nil || nftables.Dormant(tables, unix.NFPROTO_INET) {
			t.Errorf("after the next start's first pass the table is held with %v (%v), want it awake", tables, err)
		}
		want := fmt.Sprintf("its set %s is not one the kill switch writes, and chain other holds a rule using it, so it stays until that rule goes", held)
		if status := fallback(); status == nil || status.State != FallbackNotHolding || status.Fault != want {
			t.Errorf("after the next start's first pass the switch reads %+v, want it not holding with the fault %q", status, want)
		}
		release()
		if err := r.reconcile(); err != nil {
			t.Fatalf("the pass after the other writer let go: %v", err)
		}
		if status := fallback(); status == nil || status.State != FallbackHolding {
			t.Errorf("once the other writer let go the switch reads %+v, want it holding", status)
		}
	})
}
