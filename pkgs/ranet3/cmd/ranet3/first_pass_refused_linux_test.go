// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/kernel/kerneltest"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

const (
	// overlayTaken is the failure of a pass beside the rule takeOverlay adds
	overlayTaken = "kernel: lookup of 203.0.113.1 is taken by a refusal (network is unreachable)"
	// refusedLeaves is the message of the one warning a refused start gives of the kill switch it leaves
	refusedLeaves = `msg="kernel is leaving its kill switch after the start was refused"`
	// closedClaim may stand in that warning only behind a switch the first pass read back as written
	closedClaim = "the host's own traffic leaves by no link outside the mesh"
	// refusedDetail and refusedFix are that warning's detail behind such a switch, and its ways out behind any
	refusedDetail = `detail="the last pass read the switch's chains back as written, so while nothing changes them ` + closedClaim + ` but for what they pass"`
	refusedFix    = `fix="remove the cause and start again, or start on a file without cap.table.sourced, which takes the switch over, ` +
		`or deletes it if that start asks for none. To open the host by hand instead, with RANet3 stopped, delete its chains alone, since no rule of it stands under protocol 155: nft delete chain inet ranet3 routed, ` +
		`nft delete chain inet ranet3 fallback and nft delete chain inet ranet3 output"`
)

// switchNames are the kill switch's chains
var switchNames = []string{"fallback", "output", "routed"}

// chainsHeld is each of names that a chain of the table has, none where the table is gone
func chainsHeld(t *testing.T, names ...string) []string {
	t.Helper()
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer nft.Close()
	chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !slices.Contains(chains, name) })
}

// ownRule is whether the namespace holds a rule of the reconciler's protocol at priority
func ownRule(t *testing.T, priority uint32) bool {
	t.Helper()
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == kernel.DefaultProtocol && rule.Priority == priority
	})
}

// takeOverlay adds, as another program would, a rule at 5099 that answers 203.0.113.0/24 as an unreachable network, ahead of
// every rule of the reconciler's. A pass beside it writes all it has to and then fails on its lookup of that prefix. The heal
// it answers deletes the rule.
func takeOverlay(t *testing.T) (heal func()) {
	t.Helper()
	send := func(kind, flags uint16) {
		t.Helper()
		conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// struct fib_rule_hdr
		body := []byte{unix.AF_INET, 24, 0, 0, unix.RT_TABLE_UNSPEC, 0, 0, unix.FR_ACT_UNREACHABLE, 0, 0, 0, 0}
		body = netlink.PutAttr(body, unix.FRA_DST, []byte{203, 0, 113, 0})
		body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, 5099)
		body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{unix.RTPROT_STATIC})
		if _, err := conn.Execute(kind, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags, body); err != nil {
			t.Fatalf("ask for the other program's rule at 5099 with %d: %v", kind, err)
		}
	}
	send(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	return func() {
		t.Helper()
		send(unix.RTM_DELRULE, 0)
	}
}

// lostTun runs f's daemon until it dials and deletes its tun, so its stop leaves the kill switch for the failed mesh, and
// answers that switch's chains with their handles
func lostTun(t *testing.T, f *daemonFiles) []string {
	t.Helper()
	var bus atomic.Pointer[events.Bus]
	code := admitted(t, f, watched(&bus), &bus, kernel.FallbackHolding)
	if err := netnstest.DelLink(daemonTUN); err != nil {
		t.Fatalf("precondition: delete the tun: %v", err)
	}
	if got := exited(t, code); got != 1 {
		t.Fatalf("precondition: the daemon that lost its tun exited %d, want 1", got)
	}
	chains := switchChains(t)
	if len(chains) != len(switchNames) {
		t.Fatalf("precondition: the daemon that lost its tun left the kill switch's chains %q, want three", chains)
	}
	// what it sent its peer is counted before the next start's datagrams are
	f.drained(t)
	return chains
}

// refusedStart is a start that its first pass is to refuse
type refusedStart struct {
	f      *daemonFiles
	logged *lockedLog
	bus    atomic.Pointer[events.Bus]
	code   <-chan int
	// logs and dialed are the log's length and the peer's datagrams as it began
	logs   int
	dialed int64
}

// run starts the daemon with s, whose bus is r's
func (r *refusedStart) run(s stages) {
	r.logs, r.dialed = len(r.logged.String()), r.f.dials.Load()
	r.code = runAsync(r.f, s)
}

// leaves fails t unless the start exits 1 for refusal, with no start recorded and nothing sent, and leaves the kill switch, the
// down set and the sourced refusal at 5404 without the ordinary refusals at 5445 and 5450, which without the rules ahead of
// them would refuse the LAN too. It has to warn of the switch once, naming state and the ways out, and may say that the host's
// traffic is held only where state is holding. It answers the switch's chains with their handles.
func (r *refusedStart) leaves(t *testing.T, refusal string, state kernel.FallbackState) []string {
	t.Helper()
	if got := exited(t, r.code); got != 1 {
		t.Errorf("the refused start exited %d, want 1", got)
	}
	r.f.drained(t)
	if sent, started := r.f.dials.Load()-r.dialed, recorded(&r.bus, "daemon.started"); sent != 0 || started != 0 {
		t.Errorf("the refused start sent its peer %d datagrams and recorded %d starts, want neither", sent, started)
	}
	said := r.logged.String()[r.logs:]
	quoted := strconv.Quote(refusal)
	if line := firstKernelError(said); !strings.Contains(line, quoted[1:len(quoted)-1]) {
		t.Errorf("the start's first error for the kernel is %q, want the refusal %s:\n%s", line, quoted, said)
	}

	chains := switchChains(t)
	if len(chains) != len(switchNames) {
		t.Errorf("the refused start left the kill switch's chains %q, want three", chains)
	}
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if _, missing := kerneltest.NotDownSet(rules, daemonOverlay); len(missing) != 0 || !ownRule(t, 5404) {
		t.Errorf("the refused start left %+v, want the down set and the sourced refusal at 5404 among them", rules)
	}
	if ownRule(t, 5445) || ownRule(t, 5450) {
		t.Errorf("the refused start left %+v, want no ordinary refusal at 5445 or 5450", rules)
	}

	warned := slices.DeleteFunc(slices.Collect(strings.Lines(said)), func(line string) bool { return !strings.Contains(line, refusedLeaves) })
	shown := string(state)
	if strings.Contains(shown, " ") {
		shown = strconv.Quote(shown)
	}
	want := "level=WARN " + refusedLeaves + ` where="nftables table inet ranet3 chains fallback, output and routed" state=` + shown + " detail="
	if len(warned) != 1 || !strings.Contains(warned[0], want) || !strings.Contains(warned[0], refusedFix) {
		t.Errorf("the refused start warned of the kill switch it leaves with %q, want one line with %s and %s:\n%s", warned, want, refusedFix, said)
	}
	if held := state == kernel.FallbackHolding; strings.Contains(said, refusedDetail) != held || strings.Contains(said, closedClaim) != held {
		t.Errorf("the refused start said of a kill switch reading %q that %s, want that said %v:\n%s", state, closedClaim, held, said)
	}
	if strings.Contains(said, "kernel's kill switch is no longer asked for") {
		t.Errorf("the refused start said the kill switch is no longer asked for under fallback = \"none\":\n%s", said)
	}
	// a set another program's rule holds fails the delete whole, so chains that stand do not show that none was tried
	if strings.Contains(said, "delete the kill switch, ") {
		t.Errorf("the refused start tried to delete the kill switch:\n%s", said)
	}
	return chains
}

// endsRetired starts f's daemon with nothing left to refuse it, fails t unless it runs the kill switch over chains, where there
// are any, and stops it with the sourced key retired, leaving nothing
func endsRetired(t *testing.T, f *daemonFiles, was beforeStart, chains []string) {
	t.Helper()
	var bus atomic.Pointer[events.Bus]
	code := admitted(t, f, watched(&bus), &bus, kernel.FallbackHolding)
	if got := switchChains(t); chains != nil && !slices.Equal(got, chains) {
		t.Errorf("the next start runs the kill switch's chains %q, want %q taken over", got, chains)
	}
	stopRetiring(t, f, code)
	leftNothing(t, f, was)
}

// A sourced start under fallback = "none" that its first pass refuses exits 1 and leaves the kill switch, the one it wrote
// itself as well as an earlier run's, whose chains it does not make again. It leaves one that does not read back too, and says
// so. Once the cause is gone the next start takes the switch over.
func TestDaemonStartItsFirstPassRefusesLeavesTheKillSwitch(t *testing.T) {
	for _, test := range []struct {
		name string
		// earlier says a run that lost its tun left its kill switch
		earlier bool
		// refuse has another program fail the first pass, and answers the heal
		refuse  func(*testing.T) func()
		refusal string
		state   kernel.FallbackState
		// written says the next start has to write the switch again
		written bool
	}{
		{name: "no switch before", refuse: takeOverlay, refusal: overlayTaken, state: kernel.FallbackHolding},
		{name: "an earlier run's switch", earlier: true, refuse: takeOverlay, refusal: overlayTaken, state: kernel.FallbackHolding},
		{name: "a switch that does not read back", refuse: holdSizedSet, refusal: unverifiedSwitch + heldSetFault,
			state: kernel.FallbackNotHolding, written: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				r := &refusedStart{f: writeDaemon(t, sourcedNone), logged: logTo(t)}
				was := before(t)
				var earlier []string
				if test.earlier {
					earlier = lostTun(t, r.f)
				}
				heal := test.refuse(t)
				r.run(watched(&r.bus))
				chains := r.leaves(t, test.refusal, test.state)
				if test.earlier && !slices.Equal(chains, earlier) {
					t.Errorf("the refused start left the kill switch's chains %q, want the earlier run's %q", chains, earlier)
				}
				heal()
				if test.written {
					chains = nil
				}
				endsRetired(t, r.f, was, chains)
			})
		})
	}
}

// A sourced start that its first pass refuses leaves the antispoof filter's chains too, with a warning that says why, and the
// next start takes them over without a write
func TestDaemonStartItsFirstPassRefusesLeavesTheAntispoofChains(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := logTo(t)
		f := writeDaemon(t, sourcedNone)
		was := before(t)
		heal := takeOverlay(t)
		var first atomic.Pointer[events.Bus]
		if got := exited(t, runAsync(f, watched(&first))); got != 1 {
			t.Errorf("the refused start exited %d, want 1", got)
		}
		if held := chainsHeld(t, kernelexit.BorderChain, kernelexit.EntryChain); len(held) != 2 {
			t.Errorf("the refused start left the antispoof filter's chains %q, want both", held)
		}
		if n := strings.Count(logged.String(), `level=WARN msg="antispoof filter is leaving its chains after the start was refused"`); n != 1 {
			t.Errorf("the refused start warned of the antispoof filter's chains it leaves %d times, want once:\n%s", n, logged.String())
		}
		heal()
		var again atomic.Pointer[events.Bus]
		code := admitted(t, f, watched(&again), &again, kernel.FallbackHolding)
		if passes := recorded(&again, "antispoof.pass"); passes != 0 {
			t.Errorf("the next start wrote the antispoof filter's chains in %d passes, want them taken over as they were left", passes)
		}
		stopRetiring(t, f, code)
		leftNothing(t, f, was)
	})
}

// atFailure is a log handler that calls failed ahead of the line that tells of a failed part of the daemon
type atFailure struct {
	slog.Handler
	failed func()
}

func (h atFailure) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == "daemon part failed, so the exit status is 1" {
		h.failed()
	}
	return h.Handler.Handle(ctx, record)
}

// A signal that comes as a sourced start logs its refusal changes nothing of it: the start exits 1 and leaves the kill switch
func TestDaemonSignaledAsItLogsItsRefusalLeavesTheKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		r := &refusedStart{f: writeDaemon(t, sourcedNone), logged: logTo(t)}
		was := before(t)
		heal := takeOverlay(t)
		var signaled atomic.Bool
		// the line waits until the reconciler has withdrawn for a stop, the signal's or the refusal's
		slog.SetDefault(slog.New(atFailure{slog.Default().Handler(), sync.OnceFunc(func() {
			seen := make(chan os.Signal, 1)
			signal.Notify(seen, syscall.SIGTERM)
			defer signal.Stop(seen)
			if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
				t.Error(err)
				return
			}
			select {
			case <-seen:
				signaled.Store(true)
			case <-time.After(daemonPrompt):
				t.Errorf("the signal did not come within %s", daemonPrompt)
				return
			}
			for deadline := time.Now().Add(daemonPrompt); !strings.Contains(r.logged.String(), "kernel reconciler withdrawn"); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Errorf("the reconciler did not withdraw within %s of the signal", daemonPrompt)
					return
				}
			}
		})}))
		r.run(watched(&r.bus))
		chains := r.leaves(t, overlayTaken, kernel.FallbackHolding)
		if !signaled.Load() {
			t.Error("no signal came as the start logged its refusal")
		}
		heal()
		endsRetired(t, r.f, was, chains)
	})
}

// A sourced start of an exit that its first pass refuses runs no pass of the exit. It leaves the kill switch and the antispoof
// filter's chains as any other does, and withdraws the translation's, though an earlier run left them.
func TestDaemonStartItsFirstPassRefusesWithdrawsTheExit(t *testing.T) {
	translation := []string{kernelexit.LimitChain, "forward6", kernelexit.ChainName}
	ownNamespace(t, func(t *testing.T) {
		r := &refusedStart{f: writeDaemon(t, sourcedNone+exitCaps), logged: logTo(t)}
		was := before(t)
		// a withdrawal takes an earlier run's chains by their names, whatever they hold
		script := fmt.Sprintf("add table inet %[1]s; add chain inet %[1]s %[2]s { type filter hook forward priority filter; }; "+
			"add chain inet %[1]s %[3]s; add chain inet %[1]s %[4]s { type nat hook postrouting priority srcnat; }",
			nftables.Table, translation[0], translation[1], translation[2])
		if out, err := exec.Command("nft", script).CombinedOutput(); err != nil {
			t.Fatalf("nft %s: %v\n%s", script, err, out)
		}
		if held := chainsHeld(t, translation...); len(held) != len(translation) {
			t.Fatalf("precondition: the table holds the translation's chains %q, want %q", held, translation)
		}
		heal := takeOverlay(t)
		r.run(watched(&r.bus))
		chains := r.leaves(t, overlayTaken, kernel.FallbackHolding)
		if held := chainsHeld(t, kernelexit.BorderChain, kernelexit.EntryChain); len(held) != 2 {
			t.Errorf("the refused start left the antispoof filter's chains %q, want both", held)
		}
		if held := chainsHeld(t, translation...); len(held) != 0 {
			t.Errorf("the refused start left the translation's chains %q, want none", held)
		}
		if passes := recorded(&r.bus, "egress.pass"); passes != 0 {
			t.Errorf("the refused start ran %d passes of its exit, want none", passes)
		}
		heal()
		endsRetired(t, r.f, was, chains)
	})
}

// A sourced start whose first pass has not ended within the wait is refused as well, and leaves the kill switch that pass still
// writes once it goes on
func TestDaemonStartItsLateFirstPassRefusesLeavesTheKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		r := &refusedStart{f: writeDaemon(t, sourcedNone), logged: logTo(t)}
		was := before(t)
		s, asked, release := held(t, &r.bus)
		r.run(s)
		waitClosed(t, "the first pass", asked)
		late := fmt.Sprintf("sourced protection did not finish its first pass within %s", firstPassWait)
		waitWithin(t, "the refusal of the late first pass", firstPassWait+daemonSettle, func() bool { return strings.Contains(r.logged.String(), late) })
		release()
		endsRetired(t, r.f, was, r.leaves(t, late, kernel.FallbackHolding))
	})
}

// Each way past a refused first pass does with the kill switch left there what its file asks. The same file takes it over once
// the cause is gone. Beside the cause a file without the sourced key does too, one that also asks for no switch deletes it, and
// so does a node that is down.
func TestDaemonStartPastARefusedFirstPassKeepsOrDeletesTheKillSwitch(t *testing.T) {
	keyless := strings.NewReplacer(sourcedKey, "")
	for _, test := range []struct {
		name string
		// healed says the cause goes first, and down that the node was taken down
		healed, down bool
		// file makes the next start's file of the refused one
		file func(string) string
		// keeps says the switch and the rule 5450 behind it stand once the next start runs
		keeps bool
	}{
		{name: "the cause gone", healed: true, file: strings.Clone, keeps: true},
		{name: "no sourced key", file: keyless.Replace, keeps: true},
		{name: "no sourced key and no switch asked for", file: strings.NewReplacer(sourcedKey, "", "fallback: none", "fallback: uplink").Replace},
		{name: "no sourced key and the node down", down: true, file: keyless.Replace},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				f := writeDaemon(t, sourcedNone)
				was := before(t)
				heal := takeOverlay(t)
				var first atomic.Pointer[events.Bus]
				if got := exited(t, runAsync(f, watched(&first))); got != 1 {
					t.Fatalf("the refused start exited %d, want 1", got)
				}
				chains := switchChains(t)
				if len(chains) != len(switchNames) {
					t.Errorf("the refused start left the kill switch's chains %q, want three", chains)
				}
				if test.healed {
					heal()
				}
				flag := filepath.Join(f.opts.stateDir, "down")
				if test.down {
					if err := os.WriteFile(flag, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				file, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.opts.configPath, []byte(test.file(string(file))), 0o600); err != nil {
					t.Fatal(err)
				}

				var bus atomic.Pointer[events.Bus]
				code := runAsync(f, watched(&bus))
				waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
				if test.keeps {
					if got := switchChains(t); !slices.Equal(got, chains) || !ownRule(t, 5450) {
						t.Errorf("the start runs the kill switch's chains %q, want %q taken over and the rule 5450 behind them", got, chains)
					}
				} else {
					waitTill(t, "the end of the kill switch", func() bool { return len(chainsHeld(t, switchNames...)) == 0 && !ownRule(t, 5450) })
				}
				signalSelf(t, syscall.SIGTERM)
				if got := exited(t, code); got != 0 {
					t.Errorf("the start past the refusal exited %d after SIGTERM", got)
				}

				if !test.healed {
					heal()
				}
				if test.down {
					if err := os.Remove(flag); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(f.opts.configPath, file, 0o600); err != nil {
					t.Fatal(err)
				}
				endsRetired(t, f, was, nil)
			})
		})
	}
}

// A sourced start under fallback = "uplink" that its first pass refuses leaves no kill switch, an earlier run's included, since
// its file asks for none
func TestDaemonStartItsFirstPassRefusesDeletesAKillSwitchNoFileAsksFor(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := logTo(t)
		f := writeDaemon(t, sourcedNone)
		was := before(t)
		_ = lostTun(t, f)
		heal := takeOverlay(t)
		rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
		logs := len(logged.String())
		var bus atomic.Pointer[events.Bus]
		if got := exited(t, runAsync(f, watched(&bus))); got != 1 {
			t.Errorf("the refused start exited %d, want 1", got)
		}
		said := logged.String()[logs:]
		if line := firstKernelError(said); !strings.Contains(line, overlayTaken) {
			t.Errorf("the start's first error for the kernel is %q, want the refusal %q:\n%s", line, overlayTaken, said)
		}
		if held := chainsHeld(t, switchNames...); len(held) != 0 {
			t.Errorf("the refused start left the kill switch's chains %q, want none", held)
		}
		if strings.Contains(said, refusedLeaves) {
			t.Errorf("the refused start warned of a kill switch its file does not ask for:\n%s", said)
		}
		heal()
		rewrite(t, f.opts.configPath, "fallback: uplink", "fallback: none")
		endsRetired(t, f, was, nil)
	})
}

// A signal in a sourced start's wait for its first pass is a stop somebody asked for and no refusal: the start exits 0, dials
// nothing and leaves no kill switch
func TestDaemonSourcedStartStoppedInTheFirstPassWaitDeletesTheKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := logTo(t)
		f := writeDaemon(t, sourcedNone)
		was := before(t)
		var bus atomic.Pointer[events.Bus]
		s, asked, release := held(t, &bus)
		code := runAsync(f, s)
		waitClosed(t, "the first pass", asked)
		signalSelf(t, syscall.SIGTERM)
		waitWithin(t, "the stop", daemonPrompt, func() bool { return recorded(&bus, "daemon.stopping") != 0 })
		release()
		if got := exited(t, code); got != 0 {
			t.Errorf("the sourced start stopped in its wait exited %d", got)
		}
		if held := chainsHeld(t, switchNames...); len(held) != 0 {
			t.Errorf("the sourced start stopped in its wait left the kill switch's chains %q, want none", held)
		}
		if strings.Contains(logged.String(), "after the start was refused") {
			t.Errorf("the sourced start stopped in its wait logged a refusal:\n%s", logged.String())
		}
		f.drained(t)
		if dials, started := f.dials.Load(), recorded(&bus, "daemon.started"); dials != 0 || started != 0 {
			t.Errorf("the sourced start stopped in its wait sent its peer %d datagrams and recorded %d starts", dials, started)
		}
		endsRetired(t, f, was, nil)
	})
}
