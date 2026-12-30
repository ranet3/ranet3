// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

const (
	// lockTable is the table whose owner manages the kill switch
	lockTable = "ranet3switch"
	// quickly has the reconciler of a node file run a pass a second. It leads the caps, which open inside cap.table.
	quickly = "    reconcile: 1s\n"
	// leftAlone is the message of the warning a daemon gives of a kill switch it neither writes nor deletes
	leftAlone = `msg="kernel is leaving the kill switch there alone, since `
	// noMark is why a daemon leaves a kill switch that an older version may have written
	noMark = "does not carry this version's mark, so an older version that wrote it may still run"
)

// locked reads who holds the lock table
func locked(t *testing.T) nftables.Ownership {
	t.Helper()
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer nft.Close()
	lock, err := nftables.TableOwnership(nft, unix.NFPROTO_INET, lockTable)
	if err != nil {
		t.Fatal(err)
	}
	return lock
}

// nft runs script as another program
func nft(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("nft", script).CombinedOutput(); err != nil {
		t.Fatalf("nft %s: %v\n%s", script, err, out)
	}
}

// kill ends the instance with SIGKILL and waits for its end and its tun's
func (i *instance) kill(t *testing.T, tun string) {
	t.Helper()
	i.signal(t, syscall.SIGKILL)
	i.status(t)
	waitTill(t, "the end of the tun of "+i.name, func() bool {
		_, err := net.InterfaceByName(tun)
		return err != nil
	})
}

// turnedAway fails t unless the instance's start ended with 1 and named why
func (i *instance) turnedAway(t *testing.T, why string) {
	t.Helper()
	if i.runs(t) {
		t.Errorf("%s runs, want its start refused", i.name)
		i.end(t)
		return
	}
	if code := i.status(t); code != 1 {
		t.Errorf("%s exited %d, want 1", i.name, code)
	}
	if !strings.Contains(i.said.String(), why) {
		t.Errorf("%s did not say that %s", i.name, why)
	}
	i.files.drained(t)
	if n := i.files.dials.Load(); n != 0 {
		t.Errorf("%s sent its peer %d datagrams, want none", i.name, n)
	}
}

// Of two daemons started at once that both ask for the kill switch one runs and dials, and the other is refused. The switch is closed
// from the first pass of the one that runs.
func TestOneOfTwoStartsAtOnceManagesTheKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := &heldSwitch{end: newFarEnd(t)}
		files := []*daemonFiles{writeDaemon(t, ownerCaps), secondFiles(t, ownerCaps)}
		both := []*instance{startInstance(t, "the first daemon", files[0], ""), startInstance(t, "the second daemon", files[1], "")}
		var away *instance
		for _, i := range both {
			if i.runs(t) {
				s.owner = i
			} else {
				away = i
			}
		}
		if s.owner == nil || away == nil {
			t.Fatalf("both daemons run, or neither, want one: the first ended %v and the second %v", both[0].over(), both[1].over())
		}
		s.first = s.end.next()
		away.turnedAway(t, ownedElsewhere)
		s.read(t)
		waitTill(t, "a dial of "+s.owner.name, func() bool { return s.owner.files.dials.Load() != 0 })
		s.release(t)
	})
}

// A reload that starts to ask for the kill switch beside a live owner is refused with the owner named. The daemon runs on under the
// file it had, and the owner's switch stays standing and closed.
func TestReloadThatAsksIsRefusedBesideALiveOwnersKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := heldOwner(t)
		f := secondFiles(t, uplinkCaps, otherProtocol...)
		second := startInstance(t, "the second daemon", f, noFilter)
		if !second.runs(t) {
			t.Fatalf("the second daemon exited %d before it ran", second.status(t))
		}
		second.passes(t, 1)
		rewrite(t, f.opts.configPath, "fallback: uplink", "fallback: none")
		loads(t, f)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status == http.StatusOK || !strings.Contains(answer, ownedElsewhere) {
			t.Errorf("the reload that asks for the kill switch answered %d %q, want a refusal that says %s", status, answer, ownedElsewhere)
		}
		s.keeps(t, "past the refused reload", true)
		if status, err := second.socket.Status(); err != nil || status.Kernel.Exit == nil || status.Kernel.Exit.Fallback != nil {
			t.Errorf("past the refused reload the second daemon's status is %+v (%v), want its exit under fallback = \"uplink\"", status.Kernel, err)
		}
		if code := second.end(t); code != 0 {
			t.Errorf("the second daemon exited %d after SIGTERM, want 0", code)
		}
		s.keeps(t, "past the second daemon", true)
		s.release(t)
	})
}

// A daemon that asks for no kill switch and ran beside an owner leaves the owner's switch standing and closed once that owner is
// killed too, through its next passes and its stop, so the owner's next start finds it whole
func TestKilledOwnersKillSwitchOutlivesADaemonThatRanBesideIt(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, ownerCaps)
		s.read(t)
		file, err := os.ReadFile(s.owner.files.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		second := startInstance(t, "the second daemon", secondFiles(t, quickly+uplinkCaps, otherProtocol...), noFilter)
		if !second.runs(t) {
			t.Fatalf("the second daemon exited %d before it ran", second.status(t))
		}
		second.passes(t, 1)
		s.owner.kill(t, daemonTUN)
		if lock := locked(t); lock.Held {
			t.Errorf("past the owner's end the lock reads %+v, want none", lock)
		}
		second.passes(t, 3)
		s.keeps(t, "beside the daemon that ran beside the killed owner", false)
		if code := second.end(t); code != 0 {
			t.Errorf("the second daemon exited %d after SIGTERM, want 0", code)
		}
		s.keeps(t, "past that daemon", false)
		if n := strings.Count(second.said.String(), leftAlone); n != 1 {
			t.Errorf("the second daemon warned %d times of the kill switch it leaves, want once", n)
		}
		clears(t, s.owner.files, file)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("once the owner started again and stopped nothing arrives of the senders %q, want both to arrive", silent)
		}
	})
}

// A reload of a daemon that ran beside a killed owner, which begins to ask for the kill switch and is refused for another program's
// rule, leaves the owner's switch whole and lets the lock go, under the owner's protocol and under another, so the owner's next start
// finds both. Under the owner's protocol its stop deletes no rule and exits 1, since the host reaches its LAN by those rules ahead of the
// switch's.
func TestRefusedReloadLeavesAKilledOwnersKillSwitchAndTheLock(t *testing.T) {
	for _, test := range []struct {
		name  string
		pairs []string
		proto uint8
		// code is the exit status of the second daemon's stop
		code int
	}{
		{name: "same protocol", proto: kernel.DefaultProtocol, code: 1},
		{name: "other protocol", pairs: otherProtocol, proto: 201},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s := heldOwner(t)
				file, err := os.ReadFile(s.owner.files.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				f := secondFiles(t, quickly+uplinkCaps, test.pairs...)
				second := startInstance(t, "the second daemon", f, noFilter)
				if !second.runs(t) {
					t.Fatalf("the second daemon exited %d before it ran", second.status(t))
				}
				second.passes(t, 1)
				s.owner.kill(t, daemonTUN)
				second.passes(t, 2)
				s.keeps(t, "ahead of the reload", false)

				lookalikeOf(t, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, secondTUN, test.proto)
				rewrite(t, f.opts.configPath, quickly, quickly+sourcedKey, "fallback: uplink", "fallback: none")
				loads(t, f)
				if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status == http.StatusOK || !strings.Contains(answer, "5399") {
					t.Errorf("the reload beside another program's rule answered %d %q, want a refusal that names 5399", status, answer)
				}
				lookalikeOf(t, unix.RTM_DELRULE, 0, secondTUN, test.proto)
				second.passes(t, 3)
				if lock := locked(t); lock.Held {
					t.Errorf("past the refused reload the lock reads %+v, want none", lock)
				}
				s.keeps(t, "past the refused reload", false)
				before := dumpRules(t)
				if code := second.end(t); code != test.code {
					t.Errorf("the second daemon exited %d after SIGTERM, want %d", code, test.code)
				}
				if test.code != 0 {
					deletedNone(t, "past the second daemon", before)
				}
				s.keeps(t, "past the second daemon", false)
				clears(t, s.owner.files, file)
				if silent := s.end.silent(); len(silent) != 0 {
					t.Errorf("once the owner started again and stopped nothing arrives of the senders %q, want both to arrive", silent)
				}
			})
		})
	}
}

// A reload that begins to ask for the kill switch beside a killed owner's, and that is refused only once a pass has taken it up, has
// taken that switch over: the next pass under the file before deletes its chains and lets the lock go
func TestReloadRefusedPastItsPassTakesAKilledOwnersKillSwitchAway(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := heldOwner(t)
		file, err := os.ReadFile(s.owner.files.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		f := secondFiles(t, quickly+uplinkCaps, otherProtocol...)
		second := startInstance(t, "the second daemon", f, noFilter)
		if !second.runs(t) {
			t.Fatalf("the second daemon exited %d before it ran", second.status(t))
		}
		second.passes(t, 1)
		s.owner.kill(t, daemonTUN)
		second.passes(t, 2)
		s.keeps(t, "ahead of the reload", false)

		// each pass beside this rule writes all it has to and then fails, the reload's among them
		heal := takeOverlay(t)
		rewrite(t, f.opts.configPath, quickly, quickly+sourcedKey, "fallback: uplink", "fallback: none")
		loads(t, f)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status == http.StatusOK {
			t.Errorf("the reload whose pass fails answered %d %q, want a refusal", status, answer)
		}
		heal()
		waitTill(t, "the end of the killed owner's chains and of the lock", func() bool { return len(standingChains(t)) == 0 && !locked(t).Held })
		second.passes(t, 2)
		if code := second.end(t); code != 0 {
			t.Errorf("the second daemon exited %d after SIGTERM, want 0", code)
		}
		clears(t, s.owner.files, file)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("once the owner started again and stopped nothing arrives of the senders %q, want both to arrive", silent)
		}
	})
}

// A reload that begins to ask for the kill switch on a node that is down takes a killed owner's switch away, its chains and its rules,
// as the start of such a node does, so the host's traffic leaves again
func TestReloadWhileDownTakesAKilledOwnersKillSwitchAway(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := heldOwner(t)
		file, err := os.ReadFile(s.owner.files.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		f := secondFiles(t, quickly+uplinkCaps)
		second := startInstance(t, "the second daemon", f, noFilter)
		if !second.runs(t) {
			t.Fatalf("the second daemon exited %d before it ran", second.status(t))
		}
		second.passes(t, 1)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); status != http.StatusOK {
			t.Fatalf("precondition: the second daemon's down answered %d %q", status, answer)
		}
		s.owner.kill(t, daemonTUN)
		s.keeps(t, "ahead of the reload", false)
		rewrite(t, f.opts.configPath, "fallback: uplink", "fallback: none")
		loads(t, f)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
			t.Errorf("the reload of the node that is down answered %d %q", status, answer)
		}
		waitTill(t, "the end of the killed owner's chains and rules", func() bool {
			return len(standingChains(t))+len(switchRules(dumpRules(t))) == 0
		})
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("past the reload nothing arrives of the senders %q, want both to arrive", silent)
		}
		if code := second.end(t); code != 0 {
			t.Errorf("the second daemon exited %d after SIGTERM, want 0", code)
		}
		// the killed owner's antispoof chains still stand, and its next start and stop take them away with the table
		clears(t, s.owner.files, file)
	})
}

// writeOlderSwitch writes the kill switch as a version without an owner does: chains that end in its comment, here with no line that passes
// anything, and rules at 5445 and 5450
func writeOlderSwitch(t *testing.T, rules []kernel.DumpedRule) {
	t.Helper()
	var script strings.Builder
	fmt.Fprintf(&script, "add table inet %s; ", nftables.Table)
	for chain, hook := range map[string]string{"routed": "forward", "fallback": "postrouting", "output": "output"} {
		fmt.Fprintf(&script, "add chain inet %[1]s %[2]s { type filter hook %[3]s priority 0; }; add rule inet %[1]s %[2]s counter drop comment \"counter drop\"; ",
			nftables.Table, chain, hook)
	}
	nft(t, script.String())
	changeSwitchRules(t, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, rules)
}

// A daemon whose file asks for the kill switch holds the lock while its node is down. The switch an older version writes meanwhile stays
// whole and closed through that daemon's sweeps and its stop, whose log says once that it leaves the switch alone and how to delete it.
func TestDownOwnerLeavesAnOlderVersionsKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, quickly+ownerCaps)
		file, err := os.ReadFile(s.owner.files.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		s.read(t)
		rules := switchRules(s.rules)
		if status, answer := ask(t, s.owner.files.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); status != http.StatusOK {
			t.Fatalf("precondition: the owner's down answered %d %q", status, answer)
		}
		waitTill(t, "the end of the kill switch", func() bool { return len(standingChains(t))+len(switchRules(dumpRules(t))) == 0 })
		if lock := locked(t); !lock.Owned {
			t.Fatalf("precondition: past the down the lock reads %+v, want it owned", lock)
		}
		// held, so the older version's chains and rules stand whole ahead of the next sweep
		s.owner.hold(t)
		writeOlderSwitch(t, rules)
		s.first = s.end.next()
		s.read(t)
		s.owner.signal(t, syscall.SIGCONT)
		s.owner.passes(t, 3)
		s.keeps(t, "beside the node that is down", false)
		if code := s.owner.end(t); code != 0 {
			t.Errorf("the owner exited %d after SIGTERM, want 0", code)
		}
		s.keeps(t, "past its stop", false)
		if n := strings.Count(s.owner.said.String(), leftAlone); n != 1 || !strings.Contains(s.owner.said.String(), noMark) {
			t.Errorf("the owner warned %d times of the kill switch it leaves, want once with %q", n, noMark)
		}
		namesSwitchRules(t, s.owner.said.String(), rulesLeft)
		deleteSwitchRules(t)
		deleteSwitchChains(t)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("past the commands the stop gives nothing arrives of the senders %q, want both to arrive", silent)
		}
		// the commands leave the empty table, which the owner's next start and stop take away
		clears(t, s.owner.files, file)
	})
}

// A clean stop leaves no chain and no rule of the kill switch and no lock, so the host's traffic leaves again and the next start
// manages the switch at once
func TestCleanStopLeavesNothingOfTheKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, ownerCaps)
		for range 2 {
			s.read(t)
			if lock := locked(t); !lock.Owned {
				t.Errorf("beside the owner the lock reads %+v, want it owned", lock)
			}
			s.release(t)
			if chains, rules := standingChains(t), switchRules(dumpRules(t)); len(chains)+len(rules) != 0 {
				t.Errorf("the stop left the kill switch's chains %q and rules %+v, want none", chains, rules)
			}
			if lock := locked(t); lock.Held {
				t.Errorf("the stop left the lock %+v, want none", lock)
			}
			s.owner = startInstance(t, "the next start", s.owner.files, "")
			if !s.owner.runs(t) {
				t.Fatalf("the next start exited %d before it ran", s.owner.status(t))
			}
			s.first = s.end.next()
		}
		s.release(t)
	})
}

// A start that asks for no kill switch deletes one whose owner is gone and lets the lock go while it runs, so another daemon may
// manage a switch of its own
func TestKillSwitchIsFreeOnceAPassDeletedIt(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, ownerCaps)
		s.read(t)
		s.owner.kill(t, daemonTUN)
		f := s.owner.files
		rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
		next := startInstance(t, "the next start", f, "")
		if !next.runs(t) {
			t.Fatalf("the next start exited %d before it ran", next.status(t))
		}
		waitTill(t, "the end of the kill switch and its lock", func() bool {
			return len(standingChains(t))+len(switchRules(dumpRules(t))) == 0 && !locked(t).Held
		})
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("once the switch is gone nothing arrives of the senders %q, want both to arrive", silent)
		}
		other := startInstance(t, "the other daemon", secondFiles(t, leafCaps, otherProtocol...), noFilter)
		if !other.runs(t) {
			t.Fatalf("the other daemon exited %d before it ran, want it to manage the free switch", other.status(t))
		}
		if got := standingChains(t); len(got) != len(switchNames) || !locked(t).Owned {
			t.Errorf("the other daemon runs with the kill switch's chains %q and the lock %+v, want three chains and the lock", got, locked(t))
		}
		for _, i := range []*instance{other, next} {
			if code := i.end(t); code != 0 {
				t.Errorf("%s exited %d after SIGTERM, want 0", i.name, code)
			}
		}
	})
}

// SIGKILL leaves the kill switch closed and the lock free, and the next start on the same file takes the switch over as it stands, time
// after time
func TestKilledOwnersKillSwitchIsTakenOverWhole(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, ownerCaps)
		s.read(t)
		for n := 1; n <= 3; n++ {
			s.owner.kill(t, daemonTUN)
			if lock := locked(t); lock.Held {
				t.Errorf("past SIGKILL %d the lock reads %+v, want none", n, lock)
			}
			s.keeps(t, fmt.Sprintf("past SIGKILL %d", n), false)
			s.owner = startInstance(t, fmt.Sprintf("start %d", n+1), s.owner.files, "")
			if !s.owner.runs(t) {
				t.Fatalf("start %d exited %d before it ran, want it to take the switch over", n+1, s.owner.status(t))
			}
			s.keeps(t, fmt.Sprintf("beside start %d", n+1), false)
			if lock := locked(t); !lock.Owned {
				t.Errorf("beside start %d the lock reads %+v, want it owned", n+1, lock)
			}
		}
		s.release(t)
	})
}

// lastLine is the kill switch's last line in a listing of one of its chains, with its handle
var lastLine = regexp.MustCompile(`drop comment "counter drop[^"]*" # handle (\d+)`)

// age gives the last line of each of the kill switch's chains the comment of a version without an owner. That version takes no lock,
// so to a start its switch looks the same whether or not it still runs.
func age(t *testing.T) {
	t.Helper()
	endChains(t, `counter drop comment "counter drop"`)
}

// endChains puts end in place of the last line of each of the kill switch's chains, which carries its mark
func endChains(t *testing.T, end string) {
	t.Helper()
	var script strings.Builder
	for _, chain := range switchNames {
		listing, err := exec.Command("nft", "-a", "list", "chain", "inet", nftables.Table, chain).Output()
		if err != nil {
			t.Fatalf("list the chain %s: %v", chain, err)
		}
		line := lastLine.FindSubmatch(listing)
		if line == nil {
			t.Fatalf("precondition: the chain %s holds no last line of the kill switch:\n%s", chain, listing)
		}
		fmt.Fprintf(&script, "replace rule inet %s %s handle %s %s; ", nftables.Table, chain, line[1], end)
	}
	nft(t, script.String())
}

// deleteSwitchChains deletes the kill switch's chains as the log tells an operator to, and leaves its rules
func deleteSwitchChains(t *testing.T) {
	t.Helper()
	for _, chain := range []string{"routed", "fallback", "output"} {
		nft(t, fmt.Sprintf("delete chain inet %s %s", nftables.Table, chain))
	}
}

// recovers deletes the kill switch's chains and starts the owner's daemon once more on file
func (s *heldSwitch) recovers(t *testing.T, file []byte) {
	t.Helper()
	deleteSwitchChains(t)
	clears(t, s.owner.files, file)
	if silent := s.end.silent(); len(silent) != 0 {
		t.Errorf("past the recovery nothing arrives of the senders %q, want both to arrive", silent)
	}
}

// A kill switch without this version's mark stays standing and closed at every start. One that asks for the switch is refused with the
// way out, and changes nothing. One that asks for none warns once and runs, and its stop leaves every rule too, with the exit status 1
// where it had rules to withdraw. Past the way out the first file starts again.
func TestUnmarkedKillSwitchStaysWholeAtEveryStart(t *testing.T) {
	for _, test := range []struct {
		name string
		// next makes the owner's files those of the next start
		next    func(*testing.T, *daemonFiles)
		refused bool
		// code is the exit status of one that runs, once SIGTERM ends it
		code int
	}{
		{name: "asks for the switch", next: func(*testing.T, *daemonFiles) {}, refused: true},
		{name: "asks for the switch, taken down", next: takeDown, refused: true},
		{name: "asks for none, taken down", next: func(t *testing.T, f *daemonFiles) {
			rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
			takeDown(t, f)
		}, code: 1},
		{name: "no cap.table", next: withoutTable},
		{name: "asks for none", next: func(t *testing.T, f *daemonFiles) {
			rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
		}, code: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s := startOwner(t, quickly+ownerCaps)
				f := s.owner.files
				file, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				s.owner.kill(t, daemonTUN)
				age(t)
				s.read(t)
				f.drained(t)
				dialed := f.dials.Load()
				test.next(t, f)
				next := startInstance(t, "the next start", f, "")
				if test.refused {
					if next.runs(t) {
						t.Error("the next start runs, want it refused")
						next.end(t)
					} else if code := next.status(t); code != 1 {
						t.Errorf("the next start exited %d, want 1", code)
					}
					for _, want := range []string{noMark, "nft delete chain inet ranet3 routed, nft delete chain inet ranet3 fallback and nft delete chain inet ranet3 output"} {
						if !strings.Contains(next.said.String(), want) {
							t.Errorf("the next start did not say %q", want)
						}
					}
					f.drained(t)
					if sent := f.dials.Load() - dialed; sent != 0 {
						t.Errorf("the refused start sent its peer %d datagrams, want none", sent)
					}
					s.keeps(t, "past the refused start", true)
					if got := listed(); got != s.table {
						t.Errorf("past the refused start the table is\n%s\nwant\n%s", got, s.table)
					}
				} else {
					if !next.runs(t) {
						t.Fatalf("the next start exited %d before it ran, want it to run beside the switch", next.status(t))
					}
					if !strings.HasPrefix(test.name, "no cap.table") {
						next.passes(t, 3)
					}
					s.keeps(t, "beside the next start", true)
					if code := next.end(t); code != test.code {
						t.Errorf("the next start exited %d after SIGTERM, want %d", code, test.code)
					}
					s.keeps(t, "past the next start", false)
					deletedNone(t, "past the next start", ownerRules(s.rules))
					if n := strings.Count(next.said.String(), leftAlone); n != 1 || !strings.Contains(next.said.String(), noMark) {
						t.Errorf("the next start warned %d times of the kill switch it leaves, want once with %q", n, noMark)
					}
				}
				if lock := locked(t); lock.Held {
					t.Errorf("past the next start the lock reads %+v, want none", lock)
				}
				s.recovers(t, file)
			})
		})
	}
}

// Where the kill switch loses this version's mark under a running owner, that owner changes neither its chains nor its rules any more.
// Its status says that the switch does not hold and why, its log says once that it leaves the switch alone, a reload that announces a
// further prefix changes nothing of it, and the stop exits 1 and leaves it closed with every other rule until somebody does what the
// stop's log says.
func TestOwnerLeavesAKillSwitchThatLostItsMark(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, quickly+ownerCaps)
		f := s.owner.files
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		age(t)
		s.read(t)
		unheld := func() bool {
			status, err := s.owner.socket.Status()
			return err == nil && status.Kernel.Exit != nil && status.Kernel.Exit.Fallback != nil &&
				status.Kernel.Exit.Fallback.State == string(kernel.FallbackNotHolding) && strings.Contains(status.Kernel.Exit.Fallback.Reason, noMark) &&
				strings.Contains(status.Kernel.Exit.Fallback.Reason, "the rules at 5450 and 5445 stay as they are")
		}
		waitTill(t, "a status that says the switch does not hold", unheld)
		rewrite(t, f.opts.configPath, "announce: [198.51.100.0/24]", "announce: [198.51.100.0/24, 198.18.0.0/24]")
		loads(t, f)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK || !strings.Contains(answer, noMark) {
			t.Errorf("the reload answered %d %q, want it taken with an answer that says the kill switch %s", status, answer, noMark)
		}
		s.owner.passes(t, 3)
		if got := standingChains(t); !slices.Equal(got, s.chains) || listedSwitch(t) != switchOf(s.table) {
			t.Errorf("past the reload the kill switch is\n%s\nwant\n%s", listedSwitch(t), switchOf(s.table))
		}
		if !unheld() {
			t.Error("past the reload the status no longer says that the switch does not hold")
		}
		if got, want := switchRules(dumpRules(t)), switchRules(s.rules); !slices.Equal(got, want) {
			t.Errorf("past the reload the rules at 5445 and 5450 are %+v, want %+v", got, want)
		}
		before := dumpRules(t)
		if code := s.owner.end(t); code != 1 {
			t.Errorf("the owner exited %d after SIGTERM, want 1, since it withdrew nothing", code)
		}
		if got := listedSwitch(t); got != switchOf(s.table) {
			t.Errorf("past the stop the kill switch is\n%s\nwant\n%s", got, switchOf(s.table))
		}
		if got, want := switchRules(dumpRules(t)), switchRules(s.rules); !slices.Equal(got, want) {
			t.Errorf("past the stop the rules at 5445 and 5450 are %+v, want %+v", got, want)
		}
		deletedNone(t, "past the stop", before)
		for _, leak := range s.end.leaks(t, s.first) {
			t.Errorf("past the stop %s", leak)
		}
		if n := strings.Count(s.owner.said.String(), leftAlone); n != 1 {
			t.Errorf("the owner warned %d times of the kill switch it leaves, want once", n)
		}
		namesSwitchRules(t, s.owner.said.String(), allLeft)
		// what the stop says to do opens the host
		deleteSwitchRules(t)
		deleteSwitchChains(t)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("past the commands the stop gives nothing arrives of the senders %q, want both to arrive", silent)
		}
		clears(t, f, file)
	})
}

// With cap.table.sourced a reload beside an older version's kill switch is refused, also where the file in force asks for the switch
// already. The answer names that switch, the file in force stays, and neither the chains nor the rules at 5445 and 5450 change.
func TestSourcedReloadBesideAnUnmarkedKillSwitchIsRefused(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, quickly+sourcedKey+ownerCaps)
		f := s.owner.files
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		age(t)
		s.read(t)
		waitTill(t, "the warning of the kill switch the owner leaves", func() bool { return strings.Contains(s.owner.said.String(), leftAlone) })
		rewrite(t, f.opts.configPath, "announce: [198.51.100.0/24]", "announce: [198.51.100.0/24, 198.18.0.0/24]")
		loads(t, f)
		status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{})
		if n := strings.Count(answer, noMark); status == http.StatusOK || n != 1 {
			t.Errorf("the reload answered %d and names the older kill switch %d times, want it refused and named once:\n%s", status, n, answer)
		}
		s.owner.passes(t, 3)
		if got := standingChains(t); !slices.Equal(got, s.chains) || listedSwitch(t) != switchOf(s.table) {
			t.Errorf("past the refused reload the kill switch is\n%s\nwant\n%s", listedSwitch(t), switchOf(s.table))
		}
		if got, want := switchRules(dumpRules(t)), switchRules(s.rules); !slices.Equal(got, want) {
			t.Errorf("past the refused reload the rules at 5445 and 5450 are %+v, want %+v", got, want)
		}
		for _, leak := range s.end.leaks(t, s.first) {
			t.Errorf("past the refused reload %s", leak)
		}
		// the owner takes its switch up again on the file it kept, so 5445 lets out what that file announces alone
		deleteSwitchChains(t)
		waitTill(t, "the owner's kill switch", func() bool { return len(standingChains(t)) == len(switchNames) })
		s.owner.passes(t, 2)
		if got, want := switchRules(dumpRules(t)), switchRules(s.rules); !slices.Equal(got, want) {
			t.Errorf("past the older kill switch the rules at 5445 and 5450 are %+v, want those of the file in force, %+v", got, want)
		}
		if code := s.owner.end(t); code != 0 {
			t.Errorf("the owner exited %d after SIGTERM, want 0", code)
		}
		clears(t, f, file)
	})
}

// Once an operator deletes the chains that took the place of a running owner's kill switch, as the log says to, that owner writes its
// switch again and brings the switch's rules to the file it took meanwhile
func TestOwnerTakesItsKillSwitchUpAgainPastAnUnmarkedOne(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, quickly+ownerCaps)
		f := s.owner.files
		age(t)
		s.read(t)
		waitTill(t, "the warning of the kill switch the owner leaves", func() bool { return strings.Contains(s.owner.said.String(), leftAlone) })
		rewrite(t, f.opts.configPath, "announce: [198.51.100.0/24]", "announce: [198.51.100.0/24, 198.18.0.0/24]")
		loads(t, f)
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
			t.Errorf("the reload answered %d %q", status, answer)
		}
		s.owner.passes(t, 2)
		deleteSwitchChains(t)
		waitTill(t, "the owner's kill switch with the rule of the prefix it announces since", func() bool {
			return len(standingChains(t)) == len(switchNames) && slices.ContainsFunc(switchRules(dumpRules(t)), func(rule kernel.DumpedRule) bool {
				return rule.Priority == 5445 && rule.To.String() == "198.18.0.0/24"
			})
		})
		if n := strings.Count(s.owner.said.String(), leftAlone); n != 1 {
			t.Errorf("the owner warned %d times of the kill switch it left, want once", n)
		}
		s.release(t)
	})
}

// switchOf is the kill switch's chains in a listing of the table, each whole
func switchOf(listing string) string {
	return strings.Join(regexp.MustCompile(`(?ms)^\tchain (?:fallback|output|routed) \{.*?^\t\}$`).FindAllString(listing, -1), "\n")
}

// listedSwitch is switchOf the table as it stands
func listedSwitch(t *testing.T) string {
	t.Helper()
	return switchOf(listed())
}

// Where another program's rule keeps the kill switch from being deleted after a reload that no longer asks for it, its owner keeps the
// lock, so a second daemon that asks is refused. The pass that deletes the switch once that rule is gone lets the lock go.
func TestOwnerHoldsTheLockUntilItsKillSwitchIsDeleted(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, quickly+ownerCaps)
		s.read(t)
		nft(t, fmt.Sprintf("add chain inet %[1]s other; add rule inet %[1]s other iifname @forwarded accept", nftables.Table))
		f := s.owner.files
		rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
			t.Fatalf("the reload that no longer asks for the kill switch answered %d %q", status, answer)
		}
		waitTill(t, "a delete of the kill switch that fails", func() bool {
			return strings.Contains(s.owner.said.String(), `msg="kernel could not delete a kill switch`)
		})
		s.owner.passes(t, 2)
		if got := standingChains(t); !slices.Equal(got, s.chains) || !locked(t).Owned {
			t.Errorf("past the failed delete the kill switch's chains are %q with the lock %+v, want %q and the lock owned", got, locked(t), s.chains)
		}
		files := secondFiles(t, leafCaps, otherProtocol...)
		startInstance(t, "the second daemon", files, noFilter).turnedAway(t, ownedElsewhere)
		nft(t, fmt.Sprintf("delete chain inet %s other", nftables.Table))
		waitTill(t, "the end of the kill switch and its lock", func() bool { return len(standingChains(t)) == 0 && !locked(t).Held })
		again := startInstance(t, "the second daemon's next start", files, noFilter)
		if !again.runs(t) {
			t.Fatalf("the second daemon's next start exited %d before it ran, want it to manage the free switch", again.status(t))
		}
		for _, i := range []*instance{again, s.owner} {
			if code := i.end(t); code != 0 {
				t.Errorf("%s exited %d after SIGTERM, want 0", i.name, code)
			}
		}
	})
}

// Another program's flush of the ruleset takes the kill switch's chains and leaves the lock, so a second daemon that asks is refused
// and the owner writes its chains again. The test says nothing of what leaves between the two.
func TestFlushedRulesetLeavesTheKillSwitchToItsOwner(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, ownerCaps)
		s.read(t)
		// held, the owner writes nothing back until the second daemon has been refused
		s.owner.hold(t)
		nft(t, "flush ruleset")
		if got, lock := standingChains(t), locked(t); len(got) != 0 || !lock.Owned {
			t.Errorf("the flush left the kill switch's chains %q and the lock %+v, want no chain and the lock owned", got, lock)
		}
		startInstance(t, "the second daemon", secondFiles(t, leafCaps), "").turnedAway(t, ownedElsewhere)
		s.owner.signal(t, syscall.SIGCONT)
		waitTill(t, "the owner's chains", func() bool { return len(standingChains(t)) == len(switchNames) })
		s.first = s.end.next()
		s.read(t)
		s.release(t)
	})
}

// A lock table that no socket owns refuses a start that asks for the kill switch and names the delete that clears it
func TestLockWithoutAnOwnerRefusesAStart(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		f := writeDaemon(t, leafCaps)
		nft(t, "add table inet "+lockTable)
		startInstance(t, "the start", f, "").turnedAway(t, "nft delete table inet "+lockTable)
		if got := standingChains(t); len(got) != 0 {
			t.Errorf("the refused start left the kill switch's chains %q, want none", got)
		}
		nft(t, "delete table inet "+lockTable)
		next := startInstance(t, "the next start", f, "")
		if !next.runs(t) {
			t.Fatalf("the next start exited %d before it ran", next.status(t))
		}
		if code := next.end(t); code != 0 {
			t.Errorf("the next start exited %d after SIGTERM, want 0", code)
		}
	})
}

// A stop of a second daemon that ends at its sourced part, and a down over its control socket that does, say nothing of a kill switch of
// their own beside a live owner's, which stays standing and closed
func TestSecondDaemonsCutShortStopNamesNoKillSwitchOfItsOwn(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := heldOwner(t)
		f := secondFiles(t, sourcedKey+uplinkCaps, otherProtocol...)
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		second := startInstance(t, "the second daemon", f, noFilter)
		if !second.runs(t) {
			t.Fatalf("the second daemon exited %d before it ran", second.status(t))
		}
		// 201 is otherProtocol's
		lookalikeOf(t, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, secondTUN, 201)
		if _, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); strings.Contains(answer, "kill switch") {
			t.Errorf("the second daemon's down answered %q, want no kill switch in it", answer)
		}
		if code := second.end(t); code != 1 {
			t.Errorf("the second daemon, whose stop another program's rule at 5399 cuts short, exited %d, want 1", code)
		}
		lookalikeOf(t, unix.RTM_DELRULE, 0, secondTUN, 201)
		s.keeps(t, "past the second daemon", true)
		if strings.Contains(second.said.String(), "its kill switch") {
			t.Error("the second daemon speaks of a kill switch of its own")
		}
		if n := strings.Count(second.said.String(), ownedElsewhere); n != 1 {
			t.Errorf("the second daemon said %d times that %s, want once", n, ownedElsewhere)
		}
		s.release(t)
		clears(t, f, file)
	})
}
