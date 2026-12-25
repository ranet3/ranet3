// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// lookalike asks the kernel with kind to add or delete another program's rule that looks like the reconciler's jump of tun
// ingress at 5399 but for the protocol it selects
func lookalike(t *testing.T, kind, flags uint16) {
	t.Helper()
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// struct fib_rule_hdr
	body := []byte{unix.AF_INET6, 0, 0, 0, unix.RT_TABLE_UNSPEC, 0, 0, unix.FR_ACT_GOTO, 0, 0, 0, 0}
	body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, 5399)
	body = netlink.PutAttrU32(body, unix.FRA_GOTO, 5410)
	body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{kernel.DefaultProtocol})
	body = netlink.PutAttrU32(body, unix.FRA_FWMARK, 0)
	body = netlink.PutAttrU32(body, unix.FRA_FWMASK, ^uint32(0))
	body = netlink.PutAttrString(body, unix.FRA_IIFNAME, daemonTUN)
	body = netlink.PutAttr(body, unix.FRA_IP_PROTO, []byte{unix.IPPROTO_TCP})
	if _, err := conn.Execute(kind, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags, body); err != nil {
		t.Fatalf("ask for the other program's rule at 5399 with %d: %v", kind, err)
	}
}

// holdsRule is whether rules hold one of the reconciler's protocol at priority
func holdsRule(rules []kernel.DumpedRule, priority uint32) bool {
	return slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == kernel.DefaultProtocol && rule.Priority == priority
	})
}

// dumpRules is every policy rule of the namespace
func dumpRules(t *testing.T) []kernel.DumpedRule {
	t.Helper()
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// stopAtItsSourcedPart starts f's daemon, adds the lookalike and sends SIGTERM, so the withdrawal ends at its sourced part. It
// fails t unless the daemon exits 1, warns of the kill switch it leaves, and leaves it with the lookalike, the sourced refusal
// at 5404 and the ordinary one at 5450.
func stopAtItsSourcedPart(t *testing.T, f *daemonFiles, logged *lockedLog) {
	t.Helper()
	var bus atomic.Pointer[events.Bus]
	code := admitted(t, f, watched(&bus), &bus, kernel.FallbackHolding)
	lookalike(t, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 1 {
		t.Fatalf("the daemon whose withdrawal ended at its sourced part exited %d, want 1", got)
	}
	if !strings.Contains(logged.String(), `level=WARN msg="kernel is leaving its kill switch after the sourced withdrawal failed"`) {
		t.Errorf("the stop logged no warning of the kill switch it leaves:\n%s", logged.String())
	}
	if got := switchChains(t); len(got) != 3 {
		t.Fatalf("the stop left the kill switch's chains %q, want three", got)
	}
	rules := dumpRules(t)
	for _, priority := range []uint32{5399, 5404, 5450} {
		if !holdsRule(rules, priority) {
			t.Fatalf("the stop left no rule at %d: %+v", priority, rules)
		}
	}
}

// counted matches the packets and bytes an nft listing gives for a line
var counted = regexp.MustCompile(`packets \d+ bytes \d+`)

// standing dumps all an earlier start left and no refused start may touch: the table with the handles of its chains, sets and
// lines but without their counts, every policy rule, and how many routes of the reconciler's protocol there are
func standing(t *testing.T) string {
	t.Helper()
	listing, err := exec.Command("nft", "-a", "list", "table", "inet", nftables.Table).CombinedOutput()
	if err != nil {
		t.Fatalf("list the table %s: %v\n%s", nftables.Table, err, listing)
	}
	return fmt.Sprintf("%s%+v\n%d routes", counted.ReplaceAll(listing, []byte("counted")), dumpRules(t), ownRoutes(t))
}

// A start refused at any part before its first pass leaves the kill switch, the sourced filter and every rule as an earlier
// stop that ended at its sourced part left them. One refused beside the other program's rule that ended that stop names the
// switch and the way past the refusal. Once nothing refuses a start any more, the next one takes the switch over.
func TestDaemonRefusedStartLeavesTheKillSwitchAndTheRules(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := warnLog(t)
		f := writeDaemon(t, sourcedNone+exitCaps)
		was := before(t)
		stopAtItsSourcedPart(t, f, logged)
		left := standing(t)
		refuse := func(part string, opts options, s stages, wants ...string) {
			t.Helper()
			kept, logs := f.opts, len(logged.String())
			f.opts = opts
			code := exited(t, runAsync(f, s))
			f.opts = kept
			said := logged.String()[logs:]
			if code != 1 {
				t.Errorf("a start refused at %s exited %d, want 1", part, code)
			}
			for _, want := range wants {
				if !strings.Contains(said, want) {
					t.Errorf("a start refused at %s logged\n%s\nwant a refusal holding %q", part, said, want)
				}
			}
			if got := standing(t); got != left {
				t.Errorf("a start refused at %s left\n%s\nwant what it found\n%s", part, got, left)
			}
		}
		refuse("the sourced check", f.opts, unforced(production), "kernel: sourced priority 5399 has an unexpected occupant",
			`, and a kill switch stands, nftables table inet ranet3 chains fallback, output and routed, which a start without cap.table.sourced takes over or deletes"`)
		lookalike(t, unix.RTM_DELRULE, 0)
		left = standing(t)
		for _, part := range startParts {
			opts, s := f.opts, unforced(production)
			want, release := refuseAt(t, &opts, &s, part)
			refuse(part, opts, s, want)
			release()
		}
		var again atomic.Pointer[events.Bus]
		stopRetiring(t, f, admitted(t, f, watched(&again), &again, kernel.FallbackHolding))
		leftNothing(t, f, was)
	})
}

// A start refused once it has built the node of a node taken down deletes the kill switch an earlier stop left and no rule, so
// 5450 stays, since no pass ran. Without the flag and the refusal the next start writes the switch again.
func TestDaemonRefusedStartOfANodeTakenDownDeletesTheKillSwitchAndNoRule(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := warnLog(t)
		f := writeDaemon(t, sourcedNone+exitCaps)
		was := before(t)
		stopAtItsSourcedPart(t, f, logged)
		lookalike(t, unix.RTM_DELRULE, 0)
		flag := filepath.Join(f.opts.stateDir, "down")
		if err := os.WriteFile(flag, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		ruled := dumpRules(t)
		s := unforced(production)
		want, release := refuseAt(t, &f.opts, &s, "exit")
		if code := exited(t, runAsync(f, s)); code != 1 || !strings.Contains(logged.String(), want) {
			t.Errorf("the start exited %d, want 1 with the refusal %q:\n%s", code, want, logged.String())
		}
		release()
		if got := switchChains(t); len(got) != 0 {
			t.Errorf("the refused start left the kill switch's chains %q, want none", got)
		}
		if got := dumpRules(t); !slices.Equal(got, ruled) {
			t.Errorf("the refused start left the rules %+v, want %+v", got, ruled)
		}
		if err := os.Remove(flag); err != nil {
			t.Fatal(err)
		}
		var again atomic.Pointer[events.Bus]
		stopRetiring(t, f, admitted(t, f, watched(&again), &again, kernel.FallbackHolding))
		leftNothing(t, f, was)
	})
}

// Each start that gets past a sourced refusal does with the kill switch left there what the routing page says of it. With the
// other program's rule gone, the same file takes the switch over. Beside that rule a file without the sourced key does too, one
// that also asks for no switch deletes it, and so does a node that is down. None of the three touches a sourced rule. Behind each
// of them the first file starts again once that rule is gone, and retires the sourced rules once its key is.
func TestDaemonStartPastASourcedRefusalKeepsOrDeletesTheKillSwitch(t *testing.T) {
	keyless := strings.NewReplacer(sourcedKey, "")
	for _, test := range []struct {
		name string
		// healed says the other program's rule goes first, and down that the node was taken down
		healed, down bool
		// file makes the next start's file of the one that was refused
		file func(string) string
		// keeps says the switch and the rule 5450 behind it outlive the next start
		keeps bool
	}{
		{name: "the other rule gone", healed: true, file: strings.Clone, keeps: true},
		{name: "no sourced key", file: keyless.Replace, keeps: true},
		{name: "no sourced key and no switch asked for", file: strings.NewReplacer(sourcedKey, "", "fallback: none", "fallback: uplink").Replace},
		{name: "no sourced key and the node down", down: true, file: keyless.Replace},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				logged := warnLog(t)
				f := writeDaemon(t, sourcedNone)
				was := before(t)
				stopAtItsSourcedPart(t, f, logged)
				if test.healed {
					lookalike(t, unix.RTM_DELRULE, 0)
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
				chains := switchChains(t)
				// 5400 is an ordinary rule between the sourced ones
				sourced := func() []kernel.DumpedRule {
					return slices.DeleteFunc(dumpRules(t), func(rule kernel.DumpedRule) bool {
						return rule.Priority < 5399 || rule.Priority == 5400 || rule.Priority > 5404
					})
				}
				ruled := sourced()
				var bus atomic.Pointer[events.Bus]
				code := runAsync(f, watched(&bus))
				waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
				if test.keeps {
					if got := switchChains(t); !slices.Equal(got, chains) || !holdsRule(dumpRules(t), 5450) {
						t.Errorf("the start runs the kill switch's chains %q, want %q taken over and the rule 5450 kept", got, chains)
					}
				} else {
					waitTill(t, "the end of the kill switch", func() bool { return len(switchChains(t)) == 0 && !holdsRule(dumpRules(t), 5450) })
				}
				if got := sourced(); !test.healed && !slices.Equal(got, ruled) {
					t.Errorf("the start without the sourced key left the sourced rules %+v, want %+v", got, ruled)
				}
				signalSelf(t, syscall.SIGTERM)
				if got := exited(t, code); got != 0 {
					t.Errorf("the start past the refusal exited %d after SIGTERM", got)
				}
				if !test.healed {
					lookalike(t, unix.RTM_DELRULE, 0)
				}
				if test.down {
					if err := os.Remove(flag); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(f.opts.configPath, file, 0o600); err != nil {
					t.Fatal(err)
				}
				var again atomic.Pointer[events.Bus]
				stopRetiring(t, f, admitted(t, f, watched(&again), &again, kernel.FallbackHolding))
				leftNothing(t, f, was)
			})
		})
	}
}
