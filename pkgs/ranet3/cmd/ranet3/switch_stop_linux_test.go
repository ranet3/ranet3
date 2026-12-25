// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

var (
	// lanExit is leafCaps with the service at inboundPort and with the uplink's networks in lan, since they lie outside the ranges a kill
	// switch passes by itself
	lanExit = fmt.Sprintf("%s    inbound: [%d/tcp]\n    lan: [%s, %s]\n", leafCaps, inboundPort, uplinkAddress.Masked(), uplinkAddress6.Masked())
	// lanCaps is ownerCaps with lanExit and a pass a second
	lanCaps = quickly + lanExit + strings.TrimPrefix(ownerCaps, leafCaps)
)

// stops are the ways a daemon is asked to withdraw what it holds in the kernel
var stops = []string{"SIGTERM", "ranet3 down", "ranet3 disable reconciler"}

// serveInbound listens at inboundPort until the test ends
func serveInbound(t *testing.T) {
	t.Helper()
	netnstest.OutsideAutomaticRange(t, inboundPort)
	service, err := net.Listen("tcp4", netip.AddrPortFrom(netip.IPv4Unspecified(), inboundPort).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
}

// unmarkedChains is each of the kill switch's chains whose last line has the comment an older version writes, with nothing behind it
func unmarkedChains(t *testing.T) []string {
	t.Helper()
	return slices.DeleteFunc(chainsHeld(t, switchNames...), func(chain string) bool {
		listing, err := exec.Command("nft", "list", "chain", "inet", nftables.Table, chain).Output()
		if err != nil {
			t.Fatalf("list the chain %s: %v", chain, err)
		}
		return !strings.Contains(string(listing), "drop comment \"counter drop\"\n")
	})
}

// stopsBeside asks s's daemon, which leaves alone the kill switch that stands, to withdraw by stop. The switch has an older version's
// chains where unmarked and none otherwise, and the daemon holds the lock where asks. It fails t unless the host reaches its LAN beside
// the daemon and past the stop, every chain and rule stands past the stop as it stood ahead of it, and what the daemon logs to do then
// opens the host. A daemon that asks for no switch leaves the host's service at inboundPort answering beyond the LAN too, both times.
// The rules of one that asks answer nothing there while its own switch does not hold.
func (s *heldSwitch) stopsBeside(t *testing.T, stop string, unmarked, asks bool) {
	t.Helper()
	waitTill(t, "the warning of the kill switch the daemon leaves", func() bool { return strings.Contains(s.owner.said.String(), leftAlone) })
	s.owner.passes(t, 3)
	want := []string{}
	if unmarked {
		want = switchNames
	}
	if got, all := unmarkedChains(t), chainsHeld(t, switchNames...); !slices.Equal(got, want) || !slices.Equal(all, want) {
		t.Fatalf("precondition: the chains %q stand, and an older version's last line in %q, want %q in both", all, got, want)
	}
	if lock := locked(t); lock.Owned != asks {
		t.Fatalf("precondition: the lock reads %+v, want it owned %v", lock, asks)
	}
	rules := dumpRules(t)
	for _, family := range []kernel.Family{kernel.FamilyIPv4, kernel.FamilyIPv6} {
		for _, priority := range []uint32{5410, 5450} {
			if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
				return rule.Family == family && rule.Priority == priority && (priority == 5410 || rule.IIF == "lo")
			}) {
				t.Fatalf("precondition: no rule at %d stands in %s ahead of the stop: %+v", priority, family, rules)
			}
		}
	}
	answers := func(when string) {
		t.Helper()
		if asks {
			s.end.reachesLAN(t, when)
			return
		}
		s.end.reaches(t, when, inboundPort)
	}
	answers("beside the daemon")
	table := listedSwitch(t)

	ends, failed := stop == "SIGTERM", "every other rule and route as they stand"
	if ends {
		if code := s.owner.end(t); code != 1 {
			t.Errorf("the daemon exited %d after SIGTERM, want 1, since it withdrew nothing", code)
		}
	} else {
		path, request := control.PathDown, &control.Request{}
		if stop == "ranet3 disable reconciler" {
			path, request = control.PathDisable, &control.Request{Subsystem: control.SubsystemReconciler}
		}
		if status, answer := ask(t, s.owner.files.opts.controlPath, http.MethodPost, path, request); status != http.StatusOK {
			t.Fatalf("%s was answered %d %q", stop, status, answer)
		}
		// the answer comes ahead of the withdrawal
		s.owner.passes(t, 3)
		failed = "kernel could not withdraw everything it was asked to stop holding, retrying"
	}
	answers("past " + stop)
	if got := listedSwitch(t); got != table {
		t.Errorf("past %s the kill switch is\n%s\nwant\n%s", stop, got, table)
	}
	deletedNone(t, "past "+stop, rules)
	if unmarked {
		for _, leak := range s.end.leaks(t, s.first) {
			t.Errorf("past %s %s", stop, leak)
		}
	}
	for _, said := range []string{failed, "ip -4 rule del priority 5450 protocol 155 iif lo unreachable", "ip -6 rule del priority 5450 protocol 155 iif lo unreachable"} {
		if !strings.Contains(s.owner.said.String(), said) {
			t.Errorf("past %s the daemon did not say %q", stop, said)
		}
	}

	if unmarked {
		deleteSwitchChains(t)
	}
	// a daemon that runs and holds the lock takes the rules itself once no chain stands
	if ends || !asks {
		deleteSwitchRules(t)
	}
	if !ends {
		waitTill(t, "the withdrawal of the other rules", func() bool {
			return !slices.ContainsFunc(ownerRules(dumpRules(t)), func(rule kernel.DumpedRule) bool { return rule.Priority < 32764 })
		})
	}
	if silent := s.end.silent(); len(silent) != 0 {
		t.Errorf("past the commands the daemon gives nothing arrives of the senders %q, want both to arrive", silent)
	}
	if !ends {
		if code := s.owner.end(t); code != 0 {
			t.Errorf("past its withdrawal the daemon exited %d after SIGTERM, want 0", code)
		}
	}
}

// A daemon that leaves alone a kill switch's rules that no process manages takes away nothing the host's own traffic rests on ahead of
// 5450, neither beside them nor as it is asked to withdraw. So the host keeps its LAN, and answers for a service inbound listed. The
// rules are left with an older version's chains, which came in place of a running daemon's or which that version left as it was
// killed, or alone, as where a reload of the host's firewall flushes a killed run's chains. Behind a killed run the daemon's file asks
// for no kill switch, under the same cap.table.proto.
func TestStopBesideAKillSwitchItLeavesKeepsTheLAN(t *testing.T) {
	for _, test := range []struct {
		name             string
		killed, unmarked bool
		// exit is the next start's in place of lanExit
		exit  string
		stops []string
	}{
		{name: "an older version's chains in place of its own", unmarked: true, exit: lanExit, stops: stops},
		{name: "a killed older version's chains", killed: true, unmarked: true, exit: uplinkCaps, stops: stops},
		{name: "a killed run's rules alone", killed: true, exit: uplinkCaps, stops: stops},
		{name: "a killed older version's chains, no cap.exit", killed: true, unmarked: true, exit: "\n", stops: stops[:1]},
		{name: "a killed run's rules alone, no cap.exit", killed: true, exit: "\n", stops: stops[:1]},
	} {
		for _, stop := range test.stops {
			t.Run(test.name+", "+stop, func(t *testing.T) {
				ownNamespace(t, func(t *testing.T) {
					serveInbound(t)
					s := startOwner(t, lanCaps)
					f := s.owner.files
					file, err := os.ReadFile(f.opts.configPath)
					if err != nil {
						t.Fatal(err)
					}
					if test.killed {
						s.owner.kill(t, daemonTUN)
					}
					if test.unmarked {
						age(t)
					} else {
						deleteSwitchChains(t)
					}
					if test.killed {
						rewrite(t, f.opts.configPath, lanExit, test.exit)
						s.owner = startInstance(t, "the next start", f, "")
						if !s.owner.runs(t) {
							t.Fatalf("precondition: the next start exited %d before it ran", s.owner.status(t))
						}
					}
					s.stopsBeside(t, stop, test.unmarked, !test.killed)
					clears(t, f, file)
				})
			})
		}
	}
}
