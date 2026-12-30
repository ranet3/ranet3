// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// leftKillSwitch begins the warning of a refused start that leaves the kill switch, and unsureKillSwitch that of one whose switch does
	// not stand as its file asks
	leftKillSwitch   = `level=WARN msg="kernel is leaving its kill switch after a start refused before its first pass"`
	unsureKillSwitch = `level=WARN msg="kernel could not leave its kill switch whole after a start refused before its first pass"`
)

// anySwitchChains is switchChains in a namespace that may hold no table of the switch's name
func anySwitchChains(t *testing.T) []string {
	t.Helper()
	listing, err := exec.Command("nft", "-a", "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Errorf("list the ruleset: %v\n%s", err, listing)
	}
	return regexp.MustCompile(`chain (?:fallback|output|routed) \{ # handle \d+`).FindAllString(string(listing), -1)
}

// ownRuleCount is how many rules of the reconciler's protocol stand
func ownRuleCount(t *testing.T) (own int) {
	t.Helper()
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Error(err)
	}
	for _, rule := range rules {
		if rule.Protocol == kernel.DefaultProtocol {
			own++
		}
	}
	return own
}

// A start that asks for the kill switch and is refused once it built its node leaves the switch's chains where none stood, with no
// rule, and warns of them. The next refused start leaves them as they stand, and the start after that takes them over. A start
// refused ahead of its node, one that asks for no switch and one on a node that is down write none.
func TestDaemonRefusedPastItsNodeLeavesTheKillSwitchItAsksFor(t *testing.T) {
	refusal := errors.New("refused for the test")
	atFilter := func(s *stages) {
		s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) { return nil, refusal }
	}
	for _, test := range []struct {
		name   string
		caps   string
		down   bool
		refuse func(s *stages)
		chains int
	}{
		{name: "at the filter", caps: leafCaps, refuse: atFilter, chains: 3},
		{name: "at the exit", caps: leafCaps + strings.TrimPrefix(exitCaps, "\n"), chains: 3, refuse: func(s *stages) {
			s.exit = func(*config.Config, *client.Client, *events.Bus) (egress.Exit, error) { return nil, refusal }
		}},
		{name: "at the node", caps: leafCaps, refuse: func(s *stages) {
			s.node = func(*config.Config, string, *events.Bus) (*client.Client, error) { return nil, refusal }
		}},
		{name: "at the filter under uplink", caps: strings.Replace(leafCaps, "none", "uplink", 1), refuse: atFilter},
		{name: "at the filter on a node that is down", caps: leafCaps, down: true, refuse: atFilter},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				logged := warnLog(t)
				f := writeDaemon(t, test.caps)
				if test.down {
					flag := []byte(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
					if err := errors.Join(os.MkdirAll(f.opts.stateDir, 0o700), os.WriteFile(filepath.Join(f.opts.stateDir, "down"), flag, 0o600)); err != nil {
						t.Fatal(err)
					}
				}
				was := before(t)
				var held []string
				for start := 1; start <= 2; start++ {
					var bus atomic.Pointer[events.Bus]
					s := watched(&bus)
					test.refuse(&s)
					logs := len(logged.String())
					if got := exited(t, runAsync(f, s)); got != 1 || recorded(&bus, "daemon.started") != 0 {
						t.Errorf("refused start %d exited %d after %d starts, want 1 and none", start, got, recorded(&bus, "daemon.started"))
					}
					text := logged.String()[logs:]
					if !strings.Contains(text, refusal.Error()) {
						t.Errorf("refused start %d logged no refusal:\n%s", start, text)
					}
					chains := anySwitchChains(t)
					if len(chains) != test.chains {
						t.Errorf("refused start %d left the kill switch's chains %q, want %d", start, chains, test.chains)
					}
					if start == 2 && !slices.Equal(chains, held) {
						t.Errorf("refused start 2 left the kill switch's chains %q, want %q kept", chains, held)
					}
					held = chains
					if warned := strings.Contains(text, leftKillSwitch); warned != (test.chains != 0) {
						t.Errorf("a warning of the kill switch refused start %d leaves is %t, want %t:\n%s", start, warned, !warned, text)
					}
					if own := ownRuleCount(t); own != 0 {
						t.Errorf("refused start %d left %d rules of the reconciler's protocol, want none", start, own)
					}
				}
				if test.chains == 0 {
					return
				}
				var again atomic.Pointer[events.Bus]
				code := admitted(t, f, watched(&again), &again, kernel.FallbackHolding)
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

// mayBeOpen is in the error of a refused start whose kill switch does not stand as its file asks
const mayBeOpen = "so the host's traffic may leave by the host's own routes: "

// holdPlainSet makes, as another writer would, the table with the set lan4 as one the kill switch does not write and the chain other
// holding a rule that reads it, so nf_tables refuses each write of the switch whole. The heal it answers deletes that chain.
func holdPlainSet(t *testing.T) (heal func()) {
	t.Helper()
	nft(t, fmt.Sprintf("add table inet %[1]s; add set inet %[1]s lan4 { type ipv4_addr; }; "+
		"add chain inet %[1]s other; add rule inet %[1]s other ip daddr @lan4 accept", nftables.Table))
	return func() {
		t.Helper()
		nft(t, fmt.Sprintf("delete chain inet %s other", nftables.Table))
	}
}

// A refused start that cannot write the kill switch its file asks for, or does not read it back as written, exits 1 and says beside its
// refusal that the host may be open, and why. A write that is refused leaves the table as it was. Once the cause is gone the next refused
// start leaves the switch whole, and the start after that takes it over.
func TestDaemonRefusedPastItsNodeSaysThatItsKillSwitchDoesNotStand(t *testing.T) {
	refusal := errors.New("refused for the test")
	for _, test := range []struct {
		name  string
		hold  func(*testing.T) func()
		fault string
		// chains is how many of the switch's stand past the start
		chains int
	}{
		{name: "a write nf_tables refuses", hold: holdPlainSet, fault: syscall.EBUSY.Error()},
		{name: "a switch that does not read back", hold: holdSizedSet, fault: heldSetFault, chains: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				logged := warnLog(t)
				f := writeDaemon(t, leafCaps)
				was := before(t)
				start := func(when string) string {
					t.Helper()
					var bus atomic.Pointer[events.Bus]
					s := watched(&bus)
					s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) { return nil, refusal }
					logs := len(logged.String())
					if got := exited(t, runAsync(f, s)); got != 1 || recorded(&bus, "daemon.started") != 0 {
						t.Errorf("%s the start exited %d after %d starts, want 1 and none", when, got, recorded(&bus, "daemon.started"))
					}
					said := logged.String()[logs:]
					if !strings.Contains(said, refusal.Error()) {
						t.Errorf("%s the start logged no refusal:\n%s", when, said)
					}
					if own := ownRuleCount(t); own != 0 {
						t.Errorf("%s the start left %d rules of the reconciler's protocol, want none", when, own)
					}
					return said
				}

				heal := test.hold(t)
				table := listed()
				said := start("beside the other program's rule")
				quoted := strconv.Quote(test.fault)
				if !strings.Contains(said, mayBeOpen) || !strings.Contains(said, quoted[1:len(quoted)-1]) || !strings.Contains(said, unsureKillSwitch) ||
					strings.Contains(said, leftKillSwitch) {
					t.Errorf("the start whose kill switch does not stand did not say %q with %q, or warned of a switch it leaves:\n%s", mayBeOpen, test.fault, said)
				}
				// where nothing of the switch stands there is nothing to open by hand
				if named := printedCommand.MatchString(said); named != (test.chains != 0) {
					t.Errorf("beside %d chains of the kill switch a command to open the host is given %t, want %t:\n%s", test.chains, named, !named, said)
				}
				if got := anySwitchChains(t); len(got) != test.chains {
					t.Errorf("the start left the kill switch's chains %q, want %d", got, test.chains)
				}
				if got := listed(); test.chains == 0 && got != table {
					t.Errorf("past the refused write the table is\n%s\nwant\n%s", got, table)
				}

				heal()
				if said := start("past the heal"); !strings.Contains(said, leftKillSwitch) || strings.Contains(said, mayBeOpen) {
					t.Errorf("the start past the heal did not warn of the kill switch it leaves, or said that the host may be open:\n%s", said)
				}
				chains := switchChains(t)
				if len(chains) != 3 {
					t.Errorf("the start past the heal left the kill switch's chains %q, want three", chains)
				}
				var again atomic.Pointer[events.Bus]
				code := admitted(t, f, watched(&again), &again, kernel.FallbackHolding)
				if got := switchChains(t); !slices.Equal(got, chains) {
					t.Errorf("the next start runs the kill switch's chains %q, want %q taken over", got, chains)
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

// A start that somebody asked to stop by the time it is refused writes no chain of the kill switch its file asks for. One that stands it
// leaves as it stands, also where a part of it is missing, which a start nobody asked to stop writes again.
func TestDaemonAskedToStopBesideItsRefusalWritesNoKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		refusal := errors.New("refused for the test")
		logged := warnLog(t)
		f := writeDaemon(t, leafCaps)
		was := before(t)
		// start answers what a start says that its antispoof filter refuses, with the stop asked for by then where stopped
		start := func(stopped bool) string {
			t.Helper()
			asked := make(chan struct{})
			s := unforced(production)
			s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
				if stopped {
					close(asked)
				}
				return nil, refusal
			}
			logs := len(logged.String())
			d, err := assemble(f.opts, s, asked)
			if d != nil || !errors.Is(err, refusal) {
				t.Fatalf("the start assembled %v with %v, want the refusal %v", d, err, refusal)
			}
			said := err.Error() + "\n" + logged.String()[logs:]
			if stopped && strings.Contains(said, "kill switch") {
				t.Errorf("the start asked to stop spoke of a kill switch:\n%s", said)
			}
			return said
		}

		start(true)
		if got := anySwitchChains(t); len(got) != 0 {
			t.Errorf("the start asked to stop left the kill switch's chains %q, want none", got)
		}
		leaves := func(chains int) {
			t.Helper()
			if got := anySwitchChains(t); len(got) != chains {
				t.Fatalf("precondition: the kill switch stands with the chains %q, want %d", got, chains)
			}
			table := listed()
			start(true)
			if got := listed(); got != table {
				t.Errorf("past the start asked to stop over %d chains of the kill switch the table is\n%s\nwant\n%s", chains, got, table)
			}
		}
		if said := start(false); !strings.Contains(said, leftKillSwitch) {
			t.Errorf("the start nobody asked to stop did not warn of the kill switch it leaves:\n%s", said)
		}
		leaves(3)
		nft(t, fmt.Sprintf("delete chain inet %s routed", nftables.Table))
		leaves(2)
		start(false)
		if got := anySwitchChains(t); len(got) != 3 {
			t.Errorf("the start nobody asked to stop left the kill switch's chains %q, want three", got)
		}

		var bus atomic.Pointer[events.Bus]
		code := admitted(t, f, watched(&bus), &bus, kernel.FallbackHolding)
		signalSelf(t, syscall.SIGTERM)
		if got := exited(t, code); got != 0 {
			t.Errorf("the next start exited %d after SIGTERM", got)
		}
		leftNothing(t, f, was)
	})
}

// A reload to fallback = "none" whose filter request goes unread ahead of its table stops a daemon that ran no kill switch. While
// the host still reads nothing back, each start on that file is refused at the filter and leaves the switch the file asks for.
func TestDaemonRefusedByAStandingFilterFaultLeavesTheKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		logged := warnLog(t)
		f := writeDaemon(t, leafCaps)
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		// the start's overlay is wider, so the reload asks the filter ahead of its table
		serves := strings.NewReplacer("fallback: none", "fallback: uplink", "overlay: [", "overlay: [198.51.100.0/24, ").Replace(string(file))
		if err := os.WriteFile(f.opts.configPath, []byte(serves), 0o600); err != nil {
			t.Fatal(err)
		}
		was := before(t)
		var parts daemonParts
		code := admitted(t, f, parts.stages(), &parts.bus, "")
		tables := 0
		reconciler := client.ReconcilerOf(parts.routes.Load())
		hand := reconciler.Table
		reconciler.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
			tables++
			return hand(table, overlay, announced)
		}
		parts.node.Load().SetReconciler(reconciler)
		heal, err := holdFilterSet()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.opts.configPath, file, 0o600); err != nil {
			t.Fatal(err)
		}
		signalSelf(t, syscall.SIGHUP)
		if got := exited(t, code); got != 1 || tables != 0 {
			t.Errorf("the daemon whose filter request went unread exited %d after %d tables, want 1 and none", got, tables)
		}
		if got := switchChains(t); len(got) != 0 {
			t.Errorf("the stop of a daemon that ran no kill switch left its chains %q", got)
		}
		var held []string
		for start := 1; start <= 2; start++ {
			var faulted atomic.Pointer[events.Bus]
			logs := len(logged.String())
			if got := exited(t, runAsync(f, watched(&faulted))); got != 1 || recorded(&faulted, "daemon.started") != 0 {
				t.Errorf("start %d while the fault stands exited %d after %d starts, want 1 and none", start, got, recorded(&faulted, "daemon.started"))
			}
			text := logged.String()[logs:]
			if !strings.Contains(text, "antispoof") || !strings.Contains(text, leftKillSwitch) {
				t.Errorf("refused start %d logged no refusal at the antispoof filter beside a warning of the kill switch it leaves:\n%s", start, text)
			}
			chains := switchChains(t)
			if len(chains) != 3 || start == 2 && !slices.Equal(chains, held) {
				t.Errorf("refused start %d left the kill switch's chains %q, want three, and %q kept", start, chains, held)
			}
			held = chains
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
}
