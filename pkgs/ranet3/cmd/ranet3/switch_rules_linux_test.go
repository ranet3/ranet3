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
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// ownNetwork is the prefix a node of ownerCaps announces outside the overlay, which 5445 is for
const ownNetwork = "198.51.100.0/24"

// killedOwner is the switch of an owner on caps that SIGKILL ended, whole and closed, and the owner's node file
func killedOwner(t *testing.T, caps string) (*heldSwitch, []byte) {
	t.Helper()
	s := startOwner(t, caps)
	file, err := os.ReadFile(s.owner.files.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	s.owner.kill(t, daemonTUN)
	s.read(t)
	return s, file
}

// startsNext starts f's daemon with the antispoof filter filter names, and answers it once it runs or was refused at that filter
func startsNext(t *testing.T, f *daemonFiles, filter string) *instance {
	t.Helper()
	next := startInstance(t, "the next start", f, filter)
	if runs := next.runs(t); runs == (filter == refusedFilter) {
		t.Fatalf("the next start runs %v with the antispoof filter %q:\n%s", runs, filter, next.said)
	}
	return next
}

// endsNext fails t unless next, which startsNext started with filter, ends as that filter has it end
func endsNext(t *testing.T, next *instance, filter string) {
	t.Helper()
	if filter == refusedFilter {
		if code := next.status(t); code != 1 {
			t.Errorf("the start refused at its antispoof filter exited %d, want 1", code)
		}
		return
	}
	if code := next.end(t); code != 0 {
		t.Errorf("the next start exited %d after SIGTERM, want 0", code)
	}
}

// besideSwitchRules adds, as another program would, rules that differ from the kill switch's in one thing each: the protocol, a
// further selector, the action, the priority or the table. They stand behind the switch's own of the same priority. The drop it
// answers deletes them.
func besideSwitchRules(t *testing.T) (drop func()) {
	t.Helper()
	network := netip.MustParsePrefix(ownNetwork)
	send := func(kind, flags uint16) {
		t.Helper()
		conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for _, rule := range []struct {
			priority, table            uint32
			action, protocol, selected byte
		}{
			{priority: 5450, action: unix.FR_ACT_UNREACHABLE, protocol: unix.RTPROT_STATIC},
			{priority: 5450, action: unix.FR_ACT_UNREACHABLE, protocol: kernel.DefaultProtocol, selected: unix.IPPROTO_TCP},
			{priority: 5450, action: unix.FR_ACT_PROHIBIT, protocol: kernel.DefaultProtocol},
			{priority: 5451, action: unix.FR_ACT_UNREACHABLE, protocol: kernel.DefaultProtocol},
			{priority: 5445, action: unix.FR_ACT_TO_TBL, protocol: unix.RTPROT_STATIC, table: unix.RT_TABLE_MAIN},
			{priority: 5445, action: unix.FR_ACT_TO_TBL, protocol: kernel.DefaultProtocol, table: 200},
		} {
			// struct fib_rule_hdr
			body := []byte{unix.AF_INET, 0, 0, 0, unix.RT_TABLE_UNSPEC, 0, 0, rule.action, 0, 0, 0, 0}
			body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, rule.priority)
			body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{rule.protocol})
			if rule.table != 0 {
				body[1] = byte(network.Bits())
				body = netlink.PutAttr(body, unix.FRA_DST, netlink.AddressBytes(network.Addr()))
				body = netlink.PutAttrU32(body, unix.FRA_TABLE, rule.table)
			} else {
				body = netlink.PutAttrString(body, unix.FRA_IIFNAME, "lo")
			}
			if rule.selected != 0 {
				body = netlink.PutAttr(body, unix.FRA_IP_PROTO, []byte{rule.selected})
			}
			if _, err := conn.Execute(kind, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags, body); err != nil {
				t.Errorf("ask for the other program's rule %+v with %d: %v", rule, kind, err)
			}
		}
	}
	send(unix.RTM_NEWRULE, unix.NLM_F_CREATE)
	return func() {
		t.Helper()
		send(unix.RTM_DELRULE, 0)
	}
}

const (
	// rulesLeft is in the warning of a stop that left the kill switch's rules, and allLeft in the error of one that left everything else too
	rulesLeft = `msg="kernel is leaving the rules of a kill switch, `
	allLeft   = "the stop leaves any chains of it, its rules "
)

// namesSwitchRules fails t unless the last line with words of said, the log of a stop, gives a new start, which keeps the host closed, and
// behind it as the way that opens the host the command that deletes each rule at 5445 and 5450 that stands, in each family 5450 first and
// all of them ahead of the commands for the chains
func namesSwitchRules(t *testing.T, said, words string) {
	t.Helper()
	line := ""
	for each := range strings.Lines(said) {
		if strings.Contains(each, words) {
			line = each
		}
	}
	closed, line, _ := strings.Cut(line, "o open the host")
	if !strings.Contains(closed, "start RANet3 again") {
		t.Errorf("the stop gives no new start ahead of the way that opens the host:\n%s", said)
	}
	chains := strings.Index(line, "nft delete chain inet ranet3 routed")
	if chains < 0 {
		t.Errorf("the stop gave no commands for the chains with those for the rules it leaves:\n%s", said)
		return
	}
	refused := map[kernel.Family]int{}
	for _, priority := range []uint32{5450, 5445} {
		for _, rule := range switchRules(dumpRules(t)) {
			if rule.Priority != priority {
				continue
			}
			version, selector := "4", "to "+rule.To.String()+" lookup main"
			if rule.Family == kernel.FamilyIPv6 {
				version = "6"
			}
			if priority == 5450 {
				selector = "iif " + rule.IIF + " unreachable"
			}
			command := fmt.Sprintf("ip -%s rule del priority %d protocol %d %s", version, priority, rule.Protocol, selector)
			at := strings.Index(line, command)
			if at < 0 || at > chains || at < refused[rule.Family] {
				t.Errorf("the stop does not name %q ahead of the chains and behind its family's 5450:\n%s", command, line)
			}
			if priority == 5450 {
				refused[rule.Family] = at
			}
		}
	}
}

// changeSwitchRules asks the kernel with kind for each of rules, which are the kill switch's
func changeSwitchRules(t *testing.T, kind, flags uint16, rules []kernel.DumpedRule) {
	t.Helper()
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, rule := range rules {
		// struct fib_rule_hdr
		body := []byte{unix.AF_INET, 0, 0, 0, unix.RT_TABLE_UNSPEC, 0, 0, unix.FR_ACT_UNREACHABLE, 0, 0, 0, 0}
		if rule.Family == kernel.FamilyIPv6 {
			body[0] = unix.AF_INET6
		}
		body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, rule.Priority)
		body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{rule.Protocol})
		if rule.Priority == 5445 {
			body[1], body[7] = byte(rule.To.Bits()), unix.FR_ACT_TO_TBL
			body = netlink.PutAttr(body, unix.FRA_DST, netlink.AddressBytes(rule.To.Addr()))
			body = netlink.PutAttrU32(body, unix.FRA_TABLE, unix.RT_TABLE_MAIN)
		} else {
			body = netlink.PutAttrString(body, unix.FRA_IIFNAME, "lo")
		}
		if _, err := conn.Execute(kind, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags, body); err != nil {
			t.Fatalf("precondition: ask for the kill switch's rule %+v with %d: %v", rule, kind, err)
		}
	}
}

// deleteSwitchRules deletes the rules at 5445 and 5450 of the default protocol that stand, as the commands a start and a stop log do, and
// leaves the chains
func deleteSwitchRules(t *testing.T) {
	t.Helper()
	changeSwitchRules(t, unix.RTM_DELRULE, 0, switchRules(dumpRules(t)))
	if left := switchRules(dumpRules(t)); len(left) != 0 {
		t.Fatalf("precondition: the kill switch's rules %+v stand past their delete", left)
	}
}

// The kill switch's chains hold what the host sends with no rule at 5445 and 5450 behind them, from a socket bound to the uplink's
// address and from an unbound one. Once the chains are gone too, both arrive.
func TestKillSwitchsChainsAloneHoldTheHostsTraffic(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s, file := killedOwner(t, ownerCaps)
		deleteSwitchRules(t)
		if got := standingChains(t); !slices.Equal(got, s.chains) {
			t.Fatalf("precondition: the kill switch's chains are %q, want the owner's %q", got, s.chains)
		}
		for _, leak := range s.end.leaks(t, s.first) {
			t.Errorf("behind the chains alone %s", leak)
		}
		deleteSwitchChains(t)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("without chains and rules nothing arrives of the senders %q, so something else held them", silent)
		}
		clears(t, s.owner.files, file)
	})
}

// inboundPort is the service the node of the test below lists in inbound
const inboundPort = 20022

// A stop that cannot read who manages the kill switch exits 1, names the commands that take the switch away, and leaves its chains and
// every rule, so the host stays closed, still reaches its LAN and still answers beyond it for a service inbound lists. The next start
// takes the switch over, and its stop takes it away.
func TestStopThatCannotReadWhoManagesTheKillSwitchLeavesTheHostItsLAN(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		serveInbound(t)
		s := &heldSwitch{end: newFarEnd(t)}
		f := writeDaemon(t, strings.TrimPrefix(lanCaps, quickly))
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}
		logged := logTo(t)
		var bus atomic.Pointer[events.Bus]
		var owner atomic.Pointer[kernel.SwitchOwner]
		parts := watched(&bus)
		parts.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
			owner.Store(rt.Switch)
			return kernel.New(table, rt, src)
		}
		code := runAsync(f, parts)
		waitTill(t, "the start", func() bool { return recorded(&bus, "daemon.started") != 0 })
		s.first = s.end.next()
		s.read(t)
		s.end.reaches(t, "precondition: beside the daemon", inboundPort)

		// once closed, it answers none of the stop's claims
		if err := owner.Load().Close(); err != nil {
			t.Fatal(err)
		}
		signalSelf(t, syscall.SIGTERM)
		if got := exited(t, code); got != 1 {
			t.Errorf("the stop that cannot read who manages the kill switch exited %d, want 1", got)
		}
		s.keeps(t, "past the stop", false)
		deletedNone(t, "past the stop", s.rules)
		s.end.reaches(t, "past the stop", inboundPort)
		for _, want := range []string{"start RANet3 again, which takes the switch over", "nft delete chain inet ranet3 fallback", "ip -4 rule del priority 5450 protocol 155 iif lo unreachable"} {
			if !strings.Contains(logged.String(), want) {
				t.Errorf("the stop did not say %q:\n%s", want, logged)
			}
		}
		clears(t, f, file)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("once the next start stopped nothing arrives of the senders %q, want both to arrive", silent)
		}
	})
}

// A killed run's rules are looked for under the protocol of the file's cap.table, and under the default one where the file
// names none or has no cap.table
func TestSwitchProtocolIsTheFilesOrTheDefault(t *testing.T) {
	for _, test := range []struct {
		name  string
		table *kernel.Table
		want  uint8
	}{
		{name: "no cap.table", want: kernel.DefaultProtocol},
		{name: "a cap.table that names none", table: &kernel.Table{}, want: kernel.DefaultProtocol},
		{name: "a cap.table that names one", table: &kernel.Table{Proto: 201}, want: 201},
	} {
		cfg := &config.Config{}
		cfg.Cap.Table = test.table
		if got := switchProtocol(cfg); got != test.want {
			t.Errorf("with %s the protocol is %d, want %d", test.name, got, test.want)
		}
	}
}

// A start that takes a killed owner's kill switch away deletes its rules at 5445 and 5450 alone. Every other rule stays, the killed
// run's and another program's that looks like one of the two.
func TestStartThatTakesAKillSwitchAwayLeavesRulesUnlikeItsOwn(t *testing.T) {
	for _, test := range releases {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s, file := killedOwner(t, ownerCaps)
				f, switched := s.owner.files, switchRules(s.rules)
				drop := besideSwitchRules(t)
				want := slices.DeleteFunc(dumpRules(t), func(rule kernel.DumpedRule) bool { return slices.Contains(switched, rule) })
				test.asksNone(t, f)
				next := startsNext(t, f, test.filter)
				if got := standingChains(t); len(got) != 0 {
					t.Errorf("the start left the kill switch's chains %q, want none", got)
				}
				if got := dumpRules(t); !slices.Equal(got, want) {
					t.Errorf("the start left the rules %+v, want %+v, which lack the killed run's %+v alone", got, want, switched)
				}
				endsNext(t, next, test.filter)
				drop()
				clears(t, f, file)
			})
		})
	}
}

// A start that fails with nobody having asked for the switch to go keeps all a killed owner left, the rules at 5445 and 5450
// behind the chains among them, whichever part refuses it. So does one of a node taken down that is refused before it has built
// the node, which reads the flag.
func TestRefusedStartKeepsAKilledOwnersKillSwitchAndItsRules(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s, file := killedOwner(t, ownerCaps)
		f := s.owner.files
		refused := errors.New("refused for the test")
		noNode := func(s *stages) {
			s.node = func(*config.Config, string, *events.Bus) (*client.Client, error) { return nil, refused }
		}
		for _, test := range []struct {
			start  string
			refuse func(*stages)
			down   bool
		}{
			{start: "past a start refused at its file", refuse: func(s *stages) {
				s.load = func(string) (*config.Config, error) { return nil, refused }
			}},
			{start: "past a start refused at its node", refuse: noNode},
			{start: "past a start refused at its antispoof filter", refuse: func(s *stages) {
				s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) { return nil, refused }
			}},
			{start: "past a start refused at its reconciler", refuse: func(s *stages) {
				s.kernel = func(kernel.Table, kernel.Runtime, kernel.RouteSource) (*kernel.Reconciler, error) {
					return nil, refused
				}
			}},
			{start: "past a start of a node taken down refused at its node", refuse: noNode, down: true},
		} {
			if test.down {
				takeDown(t, f)
			}
			parts := unforced(production)
			test.refuse(&parts)
			if got := exited(t, runAsync(f, parts)); got != 1 {
				t.Errorf("%s: it exited %d, want 1", test.start, got)
			}
			s.keeps(t, test.start, true)
			if lock := locked(t); lock.Held {
				t.Errorf("%s the lock reads %+v, want none", test.start, lock)
			}
		}
		clears(t, f, file)
	})
}

// printedCommand is a command for the kill switch as the log prints it
var printedCommand = regexp.MustCompile(`ip -[46] rule del priority \d+ protocol \d+ (?:iif \S+ unreachable|to \S+ lookup main)|nft delete chain inet ranet3 \w+`)

// runsPrinted runs each command for the kill switch that the last line with words of said prints, in the order of the line
func runsPrinted(t *testing.T, said, words string) {
	t.Helper()
	line := ""
	for each := range strings.Lines(said) {
		if strings.Contains(each, words) {
			line = each
		}
	}
	commands := printedCommand.FindAllString(line, -1)
	if len(commands) == 0 {
		t.Fatalf("no line with %q prints a command:\n%s", words, said)
	}
	for _, command := range commands {
		words := strings.Fields(command)
		if out, err := exec.Command(words[0], words[1:]...).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", command, err, out)
		}
	}
}

// A start that takes a kill switch away and cannot delete its chains, since another program's rule reads a set of theirs, leaves the
// rules at 5445 and 5450 behind them too and warns, so the switch stays whole or goes whole. The commands of the warning open the host.
func TestStartKeepsTheRulesOfAKillSwitchItCannotDelete(t *testing.T) {
	const left = "kernel could not delete a kill switch an earlier instance may have left, and one that is there can go on refusing the host's traffic until it is deleted"
	for _, test := range releases {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s, file := killedOwner(t, ownerCaps)
				f := s.owner.files
				nft(t, fmt.Sprintf("add chain inet %[1]s other; add rule inet %[1]s other iifname @forwarded accept", nftables.Table))
				test.asksNone(t, f)
				next := startsNext(t, f, test.filter)
				s.keeps(t, "past the start that could not delete the chains", true)
				endsNext(t, next, test.filter)
				if n := strings.Count(next.said.String(), left); n != 1 {
					t.Errorf("the start warned of the switch it could not delete %d times, want once:\n%s", n, next.said)
				}
				runsPrinted(t, next.said.String(), left)
				if chains, rules := standingChains(t), switchRules(dumpRules(t)); len(chains) != 0 || len(rules) != 0 {
					t.Errorf("the printed commands left the kill switch's chains %q and rules %+v, want neither", chains, rules)
				}
				s.end.reachesLAN(t, "past the printed commands")
				if silent := s.end.silent(); len(silent) != 0 {
					t.Errorf("past the printed commands nothing arrives of the senders %q, want both to arrive", silent)
				}
				nft(t, fmt.Sprintf("delete chain inet %s other", nftables.Table))
				clears(t, f, file)
			})
		})
	}
}

// Rules at 5445 and 5450 that stand without a chain carry no mark. Each start that asks for no switch leaves them and warns once with the
// commands that delete them. The next start that asks for the switch takes those of its own protocol over.
func TestKillSwitchRulesWithoutChainsAreLeftAndNamed(t *testing.T) {
	uplink := func(t *testing.T, f *daemonFiles) {
		rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
	}
	starts := append(slices.Clone(releases), releases[0], releases[0])
	starts[2].name, starts[2].asksNone, starts[2].filter = "asks for none", uplink, ""
	starts[3].name, starts[3].filter = "asks for none, taken down", ""
	starts[3].asksNone = func(t *testing.T, f *daemonFiles) {
		uplink(t, f)
		takeDown(t, f)
	}
	for n, test := range starts {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s, file := killedOwner(t, quickly+ownerCaps)
				f, switched := s.owner.files, switchRules(s.rules)
				deleteSwitchChains(t)
				s.end.reachesLAN(t, "precondition: once the chains are gone")
				test.asksNone(t, f)
				next := startsNext(t, f, test.filter)
				if n >= 2 {
					next.passes(t, 3)
					s.end.reachesLAN(t, "beside the start")
					// the stop leaves these rules and with them everything else
					if code := next.end(t); code != 1 {
						t.Errorf("the start exited %d after SIGTERM, want 1 beside rules it leaves", code)
					}
				} else {
					endsNext(t, next, test.filter)
				}
				s.end.reachesLAN(t, "past the end of the start")
				if got := switchRules(dumpRules(t)); !slices.Equal(got, switched) {
					t.Errorf("the start left the kill switch's rules %+v, want %+v", got, switched)
				}
				said := next.said.String()
				if n := strings.Count(said, leftAlone); n != 1 {
					t.Errorf("the start warned %d times of the rules it leaves, want once:\n%s", n, said)
				}
				for _, command := range []string{
					"ip -4 rule del priority 5450 protocol 155 iif lo unreachable",
					"ip -6 rule del priority 5450 protocol 155 iif lo unreachable",
					"ip -4 rule del priority 5445 protocol 155 to " + ownNetwork + " lookup main",
				} {
					if !strings.Contains(said, command) {
						t.Errorf("the start does not name the command %q:\n%s", command, said)
					}
				}
				if err := os.RemoveAll(filepath.Join(f.opts.stateDir, "down")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.opts.configPath, file, 0o600); err != nil {
					t.Fatal(err)
				}
				s.owner = startInstance(t, "the start that asks", f, "")
				if !s.owner.runs(t) {
					t.Fatalf("the start that asks exited %d before it ran, want it to take its own protocol's rules over", s.owner.status(t))
				}
				s.first = s.end.next()
				s.read(t)
				s.release(t)
				if got := switchRules(dumpRules(t)); len(got) != 0 {
					t.Errorf("past the stop of the start that asks the kill switch's rules are %+v, want none", got)
				}
			})
		})
	}
}
