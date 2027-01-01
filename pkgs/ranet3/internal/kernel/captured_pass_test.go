// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// steerFake is the table of captured entries in capturedKernel
type steerFake struct {
	k        *capturedKernel
	id       schema.TableID
	routes   map[Route]bool
	others   []string
	lists    int
	fail     error
	failList error
}

func (s *steerFake) foreignWriters() ([]string, error) { return s.others, s.failList }

func (s *steerFake) Routes() ([]Route, error) {
	s.lists++
	return slices.Collect(maps.Keys(s.routes)), nil
}

func (s *steerFake) AddRoute(route Route) error {
	if s.fail != nil {
		return s.fail
	}
	s.routes[route] = true
	s.k.note(kernelWrite{op: "add steer", route: route})
	s.k.wrote("add steer " + route.String())
	return nil
}

func (s *steerFake) DelRoute(route Route) error {
	delete(s.routes, route)
	s.k.note(kernelWrite{op: "delete steer", route: route})
	s.k.wrote("delete steer " + route.String())
	return nil
}

// capturedKernel is a recording fake with a table for captured entries, which calls watch behind each write of a rule or of that table
type capturedKernel struct {
	*recordingKernel
	steer *steerFake
	watch func(after string)
}

func (k *capturedKernel) inTable(id schema.TableID) routeTable {
	k.steer.id = id
	return k.steer
}

func (k *capturedKernel) wrote(after string) {
	if k.watch != nil {
		k.watch(after)
	}
}

func (k *capturedKernel) AddRule(rule Rule) error {
	err := k.recordingKernel.AddRule(rule)
	k.wrote("add rule " + rule.String())
	return err
}

func (k *capturedKernel) DelRule(rule Rule) error {
	err := k.recordingKernel.DelRule(rule)
	k.wrote("delete rule " + rule.String())
	return err
}

// heldNow is the rules the kernel holds
func (k *capturedKernel) heldNow() []Rule {
	var out []Rule
	for rule := range k.heldRules() {
		out = append(out, rule)
	}
	return out
}

// leads reports whether both lookups of a connect to an address, without a source and from the one it gets, go into the tun by the
// table of captured entries
func (k *capturedKernel) leads(to netip.Addr) bool {
	family := familyOf(to)
	own, _, _ := flowSources(family)
	for _, from := range []netip.Addr{{}, own} {
		if flowEndsTo(family, to, flowSend{"lo", from, 0, protocolTCP, 0, 443}, k.heldNow()) != capturedTable {
			return false
		}
	}
	return k.steer.routes[steeredIn(family)]
}

// refuse has the kernel refuse the add of each of rules from now on, and of no other
func (k *capturedKernel) refuse(rules ...Rule) {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.failAddRule)
	for _, rule := range rules {
		k.failAddRule[rule] = errors.New("refused")
	}
}

// capturedCase is a reconciler whose captured entries a row changes between two passes
type capturedCase struct {
	r        *Reconciler
	k        *capturedKernel
	captured Captured
}

func newCapturedCase(t *testing.T, addresses []schema.Prefix, announced ...netip.Prefix) *capturedCase {
	t.Helper()
	k := &capturedKernel{recordingKernel: newRecording(t)}
	k.steer = &steerFake{k: k, routes: map[Route]bool{}}
	c := &capturedCase{k: k}
	table := netstack.NewRouteTable()
	for _, own := range addresses {
		table.Set(netip.Prefix{}, own.Prefix, netstack.Local)
	}
	tbl := Table{Addresses: addresses}.Normalized()
	c.r = newReconciler(tbl, Runtime{
		Interface: "ranet0", Overlay: exitPassOverlay, Announced: announced, Sessions: func() int { return 1 },
		Network:    (&hostNetwork{state: exitPassHost()}).read,
		LocalPorts: func() (Ports, error) { return flowPorts, nil },
		Captured:   func() Captured { return c.captured },
	}, tbl.Assigned(announced), table, k)
	return c
}

// take is a change of the entries by the client
func (c *capturedCase) take(entries ...CapturedEntry) {
	c.captured = Captured{Change: c.captured.Change + 1, Entries: entries}
}

func (c *capturedCase) turn(t *testing.T, step string, fails bool) ExitReport {
	t.Helper()
	report, err := c.r.reconcileTurn()
	if (err != nil) != fails {
		t.Errorf("%s: the pass returned %v, want a failure %v", step, err, fails)
	}
	return report
}

// faults is the fault of each entry the last pass judged
func (c *capturedCase) faults() []string {
	var out []string
	for _, state := range c.r.Stats().Captured {
		out = append(out, state.Fault)
	}
	return out
}

var capturedInside = []netip.Addr{addr("203.0.113.1"), addr("2001:db8:c::1")}

// capturedSet is the rules of a leaf that captures entries
func capturedSet(entries []CapturedEntry) []Rule {
	return derivedRules(DefaultTable, exitPassOverlay, SchemaPrefixes(leadAddresses), withCaptured(exitView{}, entries))
}

// capturedUnsourced is the lookup of a leaf's entry to to for an IPv4 send with no source yet
func capturedUnsourced(to netip.Prefix) Rule {
	return Rule{Family: FamilyIPv4, Priority: priorityCapturedUnsourced, To: schema.PrefixFrom(to), From: schema.PrefixFrom(noSource4), IIF: linuxLoopback, Table: capturedTable}
}

// An entry goes in with its table's default ahead of the lookups, and out with the default behind them. The report carries the number of
// the change the pass read, and a pass with nothing to do writes nothing.
func TestCapturedEntriesComeAndGo(t *testing.T) {
	for name, announced := range map[string][]netip.Prefix{"a leaf": nil, "an exit": flowDefaults} {
		t.Run(name, func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses, announced...)
			if report := c.turn(t, "no entry", false); report.Captured != 0 {
				t.Errorf("with no entry the report carries change %d", report.Captured)
			}
			if c.k.steer.lists != 0 {
				t.Errorf("a node without an entry listed the table of captured ones %d times", c.k.steer.lists)
			}
			c.take(capturedAny...)
			from := len(c.k.taken())
			if report := c.turn(t, "the entries come", false); report.Captured != 1 {
				t.Errorf("the report carries change %d, want 1", report.Captured)
			}
			if c.k.steer.id != capturedTable {
				t.Errorf("the defaults went into table %d, want %d", c.k.steer.id, capturedTable)
			}
			for _, to := range capturedInside {
				if !c.k.leads(to) {
					t.Errorf("a connect to %s does not go into the tun", to)
				}
			}
			if got := c.faults(); !slices.Equal(got, []string{"", ""}) {
				t.Errorf("the pass finds the faults %q", got)
			}
			writes := c.k.taken()[from:]
			last := func(match func(kernelWrite) bool) int {
				at := -1
				for i, w := range writes {
					if match(w) {
						at = i
					}
				}
				return at
			}
			lookup := func(w kernelWrite) bool { return isCapturedRule(w.rule) && w.rule.action == actionLookup }
			if added, first := last(func(w kernelWrite) bool { return w.op == "add steer" }), slices.IndexFunc(writes, lookup); added < 0 || first < added {
				t.Errorf("the first lookup is write %d and the last default write %d", first, added)
			}

			from = len(c.k.taken())
			c.turn(t, "nothing to do", false)
			if wrote := c.k.taken()[from:]; len(wrote) != 0 {
				t.Errorf("a pass with nothing to do wrote %+v", wrote)
			}

			c.take()
			if report := c.turn(t, "the entries go", false); report.Captured != 2 {
				t.Errorf("the report carries change %d, want 2", report.Captured)
			}
			if rules := slices.DeleteFunc(c.k.heldNow(), func(rule Rule) bool { return !isCapturedRule(rule) }); len(rules) != 0 || len(c.k.steer.routes) != 0 {
				t.Errorf("the pass left %s and %d defaults", ruleNames(rules), len(c.k.steer.routes))
			}
			writes = c.k.taken()[from:]
			if dropped := slices.IndexFunc(writes, func(w kernelWrite) bool { return w.op == "delete steer" }); dropped < last(lookup) {
				t.Errorf("the first default went at write %d and the last lookup at %d", dropped, last(lookup))
			}
		})
	}
}

// No lookup of an entry stands while a rule is missing that keeps the marked underlay or a longer route of main out of the tun, neither
// on the way through a first pass nor behind one that could not write it
func TestCapturedLookupsWaitForTheRulesOfEveryNode(t *testing.T) {
	every := []uint32{priorityUnderlayPastMesh, priorityMain, priorityMeshEnd}
	watched := func(t *testing.T, c *capturedCase) {
		c.k.watch = func(after string) {
			held := c.k.heldNow()
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				for _, priority := range every {
					if looksSteerUp(held, family) && !slices.ContainsFunc(held, func(rule Rule) bool { return rule.Family == family && rule.Priority == priority }) {
						t.Errorf("after %s an %s lookup of an entry stands without a rule at %d", after, family, priority)
					}
				}
			}
		}
	}
	for name, refused := range map[string]uint32{
		"every rule goes in": 0, "the underlay's goto is refused": priorityUnderlayPastMesh, "its nop is refused": priorityMeshEnd, "main's lookup is refused": priorityMain,
	} {
		t.Run(name, func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses)
			for _, rule := range derivedRules(DefaultTable, exitPassOverlay, SchemaPrefixes(leadAddresses), exitView{}) {
				if rule.Priority == refused {
					c.k.failAddRule[rule] = errors.New("refused")
				}
			}
			watched(t, c)
			c.take(capturedAny...)
			c.turn(t, "the first pass", refused != 0)
			for _, to := range capturedInside {
				if led := c.k.leads(to); led != (refused == 0) {
					t.Errorf("a connect to %s goes into the tun %v", to, led)
				}
			}
		})
	}
	for _, gone := range every {
		t.Run(fmt.Sprintf("another writer takes %d and the lookups", gone), func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses)
			c.take(capturedAny...)
			c.turn(t, "the entries come", false)
			c.k.mu.Lock()
			for rule := range c.k.rules {
				if rule.Priority == gone || isCapturedRule(rule) && rule.action == actionLookup {
					delete(c.k.rules, rule)
				}
			}
			c.k.mu.Unlock()
			watched(t, c)
			// a lookup added ahead of its rules would fail the pass that brings them all back
			c.turn(t, "the next pass", false)
			for _, to := range capturedInside {
				if !c.k.leads(to) {
					t.Errorf("behind the next pass a connect to %s misses the tun", to)
				}
			}
		})
		t.Run(fmt.Sprintf("another writer takes %d and the kernel refuses its return", gone), func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses)
			c.take(capturedAny...)
			c.turn(t, "the entries come", false)
			taken := slices.DeleteFunc(c.k.heldNow(), func(rule Rule) bool { return rule.Priority != gone })
			c.k.mu.Lock()
			for _, rule := range taken {
				delete(c.k.rules, rule)
			}
			c.k.mu.Unlock()
			c.k.refuse(taken...)
			// twice, since the first pass finds the lookups standing and the second has to leave them out
			for range 2 {
				c.turn(t, "the rule is refused", true)
				if held := c.k.heldNow(); looksSteerUp(held, FamilyIPv4) || looksSteerUp(held, FamilyIPv6) {
					t.Errorf("without a rule at %d the kernel holds %s", gone, ruleNames(held))
				}
			}
			c.k.refuse()
			c.turn(t, "the rule is back", false)
			for _, to := range capturedInside {
				if !c.k.leads(to) {
					t.Errorf("behind the rule's return a connect to %s misses the tun", to)
				}
			}
		})
	}
}

// While another writer has a route in the table of captured entries no rule looks it up and none of ours is in it, and the pass behind that
// route's end leads again. A pass that cannot list the table keeps to what the last one found. The log warns as the route comes and not at
// each pass beside it.
func TestCapturedEntryLeavesATableOfAnotherWriter(t *testing.T) {
	said := logged(t)
	c := newCapturedCase(t, leadAddresses)
	c.take(capturedAny...)
	check := func(step string, others []string, unlisted error, leads bool, warned int) {
		t.Helper()
		c.k.steer.others, c.k.steer.failList = others, unlisted
		if report := c.turn(t, step, unlisted != nil); report.Captured != 1 {
			t.Errorf("%s: the report carries change %d, want 1", step, report.Captured)
		}
		want := []string{"", ""}
		if !leads {
			fault := "table 202 holds routes of another writer, static (4)"
			want = []string{fault, fault}
			if held := c.k.heldNow(); slices.ContainsFunc(held, isCapturedRule) || len(c.k.steer.routes) != 0 {
				t.Errorf("%s: the kernel holds %s and %d defaults", step, ruleNames(held), len(c.k.steer.routes))
			}
		}
		if got := c.faults(); !slices.Equal(got, want) {
			t.Errorf("%s: the pass finds the faults %q, want %q", step, got, want)
		}
		for _, to := range capturedInside {
			if c.k.leads(to) != leads {
				t.Errorf("%s: a connect to %s goes into the tun %v", step, to, !leads)
			}
		}
		if got := strings.Count(said.String(), "holds routes of another writer"); got != warned {
			t.Errorf("%s: the log has warned %d times, want %d", step, got, warned)
		}
	}
	theirs, unlisted := []string{"static (4)"}, errors.New("no dump")
	check("a route from the start", theirs, nil, false, 1)
	check("the next pass beside it", theirs, nil, false, 1)
	check("no listing beside it", nil, unlisted, false, 1)
	check("the route gone", nil, nil, true, 1)
	check("no listing without it", theirs, unlisted, true, 1)
	check("the route back", theirs, nil, false, 2)
}

// A reload that widens an entry leaves no moment in which a connect to the part both hold misses the tun
func TestWidenedEntryLeavesNoGap(t *testing.T) {
	for name, announced := range map[string][]netip.Prefix{"a leaf": nil, "an exit": flowDefaults} {
		t.Run(name, func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses, announced...)
			c.turn(t, "no entry", false)
			c.take(CapturedEntry{To: prefix("203.0.113.0/25")}, CapturedEntry{To: prefix("2001:db8:c::/49")})
			c.turn(t, "the narrow entries", false)
			writes := 0
			c.k.watch = func(after string) {
				writes++
				for _, to := range capturedInside {
					if !c.k.leads(to) {
						t.Errorf("after %s a connect to %s misses the tun", after, to)
					}
				}
			}
			c.take(capturedAny...)
			c.turn(t, "the wide entries", false)
			if writes == 0 {
				t.Error("the reload wrote nothing, so this proves nothing")
			}
			c.k.watch = nil
			for _, to := range []netip.Addr{addr("203.0.113.200"), addr("2001:db8:c:8000::1")} {
				if !c.k.leads(to) {
					t.Errorf("a connect to %s, which the wide entry alone holds, misses the tun", to)
				}
			}
		})
	}
}

// While the kernel refuses a rule of an entry that takes the place of another, the old one goes on leading what both hold, and the report
// does not carry the change
func TestRefusedReplacementKeepsTheOldEntry(t *testing.T) {
	narrow := []CapturedEntry{{To: prefix("203.0.113.0/25")}, {To: prefix("2001:db8:c::/49")}}
	for name, entries := range map[string][2][]CapturedEntry{"widened": {narrow, capturedAny}, "narrowed": {capturedAny, narrow}} {
		for _, priority := range []uint32{priorityCapturedOwn, priorityCapturedForeign, priorityCapturedUnsourced} {
			t.Run(fmt.Sprintf("%s without %d", name, priority), func(t *testing.T) {
				c := newCapturedCase(t, leadAddresses)
				c.take(entries[0]...)
				c.turn(t, "the old entries", false)
				c.k.watch = func(after string) {
					for _, to := range capturedInside {
						if !c.k.leads(to) {
							t.Errorf("after %s a connect to %s misses the tun", after, to)
						}
					}
				}
				c.k.refuse(slices.DeleteFunc(capturedSet(entries[1]), func(rule Rule) bool { return rule.Priority != priority })...)
				c.take(entries[1]...)
				for range 2 {
					if report := c.turn(t, "the new rule is refused", true); report.Captured != 0 {
						t.Errorf("beside the old entries the report carries change %d", report.Captured)
					}
				}
				c.k.refuse()
				if report := c.turn(t, "the new rule goes in", false); report.Captured != 2 {
					t.Errorf("the report carries change %d, want 2", report.Captured)
				}
				held, want := c.k.heldNow(), capturedSet(entries[1])
				if len(held) != len(want) || slices.ContainsFunc(want, func(rule Rule) bool { return !slices.Contains(held, rule) }) {
					t.Errorf("the kernel holds %s, want %s", ruleNames(held), ruleNames(want))
				}
			})
		}
	}
}

// A start leads nothing by the rules a killed daemon left for an entry that is gone. The tun took the default of their table with it, and the
// start puts that back only behind the last lookup.
func TestCapturedStartLeadsNoEntryOfAnEarlierRun(t *testing.T) {
	next := []CapturedEntry{{To: prefix("198.51.100.0/24")}, {To: prefix("2001:db8:d::/48")}}
	for name, stays := range map[string][]Rule{"each old rule goes": nil, "an old lookup stays": {capturedUnsourced(capturedTargets[FamilyIPv4])}} {
		t.Run(name, func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses)
			for _, rule := range capturedSet(capturedAny) {
				c.k.rules[rule] = true
			}
			c.k.failDel = map[Rule]error{}
			for _, rule := range stays {
				c.k.failDel[rule] = errors.New("refused")
			}
			c.k.watch = func(after string) {
				for _, to := range capturedInside {
					if c.k.leads(to) {
						t.Errorf("after %s a connect to %s goes into the tun", after, to)
					}
				}
			}
			c.take(next...)
			check := func(step string, four bool) {
				t.Helper()
				if got := [2]bool{c.k.leads(next[0].To.Addr().Next()), c.k.leads(next[1].To.Addr().Next())}; got != [2]bool{four, true} {
					t.Errorf("%s: the new entries lead %v, want IPv4 %v and IPv6", step, got, four)
				}
			}
			c.turn(t, "the start", stays != nil)
			check("the start", stays == nil)
			c.k.failDel = nil
			c.turn(t, "the next pass", false)
			check("the next pass", true)
		})
	}
}

// The report carries a change only once no rule of an entry it took out is left, and a fault of another rule does not hold it back
func TestCapturedReportWaitsForItsOwnRulesAlone(t *testing.T) {
	fault := errors.New("refused")
	t.Run("a rule of the entry stays", func(t *testing.T) {
		c := newCapturedCase(t, leadAddresses)
		c.take(capturedAny...)
		c.turn(t, "the entries come", false)
		c.take()
		stays := capturedUnsourced(capturedTargets[FamilyIPv4])
		c.k.failDel = map[Rule]error{stays: fault}
		if report := c.turn(t, "the rule stays", true); report.Captured != 0 {
			t.Errorf("the report carries change %d beside %s", report.Captured, stays)
		}
		if !c.k.steer.routes[steeredIn(FamilyIPv4)] || c.k.steer.routes[steeredIn(FamilyIPv6)] {
			t.Errorf("beside %s the table holds %v, want IPv4's default alone", stays, slices.Collect(maps.Keys(c.k.steer.routes)))
		}
		c.k.failDel = nil
		if report := c.turn(t, "the rule goes", false); report.Captured != 2 || len(c.k.steer.routes) != 0 {
			t.Errorf("the report carries change %d and the table holds %d defaults, want 2 and none", report.Captured, len(c.k.steer.routes))
		}
	})
	t.Run("a goto and the nop of the entry stay", func(t *testing.T) {
		c := newCapturedCase(t, leadAddresses)
		c.take(capturedAny...)
		c.turn(t, "the entries come", false)
		c.take()
		c.k.failDel = map[Rule]error{}
		for _, rule := range c.k.heldNow() {
			if isCapturedRule(rule) && rule.action != actionLookup {
				c.k.failDel[rule] = fault
			}
		}
		if report := c.turn(t, "they stay", true); report.Captured != 2 || len(c.k.steer.routes) != 0 {
			t.Errorf("the report carries change %d and the table holds %d defaults, want 2 and none", report.Captured, len(c.k.steer.routes))
		}
	})
	t.Run("another rule is missing", func(t *testing.T) {
		c := newCapturedCase(t, leadAddresses)
		c.k.failAddRule[Rule{Family: FamilyIPv4, Priority: priorityOwn, From: leadAddresses[0], Table: DefaultTable}] = fault
		c.take(capturedAny...)
		if report := c.turn(t, "the entries come", true); report.Captured != 1 || report.RuleError == "" {
			t.Errorf("the report carries change %d with the rule error %q, want 1 and one", report.Captured, report.RuleError)
		}
		if got := c.faults(); !slices.Equal(got, []string{"", ""}) {
			t.Errorf("the pass finds the faults %q in the entries", got)
		}
	})
	t.Run("the rules cannot be listed", func(t *testing.T) {
		c := newCapturedCase(t, leadAddresses)
		c.take(capturedAny...)
		c.turn(t, "the entries come", false)
		c.take()
		c.k.failRules = fault
		if report := c.turn(t, "no listing", true); report.Captured != 0 || len(c.k.steer.routes) != 2 {
			t.Errorf("the report carries change %d and the table holds %d defaults, want none and both", report.Captured, len(c.k.steer.routes))
		}
		c.k.failRules = nil
		c.turn(t, "the rules are back", false)
	})
}

// An exit does not wait for a rule of an entry that the kernel refuses, neither on a node that runs nor at a start beside the down set
func TestRefusedRuleOfAnEntryHoldsUpNoExit(t *testing.T) {
	for name, down := range map[string][]Rule{"a node that runs": nil, "a start": downRules(exitPassOverlay)} {
		t.Run(name, func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses)
			for _, rule := range down {
				c.k.rules[rule] = true
			}
			refused := capturedUnsourced(capturedTargets[FamilyIPv4])
			c.k.refuse(refused)
			c.take(capturedAny...)
			report := c.turn(t, "the rule is refused", true)
			report.Change = 1
			if !report.Settles(1, report.Asked) || !strings.Contains(report.OtherError, refused.String()) {
				t.Errorf("the report is %+v, want it to settle the change and to name %s", report, refused)
			}
			if held := c.k.heldNow(); slices.ContainsFunc(held, isDownRule) {
				t.Errorf("the pass left %s", ruleNames(held))
			}
			if got := c.faults(); len(got) != 2 || got[0] == "" || got[1] != "" {
				t.Errorf("the pass finds the faults %q, want one in IPv4 alone", got)
			}
		})
	}
}

// An entry whose family the tun holds no overlay address of, or whose default does not go in, is told by its fault, and neither holds up
// the other family or the report an exit waits for
func TestCapturedEntryTellsItsFault(t *testing.T) {
	t.Run("no address", func(t *testing.T) {
		c := newCapturedCase(t, leadAddresses[1:])
		c.take(capturedAny...)
		if report := c.turn(t, "no IPv4 address", false); report.Captured != 1 {
			t.Errorf("the report carries change %d, want 1", report.Captured)
		}
		if got := c.faults(); len(got) != 2 || !strings.Contains(got[0], "no ipv4 address") || got[1] != "" {
			t.Errorf("the pass finds the faults %q", got)
		}
		if slices.ContainsFunc(c.k.heldNow(), func(rule Rule) bool { return isCapturedRule(rule) && rule.Family == FamilyIPv4 }) || !c.k.leads(capturedInside[1]) {
			t.Errorf("the kernel holds %s", ruleNames(c.k.heldNow()))
		}
	})
	t.Run("no default", func(t *testing.T) {
		c := newCapturedCase(t, leadAddresses)
		c.k.steer.fail = errors.New("refused")
		bus := events.New()
		c.r.rt.Events = bus
		c.take(capturedAny...)
		report := c.turn(t, "the default is refused", true)
		if report.OtherError == "" || report.RouteError != "" || report.RuleError != "" {
			t.Errorf("the report is %+v, want the fault beside the routes and the rules an exit waits for", report)
		}
		for _, fault := range c.faults() {
			if !strings.Contains(fault, "lacks a rule or the default") {
				t.Errorf("the pass finds the fault %q", fault)
			}
		}
		if held := c.k.heldNow(); slices.ContainsFunc(held, isCapturedRule) {
			t.Errorf("without a default the kernel holds %s", ruleNames(held))
		}
		c.turn(t, "the default is refused again", true)
		c.k.steer.fail = nil
		c.turn(t, "the default goes in", false)
		if got := c.faults(); !slices.Equal(got, []string{"", ""}) {
			t.Errorf("the pass finds the faults %q", got)
		}
		c.turn(t, "nothing changes", false)
		var told []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.capture" }, 0) {
			told = append(told, fmt.Sprintf("%s %s %t", event.Attrs["to"], event.Attrs["captured"], event.Attrs["reason"] != ""))
		}
		four, six := capturedAny[0].To.String(), capturedAny[1].To.String()
		if want := []string{four + " false true", six + " false true", four + " true false", six + " true false"}; !slices.Equal(told, want) {
			t.Errorf("the events tell %q, want one for each change, %q", told, want)
		}
	})
}

// A pass without the entry and a stop both take out what a run before this one left
func TestCapturedLeftoversGo(t *testing.T) {
	left := capturedSet(capturedAny)
	for name, act := range map[string]func(*testing.T, *capturedCase){
		"a pass": func(t *testing.T, c *capturedCase) { c.turn(t, "the first pass", false) },
		"a stop": func(t *testing.T, c *capturedCase) {
			if err := c.r.withdraw(errStopped); err != nil {
				t.Errorf("the stop returned %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCapturedCase(t, leadAddresses)
			for _, rule := range left {
				c.k.rules[rule] = true
			}
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				c.k.steer.routes[steeredIn(family)] = true
			}
			act(t, c)
			if slices.ContainsFunc(c.k.heldNow(), isCapturedRule) || len(c.k.steer.routes) != 0 {
				t.Errorf("%s left %s and %d defaults", name, ruleNames(c.k.heldNow()), len(c.k.steer.routes))
			}
		})
	}
}
