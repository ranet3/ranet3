// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

var (
	flowPorts = Ports{32768, 60999}
	// flowOwn is an exit's own prefixes in each family: its address in the overlay, the LAN its uplink lies in, and a prefix outside
	// the overlay that holds the overlay whole
	flowOwn = []netip.Prefix{
		prefix("192.0.2.7/32"), prefix("198.51.100.0/24"), prefix("192.0.0.0/16"),
		prefix("3fff::7/128"), prefix("2001:db8:a::/64"), prefix("3fff::/16"),
	}
)

// flowSources is an address of each of flowOwn's three kinds
func flowSources(family Family) (own, lan, beside netip.Addr) {
	if family == FamilyIPv4 {
		return addr("192.0.2.7"), addr("198.51.100.10"), addr("192.0.3.1")
	}
	return addr("3fff::7"), addr("2001:db8:a::10"), addr("3fff:f000::1")
}

// flowSend is one lookup of Linux to a destination that only a default holds
type flowSend struct {
	iif          string
	from         netip.Addr // the zero address where none is chosen yet
	mark         uint32
	proto        uint8
	sport, dport uint16
}

// flowEnds is the table whose default answers s under rules, main where no lookup of the mesh's table takes it. A lookup that
// suppresses a default answers no such send, one to a prefix holds no such destination, and a goto with no rule at its target is
// passed over.
func flowEnds(family Family, s flowSend, rules []Rule) schema.TableID {
	return flowEndsTo(family, netip.Addr{}, s, rules)
}

// flowEndsTo is flowEnds for a send to an address that a rule may name. A lookup of a table in empty finds no default there and goes
// on to the next rule.
func flowEndsTo(family Family, to netip.Addr, s flowSend, rules []Rule, empty ...schema.TableID) schema.TableID {
	from := s.from
	if !from.IsValid() && family == FamilyIPv4 {
		from = netip.IPv4Unspecified()
	}
	ordered := slices.Clone(rules)
	slices.SortStableFunc(ordered, func(a, b Rule) int { return cmp.Compare(a.Priority, b.Priority) })
	past := uint32(0)
	for _, rule := range ordered {
		switch {
		case rule.Family != family, rule.Priority < past, rule.To.IsValid() && !rule.To.Prefix.Contains(to), rule.suppress.set,
			rule.IIF != "" && rule.IIF != s.iif,
			rule.FWMark != 0 && rule.FWMark != s.mark,
			rule.From.IsValid() && (!from.IsValid() || !rule.From.Prefix.Contains(from)),
			rule.flow.Proto != 0 && rule.flow.Proto != s.proto,
			!inPorts(rule.flow.Sport, s.sport), !inPorts(rule.flow.Dport, s.dport):
			continue
		}
		switch rule.action {
		case actionGoto:
			if slices.ContainsFunc(rules, func(land Rule) bool { return land.Family == family && land.Priority == rule.target }) {
				past = rule.target
			}
		case actionLookup:
			if !slices.Contains(empty, rule.Table) {
				return rule.Table
			}
		}
	}
	return schema.TableMain
}

// Only TCP and UDP the exit sends itself, from no source or its own overlay address and from the ports of new flows, take the path.
// What it forwards, what its services answer, BGP, the marked underlay and every other source and protocol end at main.
func TestOwnFlowRulesLeadOnlyTheExitsOwnNewFlows(t *testing.T) {
	const icmp, tunnel, high = 1, 51820, 61000
	rules := derivedRules(DefaultTable, exitPassOverlay, flowOwn, exitView{on: true, anExit: true, ports: flowPorts})
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		own, lan, beside := flowSources(family)
		none := netip.Addr{}
		for _, c := range []struct {
			name string
			send flowSend
			path bool
		}{
			{"a connect that names nothing", flowSend{"lo", none, 0, protocolTCP, 0, 443}, true},
			{"its lookup once it has a source", flowSend{"lo", own, 0, protocolTCP, 0, 443}, true},
			{"its lookup once it has a port", flowSend{"lo", own, 0, protocolTCP, 40000, 443}, true},
			{"a connect from a port of new flows", flowSend{"lo", none, 0, protocolTCP, 40000, 443}, true},
			{"a datagram with no source", flowSend{"lo", none, 0, protocolUDP, 40000, 53}, true},
			{"a datagram from the overlay address", flowSend{"lo", own, 0, protocolUDP, 40000, 53}, true},
			{"a connect from a service's port with no source", flowSend{"lo", none, 0, protocolTCP, 22, 443}, false},
			{"an answer from a service's port", flowSend{"lo", own, 0, protocolTCP, 22, 40000}, false},
			{"an answer from a port above the range", flowSend{"lo", own, 0, protocolTCP, high, 40000}, false},
			{"a datagram from a service's port with no source", flowSend{"lo", none, 0, protocolUDP, 53, 40000}, false},
			{"a datagram's answer from a service's port", flowSend{"lo", own, 0, protocolUDP, 53, 40000}, false},
			{"a datagram's answer from a port of new flows", flowSend{"lo", own, 0, protocolUDP, tunnel, 40000}, true},
			{"a BGP session with no source", flowSend{"lo", none, 0, protocolTCP, 0, 179}, false},
			{"a BGP session from the overlay address", flowSend{"lo", own, 0, protocolTCP, 40000, 179}, false},
			{"a BGP session's answer", flowSend{"lo", own, 0, protocolTCP, 179, 40000}, false},
			{"an echo with no source", flowSend{"lo", none, 0, icmp, 0, 0}, false},
			{"an error from the overlay address", flowSend{"lo", own, 0, icmp, 0, 0}, false},
			{"a connect from the uplink's address", flowSend{"lo", lan, 0, protocolTCP, 0, 443}, false},
			{"a datagram from the uplink's address", flowSend{"lo", lan, 0, protocolUDP, 40000, 53}, false},
			{"a connect from an own prefix that holds the overlay", flowSend{"lo", beside, 0, protocolTCP, 40000, 443}, false},
			{"a marked connect that names nothing", flowSend{"lo", none, schema.UnderlayMark, protocolTCP, 0, 443}, false},
			{"a marked datagram with no source", flowSend{"lo", none, schema.UnderlayMark, protocolUDP, 40000, 53}, false},
			{"a raw send with no source", flowSend{"lo", none, 0, 255, 0, 0}, false},
			{"a forwarded segment from the overlay address", flowSend{"ranet0", own, 0, protocolTCP, 40000, 443}, false},
			{"a forwarded datagram from the LAN", flowSend{"eth0", lan, 0, protocolUDP, 40000, 53}, false},
		} {
			want := schema.TableMain
			if c.path {
				want = DefaultTable
			}
			if got := flowEnds(family, c.send, rules); got != want {
				t.Errorf("%s, %s ends at table %d, want %d", family, c.name, got, want)
			}
		}
	}
}

// Each lookup of one connect ends at the same table, whatever port the program bound and whether it named its source
func TestOwnFlowRulesKeepOneConnectInOneTable(t *testing.T) {
	for _, ports := range []Ports{flowPorts, {1, 65534}, {1024, 65534}, {1, 1024}} {
		rules := derivedRules(DefaultTable, exitPassOverlay, flowOwn, exitView{on: true, anExit: true, ports: ports})
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			own, _, _ := flowSources(family)
			for _, bound := range []uint16{0, 1, 22, ports.First, ports.Last, 61000, 65534, 65535} {
				chosen := cmp.Or(bound, ports.First)
				var ends []schema.TableID
				for _, look := range []flowSend{
					{"lo", netip.Addr{}, 0, protocolTCP, bound, 443}, {"lo", own, 0, protocolTCP, bound, 443}, {"lo", own, 0, protocolTCP, chosen, 443},
				} {
					ends = append(ends, flowEnds(family, look, rules))
				}
				if ends[0] != ends[1] || ends[1] != ends[2] {
					t.Errorf("%s with new flows from %s, a connect bound to port %d ends at tables %v", family, ports, bound, ends)
				}
			}
		}
	}
}

// An exit writes none of a mode's other rules, and without the range of new flows, or in a family the tun holds no overlay address
// of, none for its own flows either
func TestOwnFlowRulesStandAlone(t *testing.T) {
	network := exitPassHost("br-1")
	view := exitView{on: true, anExit: true, ports: flowPorts, network: network, forwarded: []string{"br-1"}}
	bare, half := view, view
	bare.ports, half.unaddressed = Ports{}, []Family{FamilyIPv4}
	for _, c := range []struct {
		name string
		view exitView
		own  []netip.Prefix
		four []uint32
		six  []uint32
	}{
		{"both families", view, flowOwn, []uint32{5429, 5430, 5440}, []uint32{5429, 5430, 5435, 5440}},
		{"no range", bare, flowOwn, nil, nil},
		{"no IPv4 address", half, flowOwn, nil, []uint32{5429, 5430, 5435, 5440}},
		// the tun's only IPv4 address is another program's, which 5430 would not take
		{"no IPv4 prefix of its own in the overlay", view, flowOwn[1:], nil, []uint32{5429, 5430, 5435, 5440}},
	} {
		got := map[Family][]uint32{}
		for _, rule := range derivedRules(DefaultTable, exitPassOverlay, c.own, c.view) {
			if rule.Priority > priorityUnderlayPastMesh && rule.Priority < priorityMeshEnd && rule.Priority != priorityMain && rule.Priority != priorityMesh {
				got[rule.Family] = append(got[rule.Family], rule.Priority)
				if rule.IIF != linuxLoopback {
					t.Errorf("%s: %s selects more than the host's own sends", c.name, rule)
				}
			}
		}
		for family, want := range map[Family][]uint32{FamilyIPv4: c.four, FamilyIPv6: c.six} {
			if have := slices.Compact(slices.Sorted(slices.Values(got[family]))); !slices.Equal(have, want) {
				t.Errorf("%s: %s holds rules at %v, want %v", c.name, family, have, want)
			}
		}
	}
}

// The rules at 5440 of an exit count as leading a default into the mesh, as a leaf's do, and none of its others does
func TestCatchesDefaultReadsAnExitsOwnFlows(t *testing.T) {
	for _, rule := range derivedRules(DefaultTable, exitPassOverlay, flowOwn, exitView{on: true, anExit: true, ports: flowPorts}) {
		if got, want := rule.dumped(DefaultProtocol).CatchesDefault(), rule.Priority == priorityCatchAll; got != want {
			t.Errorf("%s counts as leading a default %v, want %v", rule, got, want)
		}
	}
}

func TestParsePorts(t *testing.T) {
	for text, want := range map[string]Ports{
		"32768\t60999\n": {32768, 60999},
		"1024 65535":     {1024, 65534},
		"1 65535":        {1, 65534},
		"40000 40000":    {40000, 40000},
		"":               {},
		"32768":          {},
		"0 1024":         {},
		"2048 1024":      {},
		"65535 65535":    {},
		"1024 70000":     {},
		"low high":       {},
	} {
		got, err := ParsePorts(text)
		if got != want || (err == nil) != (want != Ports{}) {
			t.Errorf("%q reads as %v, %v, want %v", text, got, err, want)
		}
	}
}

// apartKernel looks after each write it takes, while watching, for a send of others the rules lead to a default of the mesh's table. It
// takes no write of a rule that refuse names, which is nil for none.
type apartKernel struct {
	*recordingKernel
	watching bool
	refuse   func(op string, rule Rule) error
	led      []string
}

// heldDefaults is the defaults in the mesh's table, a listing that fails or not
func (k *apartKernel) heldDefaults() []Route {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []Route
	for route := range k.routes {
		if schema.CapturesTheMachine(route.Destination, exitPassOverlay) {
			out = append(out, route)
		}
	}
	return out
}

func (k *apartKernel) look(after string) {
	if !k.watching {
		return
	}
	rules := make([]Rule, 0)
	for rule := range k.heldRules() {
		rules = append(rules, rule)
	}
	defaults := k.heldDefaults()
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		if !slices.ContainsFunc(defaults, func(route Route) bool { return familyOf(route.Destination.Addr()) == family }) {
			continue
		}
		own, lan, _ := flowSources(family)
		for name, send := range map[string]flowSend{
			"a forwarded segment":     {"eth0", own, 0, protocolTCP, 40000, 443},
			"a service's answer":      {"lo", own, 0, protocolTCP, 22, 40000},
			"a BGP session":           {"lo", own, 0, protocolTCP, 45000, 179},
			"a send from the uplink":  {"lo", lan, 0, protocolTCP, 45000, 443},
			"an error the host sends": {"lo", own, 0, 1, 0, 0},
			"a marked datagram":       {"lo", netip.Addr{}, schema.UnderlayMark, protocolUDP, 45000, 4500},
		} {
			if flowEnds(family, send, rules) != schema.TableMain {
				k.led = append(k.led, fmt.Sprintf("%s of %s after %s", name, family, after))
			}
		}
	}
}

func (k *apartKernel) AddRoute(route Route) error {
	err := k.recordingKernel.AddRoute(route)
	k.look("add route " + route.String())
	return err
}

func (k *apartKernel) DelRoute(route Route) error {
	err := k.recordingKernel.DelRoute(route)
	k.look("delete route " + route.String())
	return err
}

func (k *apartKernel) AddRule(rule Rule) error {
	if k.refuse != nil {
		if err := k.refuse("add", rule); err != nil {
			return err
		}
	}
	err := k.recordingKernel.AddRule(rule)
	k.look("add rule " + rule.String())
	return err
}

func (k *apartKernel) DelRule(rule Rule) error {
	if k.refuse != nil {
		if err := k.refuse("delete", rule); err != nil {
			return err
		}
	}
	err := k.recordingKernel.DelRule(rule)
	k.look("delete rule " + rule.String())
	return err
}

// flowCase is a reconciler whose node is an exit while it announces defaults, with a path that resolves
type flowCase struct {
	r        *Reconciler
	k        *apartKernel
	ports    Ports
	portsErr error
	fallback Fallback
}

var flowDefaults = []netip.Prefix{ipv4Zero, ipv6Zero}

func newFlowCase(t *testing.T, announced []netip.Prefix) *flowCase {
	t.Helper()
	c := &flowCase{k: &apartKernel{recordingKernel: newRecording(t), watching: true}, ports: flowPorts, fallback: FallbackUplink}
	c.start(announced)
	return c
}

// start runs a daemon with no path on the kernel as the one before it left it
func (c *flowCase) start(announced []netip.Prefix) {
	table := netstack.NewRouteTable()
	for _, own := range []netip.Prefix{prefix("192.0.2.7/32"), prefix("198.51.100.0/24"), prefix("3fff::7/128"), prefix("2001:db8:a::/64")} {
		table.Set(netip.Prefix{}, own, netstack.Local)
	}
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	tbl := Table{Addresses: leadAddresses}.Normalized()
	c.r = newReconciler(tbl, Runtime{
		Interface: "ranet0", Overlay: exitPassOverlay, Announced: announced, Sessions: func() int { return 1 },
		Network:    (&hostNetwork{state: exitPassHost()}).read,
		LocalPorts: func() (Ports, error) { return c.ports, c.portsErr },
	}, tbl.Assigned(announced), table, c.k)
}

// choose reloads the node with a path under the case's fallback, or with none
func (c *flowCase) choose(t *testing.T, path bool, announced []netip.Prefix) {
	t.Helper()
	tbl := Table{Addresses: leadAddresses}
	if path {
		tbl = tbl.WithExit(&ExitMode{Fallback: c.fallback}, steeredSource, []netip.Addr{exitSID}, false, 0)
	}
	if err := c.r.setTable(tbl, exitPassOverlay, announced); err != nil {
		t.Fatal(err)
	}
	if !c.r.adopt() {
		t.Fatal("the reload was not adopted")
	}
}

// flowState tells which of these a pass leaves: a 5430 that selects what the exit forwards too, one for its own flows, and the path's defaults
type flowState struct{ wide, own, defaults bool }

// turn runs a pass, which settles the change it is asked for where it does not fail and nowhere else
func (c *flowCase) turn(t *testing.T, step string, fails bool, want flowState) {
	t.Helper()
	report, err := c.r.reconcileTurn()
	if (err != nil) != fails {
		t.Errorf("%s: the pass returned %v, want a failure %v", step, err, fails)
	}
	report.Change = 1
	if settles := report.Settles(1, report.Asked); settles == fails {
		t.Errorf("%s: the pass settles the change %v, want %v, its report is %+v", step, settles, !fails, report)
	}
	got := flowState{defaults: len(c.k.heldDefaults()) > 0}
	for rule := range c.k.heldRules() {
		if rule.Priority == priorityOwn {
			got.wide, got.own = got.wide || rule.flow == Flow{}, got.own || rule.flow != Flow{}
		}
	}
	if got != want {
		t.Errorf("%s: the pass left %+v, want %+v", step, got, want)
	}
	for _, led := range c.k.led {
		t.Errorf("%s: the rules led %s", step, led)
	}
	c.k.led = nil
}

// wideRule is the 5430 of the exit's own address with no path
func (c *flowCase) wideRule() Rule {
	return Rule{Family: FamilyIPv4, Priority: priorityOwn, From: schema.PrefixFrom(prefix("192.0.2.7/32")), Table: c.r.table.ID}
}

// No write of any pass leads what others send, or what the exit's services answer, to the path's defaults: not as the path is chosen
// or left, not where a rule or a route cannot go, and not where the rules or the ports cannot be read
func TestExitPathNeverLeadsWhatOthersSend(t *testing.T) {
	off, on := flowState{wide: true}, flowState{own: true, defaults: true}
	fault := errors.New("refused")
	chosen := func(t *testing.T) *flowCase {
		c := newFlowCase(t, flowDefaults)
		c.turn(t, "no path", false, off)
		c.choose(t, true, flowDefaults)
		c.turn(t, "the path chosen", false, on)
		return c
	}
	t.Run("chosen and left", func(t *testing.T) {
		c := chosen(t)
		if got, want := c.r.exitLeads(), (ExitLeads{ExitLeadTUN, ExitLeadTUN}); got != want {
			t.Errorf("the report says that the path leads %+v, want %+v", got, want)
		}
		c.turn(t, "a pass with nothing to do", false, on)
		c.choose(t, false, flowDefaults)
		c.turn(t, "the path left", false, off)
	})
	t.Run("the rule of an exit with no path stays", func(t *testing.T) {
		c := newFlowCase(t, flowDefaults)
		c.turn(t, "no path", false, off)
		c.k.failDel = map[Rule]error{c.wideRule(): fault}
		c.choose(t, true, flowDefaults)
		c.turn(t, "the rule stays", true, flowState{wide: true, own: true})
		c.k.failDel = nil
		c.turn(t, "the rule goes", false, on)
	})
	t.Run("the defaults stay", func(t *testing.T) {
		c := chosen(t)
		for _, route := range steered() {
			c.k.fakeKernel.failDel[route] = syscall.EBUSY
		}
		c.choose(t, false, flowDefaults)
		c.turn(t, "the defaults stay", true, flowState{defaults: true})
		clear(c.k.fakeKernel.failDel)
		c.turn(t, "the defaults go", false, flowState{wide: true})
	})
	t.Run("the ports cannot be read", func(t *testing.T) {
		c := chosen(t)
		c.portsErr = fault
		c.turn(t, "no ports", true, flowState{})
		c.portsErr = nil
		c.turn(t, "the ports are back", false, on)
	})
	t.Run("the rules cannot be listed while one path gives way to another", func(t *testing.T) {
		c := chosen(t)
		c.k.failRules = fault
		c.choose(t, true, flowDefaults)
		c.turn(t, "no rules", true, on)
		c.turn(t, "still no rules", true, on)
		c.k.failRules = nil
		c.turn(t, "the rules are back", false, on)
	})
	t.Run("a start that cannot list the rules", func(t *testing.T) {
		c := chosen(t)
		c.start(flowDefaults)
		c.k.failRules = fault
		c.choose(t, true, flowDefaults)
		c.turn(t, "no rules", true, flowState{own: true})
		c.k.failRules = nil
		c.turn(t, "the rules are back", false, on)
	})
	t.Run("a start without the path cannot list the routes", func(t *testing.T) {
		c := chosen(t)
		c.start(flowDefaults)
		c.k.failList = fault
		c.turn(t, "no routes", true, flowState{defaults: true})
		c.k.failList = nil
		c.turn(t, "the routes are back", false, off)
	})
	t.Run("the host's range moves", func(t *testing.T) {
		c := chosen(t)
		c.ports = Ports{40000, 50000}
		c.turn(t, "another range", false, on)
		for rule := range c.k.heldRules() {
			if rule.flow.Proto == protocolUDP && rule.flow.Sport != c.ports {
				t.Errorf("%s stands beside new flows from %s", rule, c.ports)
			}
		}
	})
	t.Run("another writer takes a goto", func(t *testing.T) {
		c := chosen(t)
		c.k.mu.Lock()
		for rule := range c.k.rules {
			if rule.Priority == priorityHostPastMesh {
				delete(c.k.rules, rule)
			}
		}
		c.k.mu.Unlock()
		// the rules led a service's answer from that write until the pass, which has to take the lookups out ahead of its other writes
		c.k.watching = false
		before := len(c.k.taken())
		c.turn(t, "the goto is back", false, on)
		for _, write := range c.k.taken()[before:] {
			if write.op == "add rule" && write.rule.Priority == priorityHostPastMesh {
				break
			}
			if write.op != "delete rule" || write.rule.Priority != priorityOwn && write.rule.Priority != priorityCatchAll {
				t.Errorf("ahead of the goto the pass wrote %+v", write)
			}
		}
		if first := c.k.taken()[before]; first.op != "delete rule" {
			t.Errorf("the pass began with %+v and not with a lookup taken out", first)
		}
	})
	t.Run("the kernel refuses a goto", func(t *testing.T) {
		c := newFlowCase(t, flowDefaults)
		c.turn(t, "no path", false, off)
		refused := Rule{Family: FamilyIPv4, Priority: priorityHostPastMesh, IIF: linuxLoopback, flow: Flow{Proto: protocolTCP, Dport: Ports{portBGP, portBGP}}, action: actionGoto, target: priorityMeshEnd}
		c.k.failAddRule[refused] = fault
		c.choose(t, true, flowDefaults)
		// IPv6 has all of its rules, so its lookups are in
		c.turn(t, "the goto is refused", true, on)
		for rule := range c.k.heldRules() {
			if rule.Family == FamilyIPv4 && rule.flow != (Flow{}) && rule.action == actionLookup {
				t.Errorf("%s stands without %s ahead of it", rule, refused)
			}
		}
		delete(c.k.failAddRule, refused)
		c.turn(t, "the goto goes in", false, on)
	})
	t.Run("the kernel takes a lookup back no more", func(t *testing.T) {
		for _, priority := range []uint32{priorityOwn, priorityCatchAll} {
			for _, proto := range []uint8{protocolTCP, protocolUDP} {
				c := chosen(t)
				var refused Rule
				for rule := range c.k.heldRules() {
					if rule.Family == FamilyIPv4 && rule.Priority == priority && rule.flow.Proto == proto {
						refused = rule
					}
				}
				c.k.mu.Lock()
				delete(c.k.rules, refused)
				c.k.failAddRule[refused] = fault
				c.k.mu.Unlock()
				// twice, since the first pass finds the other lookups standing and the second has to leave them out
				for range 2 {
					c.turn(t, "no "+refused.String(), true, on)
					rules := make([]Rule, 0)
					for rule := range c.k.heldRules() {
						rules = append(rules, rule)
					}
					unsourced := flowEnds(FamilyIPv4, flowSend{"lo", netip.Addr{}, 0, proto, flowPorts.First, 443}, rules)
					named := flowEnds(FamilyIPv4, flowSend{"lo", leadAddresses[0].Addr(), 0, proto, flowPorts.First, 443}, rules)
					if unsourced == DefaultTable && named != DefaultTable {
						t.Errorf("without %s a send ends at table %d before it has a source and at %d after", refused, unsourced, named)
					}
					if got, want := c.r.exitLeads(), (ExitLeads{ExitLeadNoRule, ExitLeadTUN}); got != want {
						t.Errorf("without %s the report says that the path leads %+v, want %+v", refused, got, want)
					}
				}
				c.k.mu.Lock()
				delete(c.k.failAddRule, refused)
				c.k.mu.Unlock()
				c.turn(t, "the lookup is back", false, on)
			}
		}
	})
	t.Run("a node under a path becomes an exit", func(t *testing.T) {
		c := newFlowCase(t, nil)
		// a node that is no exit has both by design, since it forwards for nobody
		c.k.watching = false
		c.choose(t, true, nil)
		c.turn(t, "no exit", false, flowState{wide: true, defaults: true})
		c.k.failDel = map[Rule]error{c.wideRule(): fault}
		c.choose(t, true, flowDefaults)
		c.turn(t, "an exit whose old rule stays", true, flowState{wide: true, own: true})
		c.k.failDel, c.k.watching = nil, true
		c.turn(t, "an exit", false, on)
	})
	t.Run("a leaf's lookup stays and the tun cannot be listed", func(t *testing.T) {
		c := newFlowCase(t, nil)
		c.k.watching = false
		c.choose(t, true, nil)
		c.turn(t, "no exit", false, flowState{wide: true, defaults: true})
		c.k.failDel = map[Rule]error{{Family: FamilyIPv4, Priority: priorityCatchAll, IIF: linuxLoopback, Table: c.r.table.ID}: fault}
		c.choose(t, true, flowDefaults)
		c.turn(t, "an exit whose old lookup stays", true, flowState{own: true})
		c.k.failAddrs = fault
		c.turn(t, "no addresses", true, flowState{own: true})
		c.k.failAddrs, c.k.failDel, c.k.watching = nil, nil, true
		c.turn(t, "an exit", false, on)
	})
	// the first table of that reload has the new role and the old exit, whose kill switch stands until the second one
	t.Run("a leaf that refuses becomes an exit", func(t *testing.T) {
		c := newFlowCase(t, nil)
		c.k.watching = false
		c.fallback = FallbackNone
		c.choose(t, true, nil)
		c.turn(t, "no exit", false, flowState{wide: true, defaults: true})
		leaf := c.k.heldRules()
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			if !leaf[Rule{Family: family, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}] {
				t.Fatalf("%s: the leaf refuses nothing, so this proves nothing", family)
			}
		}
		c.choose(t, true, flowDefaults)
		c.turn(t, "the table between", false, flowState{wide: true, defaults: true})
		if got := c.k.heldRules(); !maps.Equal(got, leaf) {
			t.Errorf("the table between holds %v, want the leaf's %v", got, leaf)
		}
		c.fallback = FallbackUplink
		c.choose(t, true, flowDefaults)
		c.turn(t, "an exit", false, on)
	})
}
