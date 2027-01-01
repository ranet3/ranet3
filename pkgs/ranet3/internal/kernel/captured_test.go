// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"math"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

const capturedTable = DefaultTable + 2

// capturedTargets holds the destination of the entries below in each family, and capturedFrom the exit's own address
var (
	capturedTargets = map[Family]netip.Prefix{FamilyIPv4: prefix("203.0.113.0/24"), FamilyIPv6: prefix("2001:db8:c::/48")}
	capturedFrom    = map[Family]netip.Prefix{FamilyIPv4: prefix("192.0.2.7/32"), FamilyIPv6: prefix("3fff::7/128")}
	capturedAny     = []CapturedEntry{{To: capturedTargets[FamilyIPv4]}, {To: capturedTargets[FamilyIPv6]}}
	capturedOwn     = []CapturedEntry{{From: capturedFrom[FamilyIPv4], To: capturedTargets[FamilyIPv4]}, {From: capturedFrom[FamilyIPv6], To: capturedTargets[FamilyIPv6]}}
)

// capturedViews is each kind of node, with no entry captured
func capturedViews() map[string]exitView {
	return map[string]exitView{
		"a leaf":                      {},
		"a leaf with an exit chosen":  {on: true, network: exitPassHost()},
		"a leaf with the kill switch": {on: true, network: exitPassHost(), fallback: true, own: flowOwn},
		"an exit":                     {anExit: true, ports: flowPorts},
		"an exit with a path":         {on: true, anExit: true, ports: flowPorts},
	}
}

// emptyTables is the mesh's table on an exit without a path, which installs no default there
func emptyTables(view exitView) []schema.TableID {
	if view.anExit && !view.on {
		return []schema.TableID{DefaultTable}
	}
	return nil
}

func withCaptured(view exitView, entries []CapturedEntry) exitView {
	view.captured, view.steer = entries, capturedTable
	return view
}

// The entry takes what the host itself sends to its destination, on an exit its own new TCP and UDP flows alone. Every other send ends
// where it does without the entry.
func TestCapturedRulesLeadOnlyTheHostsOwnSends(t *testing.T) {
	const icmp = 1
	none := netip.Addr{}
	for name, view := range capturedViews() {
		without, empty := derivedRules(DefaultTable, exitPassOverlay, flowOwn, view), emptyTables(view)
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			own, _, _ := flowSources(family)
			foreign, outside := addr("203.0.113.9"), addr("198.51.100.1")
			if family == FamilyIPv6 {
				foreign, outside = addr("2001:db8:9::9"), addr("2001:db8:9::1")
			}
			inside := capturedTargets[family].Addr().Next()
			for _, c := range []struct {
				name       string
				send       flowSend
				leaf, exit bool
			}{
				{"a connect that names nothing", flowSend{"lo", none, 0, protocolTCP, 0, 443}, true, true},
				{"its lookup once it has a source", flowSend{"lo", own, 0, protocolTCP, 0, 443}, true, true},
				{"its lookup once it has a port", flowSend{"lo", own, 0, protocolTCP, 40000, 443}, true, true},
				{"a datagram with no source", flowSend{"lo", none, 0, protocolUDP, 40000, 53}, true, true},
				{"a service's answer", flowSend{"lo", own, 0, protocolTCP, 22, 40000}, true, false},
				{"a datagram from a service's port", flowSend{"lo", own, 0, protocolUDP, 53, 40000}, true, false},
				{"a BGP session", flowSend{"lo", own, 0, protocolTCP, 40000, 179}, true, false},
				{"an echo with no source", flowSend{"lo", none, 0, icmp, 0, 0}, true, false},
				{"an echo from the overlay address", flowSend{"lo", own, 0, icmp, 0, 0}, true, false},
				{"a connect from an address that is not ours", flowSend{"lo", foreign, 0, protocolTCP, 40000, 443}, false, false},
				{"a marked datagram with no source", flowSend{"lo", none, schema.UnderlayMark, protocolUDP, 40000, 53}, false, false},
				{"a forwarded segment from the overlay address", flowSend{"eth0", own, 0, protocolTCP, 40000, 443}, false, false},
			} {
				for entry, captured := range map[string][]CapturedEntry{"to": capturedAny, "from and to": capturedOwn} {
					rules := derivedRules(DefaultTable, exitPassOverlay, flowOwn, withCaptured(view, captured))
					leads := c.leaf && !view.anExit || c.exit && view.anExit
					if entry == "from and to" {
						leads = leads && c.send.from == own
					}
					want := flowEndsTo(family, inside, c.send, without, empty...)
					if leads {
						want = capturedTable
					}
					if got := flowEndsTo(family, inside, c.send, rules, empty...); got != want {
						t.Errorf("%s, %s, entry with %s: %s ends at table %d, want %d", name, family, entry, c.name, got, want)
					}
					if got, want := flowEndsTo(family, outside, c.send, rules, empty...), flowEndsTo(family, outside, c.send, without, empty...); got != want {
						t.Errorf("%s, %s, entry with %s: %s outside the entry ends at table %d, want %d", name, family, entry, c.name, got, want)
					}
				}
			}
		}
	}
}

// Each lookup of one connect to an entry ends at the same table, whatever port the program bound and whether it named its source
func TestCapturedRulesKeepOneConnectInOneTable(t *testing.T) {
	for name, view := range capturedViews() {
		rules, empty := derivedRules(DefaultTable, exitPassOverlay, flowOwn, withCaptured(view, capturedAny)), emptyTables(view)
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			own, _, _ := flowSources(family)
			to := capturedTargets[family].Addr().Next()
			for _, bound := range []uint16{0, 22, flowPorts.First, 61000, 65535} {
				port := bound
				if port == 0 {
					port = flowPorts.First
				}
				first := flowEndsTo(family, to, flowSend{"lo", netip.Addr{}, 0, protocolTCP, bound, 443}, rules, empty...)
				named := flowEndsTo(family, to, flowSend{"lo", own, 0, protocolTCP, bound, 443}, rules, empty...)
				last := flowEndsTo(family, to, flowSend{"lo", own, 0, protocolTCP, port, 443}, rules, empty...)
				if first != named || named != last {
					t.Errorf("%s, %s: a connect bound to port %d ends at tables %d, %d and %d", name, family, bound, first, named, last)
				}
			}
		}
	}
}

// Captured entries add rules at their own priorities and change no other, and add none where they cannot lead
func TestCapturedRulesStandApart(t *testing.T) {
	at := func(rules []Rule, family Family) []uint32 {
		var out []uint32
		for _, rule := range rules {
			if isCapturedRule(rule) && rule.Family == family {
				out = append(out, rule.Priority)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	for name, view := range capturedViews() {
		without := derivedRules(DefaultTable, exitPassOverlay, flowOwn, view)
		if slices.ContainsFunc(without, isCapturedRule) {
			t.Errorf("%s holds a rule of an entry with none captured", name)
		}
		with := derivedRules(DefaultTable, exitPassOverlay, flowOwn, withCaptured(view, capturedAny))
		if others := slices.DeleteFunc(slices.Clone(with), isCapturedRule); !slices.Equal(others, without) {
			t.Errorf("%s: captured entries change the other rules:\n%s\nwant\n%s", name, ruleNames(others), ruleNames(without))
		}
		four, six := []uint32{5412, 5416, 5418}, []uint32{5412, 5414, 5416, 5418}
		if view.anExit {
			four, six = slices.Insert(four, 0, 5411), slices.Insert(six, 0, 5411)
		}
		if got := at(with, FamilyIPv4); !slices.Equal(got, four) {
			t.Errorf("%s: IPv4 holds rules at %v, want %v", name, got, four)
		}
		if got := at(with, FamilyIPv6); !slices.Equal(got, six) {
			t.Errorf("%s: IPv6 holds rules at %v, want %v", name, got, six)
		}

		bare := withCaptured(view, capturedAny)
		bare.uncaptured = []Family{FamilyIPv4}
		rules := derivedRules(DefaultTable, exitPassOverlay, flowOwn, bare)
		if got := at(rules, FamilyIPv4); got != nil {
			t.Errorf("%s: IPv4 without an address on the tun holds rules at %v", name, got)
		}
		if got := at(rules, FamilyIPv6); !slices.Equal(got, six) {
			t.Errorf("%s: IPv6 holds rules at %v beside an IPv4 without an address, want %v", name, got, six)
		}
	}
	twice := derivedRules(DefaultTable, exitPassOverlay, flowOwn, withCaptured(exitView{anExit: true, ports: flowPorts}, slices.Concat(capturedAny, capturedOwn)))
	for i, rule := range twice {
		if slices.Contains(twice[:i], rule) {
			t.Errorf("two entries to one destination derive %s twice", rule)
		}
	}
	unread := withCaptured(exitView{anExit: true}, capturedAny)
	if rules := derivedRules(DefaultTable, exitPassOverlay, flowOwn, unread); slices.ContainsFunc(rules, isCapturedRule) {
		t.Error("an exit that cannot read the range of new flows holds a rule of an entry")
	}
}

// A lookup of an entry waits for the nop and the gotos of its own destination and for 5400, 5410 and 5490, a withdrawal takes it out ahead
// of them, and the nop goes last
func TestCapturedLookupsRestOnTheirOwnGotos(t *testing.T) {
	second := CapturedEntry{To: prefix("2001:db8:d::/48")}
	rules := derivedRules(DefaultTable, exitPassOverlay, flowOwn, withCaptured(exitView{on: true, anExit: true, ports: flowPorts}, append(slices.Clone(capturedAny), second)))
	order := withdrawOrder(rules)
	seen := 0
	for _, rule := range rules {
		rests := restsOn(rule, rules)
		if !isCapturedRule(rule) || rule.action != actionLookup {
			if slices.ContainsFunc(rests, isCapturedRule) {
				t.Errorf("%s rests on a rule of an entry", rule)
			}
			continue
		}
		seen++
		// the nop, three gotos of ports and the three rules of every node, ahead of a lookup with no source the one from the exit's address in
		// its flow, and over IPv6 the two gotos that take every source there is
		want := 7
		if rule.Priority == priorityCapturedUnsourced {
			want = 8
			if rule.Family == FamilyIPv6 {
				want = 10
			}
		}
		if len(rests) != want {
			t.Errorf("%s rests on %d rules, want %d: %s", rule, len(rests), want, ruleNames(rests))
		}
		for _, ahead := range rests {
			every := slices.Contains([]uint32{priorityUnderlayPastMesh, priorityMain, priorityMeshEnd}, ahead.Priority)
			if ahead.Family != rule.Family || !every && (!isCapturedRule(ahead) || ahead.action == actionGoto && ahead.To != rule.To) {
				t.Errorf("%s rests on %s", rule, ahead)
			}
			if slices.Index(order, ahead) < slices.Index(order, rule) {
				t.Errorf("a withdrawal takes %s out ahead of %s", ahead, rule)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no lookup of an entry was derived, so this proves nothing")
	}
	for i, rule := range order {
		if rule.Priority == priorityCapturedEnd && slices.ContainsFunc(order[i:], func(later Rule) bool { return later.target == priorityCapturedEnd && later.Family == rule.Family }) {
			t.Errorf("a withdrawal takes %s out ahead of a goto to it", rule)
		}
	}
}

func TestSteerTable(t *testing.T) {
	key := func(id schema.TableID) *Sourced { return &Sourced{ID: id} }
	for _, c := range []struct {
		table Table
		want  schema.TableID
	}{
		{Table{}, 202},
		{Table{Sourced: key(0)}, 202},
		{Table{Sourced: key(300)}, 202},
		{Table{Sourced: key(202)}, 0},
		{Table{ID: 250}, 252},
		{Table{ID: 251}, 0},
		{Table{ID: 252}, 0},
		{Table{ID: 256}, 258},
		{Table{ID: math.MaxUint32 - 2}, math.MaxUint32},
		{Table{ID: math.MaxUint32 - 1}, 0},
		{Table{ID: math.MaxUint32}, 0},
	} {
		got, err := c.table.SteerTable()
		if got != c.want || (err == nil) != (c.want != 0) {
			t.Errorf("cap.table id %d with the key %+v gives table %d, %v, want %d", c.table.ID, c.table.Sourced, got, err, c.want)
		}
	}
}
