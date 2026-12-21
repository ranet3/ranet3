// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

var (
	steeredOverlay = prefixes(prefix("192.0.2.0/24"), prefix("3fff::/20"))
	steeredSource  = addr("3fff::1")
	waypointSID    = addr("3fff:7::1")
	exitSID        = addr("3fff:8::46")
	ownSID         = addr("3fff:9::9")
	meshSubnet     = Route{Destination: prefix("198.51.100.0/24")}
)

func modeThree(sids ...netip.Addr) Table {
	return Table{}.WithExit(&ExitMode{}, steeredSource, sids, false, 0)
}

// steered is mode 3's two defaults as the kernel holds them
func steered() []Route {
	return []Route{{Destination: prefix("0.0.0.0/0")}, {Destination: prefix("::/0"), Metric: defaultIPv6Metric}}
}

// countedHeld is every route the fake holds that counts as a default with the overlay, sorted
func countedHeld(f *fakeKernel, overlay []schema.Prefix) []Route {
	return slices.DeleteFunc(f.snapshot(), func(route Route) bool { return !schema.CapturesTheMachine(route.Destination, overlay) })
}

// learnedDefaults is another exit's routes that count, plain and source-specific, a /1 pair among them
func learnedDefaults() []mirrorEntry {
	return []mirrorEntry{
		{destination: prefix("0.0.0.0/1"), value: learned},
		{destination: prefix("128.0.0.0/1"), value: learned},
		{destination: prefix("::/0"), value: learned},
		{source: prefix("3fff::/20"), destination: prefix("::/0"), value: learned},
	}
}

// host is a SID's /128 as the node serving it originates it, held by value
func host(sid netip.Addr, value *netstack.Peer) mirrorEntry {
	return mirrorEntry{destination: netip.PrefixFrom(sid, 128), value: value}
}

// Only a segment after the first can resolve to this node.
func TestSteeredDefaultsStandWhileEverySegmentResolves(t *testing.T) {
	both := []mirrorEntry{host(waypointSID, learned), host(exitSID, learned)}
	for name, c := range map[string]struct {
		sids    []netip.Addr
		entries []mirrorEntry
		shut    bool
		up      bool
	}{
		"no segment routed, no default":                        {},
		"no segment routed, under another exit's default":      {entries: learnedDefaults()},
		"the first segment alone":                              {entries: append(learnedDefaults(), host(waypointSID, learned))},
		"the exit's segment alone":                             {entries: append(learnedDefaults(), host(exitSID, learned))},
		"every segment routed":                                 {entries: append(learnedDefaults(), both...), up: true},
		"every segment routed, no default learned":             {entries: both, up: true},
		"every segment routed, no live session":                {entries: append(learnedDefaults(), both...), shut: true},
		"the exit's segment held":                              {entries: append(learnedDefaults(), host(waypointSID, learned), host(exitSID, netstack.Unreachable))},
		"the exit's segment under a held 2000::/3":             {entries: []mirrorEntry{host(waypointSID, learned), {destination: prefix("2000::/3"), value: netstack.Unreachable}}},
		"the exit's segment under a learned 3000::/4 alone":    {entries: []mirrorEntry{host(waypointSID, learned), {destination: prefix("3000::/4"), value: learned}}},
		"the waypoint's segment under an overlay subnet alone": {entries: []mirrorEntry{{destination: prefix("3fff:7::/48"), value: learned}, host(exitSID, learned)}},
		"the exit's segment through its /128 from the path's source": {
			entries: []mirrorEntry{host(waypointSID, learned), {source: prefix("3fff::/48"), destination: netip.PrefixFrom(exitSID, 128), value: learned}}, up: true,
		},
		"the exit's segment through its /128 from another source": {
			entries: []mirrorEntry{host(waypointSID, learned), {source: prefix("3fff:1::/48"), destination: netip.PrefixFrom(exitSID, 128), value: learned}},
		},
		"a later segment this node's own": {
			sids: []netip.Addr{waypointSID, ownSID, exitSID}, entries: append(both, host(ownSID, netstack.Local)), up: true,
		},
		"the first segment this node's own": {
			sids: []netip.Addr{ownSID, exitSID}, entries: []mirrorEntry{host(ownSID, netstack.Local), host(exitSID, learned)},
		},
	} {
		sids := c.sids
		if sids == nil {
			sids = []netip.Addr{waypointSID, exitSID}
		}
		live := 1
		if c.shut {
			live = 0
		}
		reconciler, table, fake := harness(t, modeThree(sids...), Runtime{
			Overlay: steeredOverlay, Sessions: func() int { return live },
			LocalSID: func(sid netip.Addr) bool { return sid == ownSID },
		})
		reconciler.now = func() time.Time { return start }
		table.Set(netip.Prefix{}, meshSubnet.Destination, learned)
		for _, entry := range c.entries {
			table.Set(entry.source, entry.destination, entry.value)
		}
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var want []Route
		if c.up {
			want = steered()
		}
		if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, want) {
			t.Errorf("%s: the routes that count are %v, want %v", name, got, want)
		}
		if !fake.has(meshSubnet) {
			t.Errorf("%s: the mesh's subnet went with the defaults", name)
		}
	}
}

// A subnet covering a SID can lead to a different node.
func TestSteeredDefaultsStayOutWhileASegmentHasNoRouteOfItsOwn(t *testing.T) {
	outside := addr("2001:db8:0:6::3")
	for _, c := range []struct {
		sids   []netip.Addr
		subnet netip.Prefix
	}{
		{[]netip.Addr{outside}, prefix("2001:db8:0:6::/64")},
		{[]netip.Addr{exitSID}, prefix("3fff:8::/48")},
		{[]netip.Addr{waypointSID, outside}, prefix("2001:db8:0:6::/64")},
	} {
		sid := c.sids[len(c.sids)-1]
		for _, own := range []bool{false, true} {
			reconciler, table, fake := harness(t, modeThree(c.sids...), Runtime{Overlay: steeredOverlay})
			reconciler.now = func() time.Time { return start }
			for _, entry := range append(learnedDefaults(), host(waypointSID, learned)) {
				table.Set(entry.source, entry.destination, entry.value)
			}
			table.Set(netip.Prefix{}, c.subnet, learned)
			if own {
				table.Set(netip.Prefix{}, netip.PrefixFrom(sid, 128), learned)
			}
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			var want []Route
			if own {
				want = steered()
			}
			if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, want) {
				t.Errorf("along %v under %s, the SID's own route %v: the routes that count are %v, want %v", c.sids, c.subnet, own, got, want)
			}
			path := reconciler.Stats().Path
			if path == nil {
				t.Fatalf("along %v under %s, the SID's own route %v: the pass reported no path", c.sids, c.subnet, own)
			}
			if !own && (path.Down != sid || path.Verdict != "no route of its own") || own && path.Down.IsValid() {
				t.Errorf("along %v under %s, the SID's own route %v: the path reads down at %v, %q", c.sids, c.subnet, own, path.Down, path.Verdict)
			}
		}
	}
}

// Named paths and raw lists reach the kernel as the same ordered SIDs.
func TestSteeredDefaultsFollowTheSelectedSIDsAndSource(t *testing.T) {
	other := addr("2001:db8:0:6::3")
	waypoint := netip.PrefixFrom(waypointSID, 128)
	exit := netip.PrefixFrom(exitSID, 128)
	replacement := netip.PrefixFrom(other, 128)
	for _, c := range []struct {
		name     string
		fallback Fallback
	}{
		{"implicit fallback", ""},
		{"uplink", FallbackUplink},
	} {
		t.Run(c.name, func(t *testing.T) {
			mode := &ExitMode{Fallback: c.fallback}
			input := []netip.Addr{waypointSID, exitSID}
			initial := Table{}.WithExit(mode, steeredSource, input, false, 0)
			input[1] = other
			r, routes, fake := harness(t, initial, Runtime{Overlay: steeredOverlay, Sessions: func() int { return 1 }})
			pass := func(step string, source netip.Addr, sids []netip.Addr, down netip.Addr) {
				t.Helper()
				if _, err := r.reconcileTurn(); err != nil {
					t.Fatalf("%s: %v", step, err)
				}
				path := r.Stats().Path
				if path == nil {
					t.Fatalf("%s: the pass reported no path", step)
				}
				if !slices.Equal(path.SIDs, sids) {
					t.Fatalf("%s: the reported SIDs differ from the selected sequence", step)
				}
				if path.Source != source {
					t.Fatalf("%s: the pass reported source %s, want %s", step, path.Source, source)
				}
				var want []Route
				var verdict string
				if down.IsValid() {
					verdict = "no route"
				} else {
					want = steered()
				}
				if path.Down != down || path.Verdict != verdict {
					t.Errorf("%s: path down at %s (%q), want %s (%q)", step, path.Down, path.Verdict, down, verdict)
				}
				if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, want) {
					t.Errorf("%s: the routes that count are %v, want %v", step, got, want)
				}
			}
			reload := func(step string, source netip.Addr, sids []netip.Addr, down netip.Addr) {
				t.Helper()
				next := Table{}.WithExit(mode, source, slices.Clone(sids), false, 0)
				if err := r.setTable(next, steeredOverlay, nil); err != nil {
					t.Fatalf("%s: %v", step, err)
				}
				if !r.adopt() {
					t.Fatalf("%s: the reload was not adopted", step)
				}
				pass(step, source, sids, down)
			}

			original := []netip.Addr{waypointSID, exitSID}
			routes.Set(netip.Prefix{}, waypoint, learned)
			routes.Set(netip.Prefix{}, exit, learned)
			pass("caller changed its slice", steeredSource, original, netip.Addr{})
			routes.Remove(netip.Prefix{}, exit)
			routes.Set(netip.Prefix{}, replacement, learned)
			pass("only the replacement exit is reachable", steeredSource, original, exitSID)
			reload("replacement selected", steeredSource, []netip.Addr{waypointSID, other}, netip.Addr{})

			routes.Remove(netip.Prefix{}, replacement)
			routes.Set(netip.PrefixFrom(steeredSource, 128), exit, learned)
			reload("matching source", steeredSource, original, netip.Addr{})
			reload("unmatched source", steeredSource.Next(), original, exitSID)
			reload("source restored", steeredSource, original, netip.Addr{})

			routes.Remove(netip.Prefix{}, waypoint)
			reload("two missing waypoints", steeredSource, []netip.Addr{waypointSID, other, exitSID}, waypointSID)
			reload("waypoints swapped", steeredSource, []netip.Addr{other, waypointSID, exitSID}, other)
		})
	}
}

// One reconciler follows the path from pass to pass: the defaults go with the
// exit's SID and come back with it, the waypoint's the same
func TestSteeredDefaultsFollowTheSegmentsFromPassToPass(t *testing.T) {
	reconciler, table, fake := harness(t, modeThree(waypointSID, exitSID), Runtime{Overlay: steeredOverlay})
	for _, entry := range learnedDefaults() {
		table.Set(entry.source, entry.destination, entry.value)
	}
	pass := func(step string, want []Route) {
		t.Helper()
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, want) {
			t.Errorf("%s: the routes that count are %v, want %v", step, got, want)
		}
	}
	pass("no segment routed", nil)
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	pass("both segments routed", steered())
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), netstack.Unreachable)
	pass("the exit's segment retracted and held", nil)
	table.Remove(netip.Prefix{}, netip.PrefixFrom(exitSID, 128))
	pass("the exit's hold flushed, another exit's default left", nil)
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	pass("the exit's segment back", steered())
	table.Remove(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128))
	pass("the waypoint's segment gone", nil)
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	pass("the waypoint's segment back", steered())
}

// Mode 3 is mode 2 family by family, so with its path up and with it down it
// selects for main a carved lease's address and network as mode 2 does
func TestModeThreeSelectsACarvedLeaseForMainAsModeTwoDoes(t *testing.T) {
	overlay := prefixes(prefix("192.0.2.0/24"), prefix("3fff::/20"))
	network := NetworkState{IPv4: NetworkFamily{Links: []Link{
		{Name: "eth0", Prefixes: []netip.Prefix{prefix("192.0.2.10/24")}},
		{Name: Loopback, Prefixes: []netip.Prefix{prefix("192.0.2.200/32"), prefix("192.0.2.1/32")}},
	}}}
	selected := func(table Table, routed bool) []Rule {
		reconciler, routes, _ := harness(t, table, Runtime{Overlay: overlay, Network: func() NetworkState { return network }})
		routes.Set(netip.Prefix{}, prefix("192.0.2.200/32"), netstack.Assigned)
		routes.Set(netip.Prefix{}, prefix("192.0.2.1/32"), netstack.Local)
		routes.Set(netip.Prefix{}, prefix("0.0.0.0/0"), learned)
		if routed {
			routes.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
		}
		exit, _ := reconciler.exitPass([]netip.Prefix{prefix("192.0.2.200/32")}, routes.Snapshot(), reconciler.readNetwork())
		var out []Rule
		for _, rule := range derivedRules(DefaultTable, overlay, nil, exit) {
			if rule.Priority == priorityUplinkSource || rule.Priority == priorityLinkSource {
				out = append(out, rule)
			}
		}
		return out
	}
	two := selected(Table{}.WithMode(&ExitMode{}), false)
	if len(two) != 2 {
		t.Fatalf("mode 2 selects %v for main, not the lease's address and network, so this proves nothing of mode 3", two)
	}
	for _, up := range []bool{true, false} {
		if three := selected(modeThree(exitSID), up); !reflect.DeepEqual(three, two) {
			t.Errorf("mode 3 with its path up %v selects for main\n%v\nwhere mode 2 selects\n%v", up, three, two)
		}
	}
}

// A running reconciler wakes on a change of the exit's SID's own /128 alone,
// through the channel the route table gives it, and the steered defaults
// follow the SID routed, held, routed again and gone
func TestSteeredDefaultsFollowTheSegmentAsTheReconcilerRuns(t *testing.T) {
	reconciler, table, fake := harness(t, modeThree(exitSID), Runtime{Overlay: steeredOverlay})
	for _, entry := range learnedDefaults() {
		table.Set(entry.source, entry.destination, entry.value)
	}
	sid := netip.PrefixFrom(exitSID, 128)
	table.Set(netip.Prefix{}, sid, learned)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconciler.Run(ctx) }()
	holds := func(want []Route) func() bool {
		return func() bool { return slices.Equal(countedHeld(fake, steeredOverlay), want) }
	}
	waitFor(t, holds(steered()))
	table.Set(netip.Prefix{}, sid, netstack.Unreachable)
	waitFor(t, holds(nil))
	table.Set(netip.Prefix{}, sid, learned)
	waitFor(t, holds(steered()))
	table.Remove(netip.Prefix{}, sid)
	waitFor(t, holds(nil))
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
}

// A reload from mode 2 under fallback = "none" to mode 3, whose fallback is
// "none" where unwritten, and back applies in the one pass after it: mode 3
// holds the steered defaults in place of every route that counts, mode 2 the
// learned routes again, and the rules and the switch's chains stay mode 2's
// throughout
func TestReloadBetweenModesTwoAndThreeTakesOnePass(t *testing.T) {
	two := Table{}.WithMode(&ExitMode{Fallback: FallbackNone})
	reconciler, table, fake := harness(t, two, Runtime{Overlay: steeredOverlay, Sessions: func() int { return 1 }})
	for _, entry := range append(learnedDefaults(), host(waypointSID, learned), host(exitSID, learned)) {
		table.Set(entry.source, entry.destination, entry.value)
	}
	learnedRoutes := []Route{
		{Destination: prefix("0.0.0.0/1")},
		{Destination: prefix("128.0.0.0/1")},
		{Destination: prefix("::/0"), Metric: defaultIPv6Metric},
		{Destination: prefix("::/0"), Source: prefix("3fff::/20"), Metric: defaultIPv6Metric},
	}
	slices.SortFunc(learnedRoutes, compareRoutes)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, learnedRoutes) {
		t.Fatalf("mode 2 holds %v of the routes that count, want %v", got, learnedRoutes)
	}
	rules, switched := fake.heldRules(), fake.fallback
	if switched == nil {
		t.Fatal("mode 2 under fallback = \"none\" holds no kill switch")
	}
	for _, step := range []struct {
		name  string
		table Table
		want  []Route
	}{
		{"mode 2 to mode 3", modeThree(waypointSID, exitSID), steered()},
		{"mode 3 back to mode 2", two, learnedRoutes},
	} {
		if err := reconciler.setTable(step.table, steeredOverlay, nil); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !reconciler.adopt() {
			t.Fatalf("%s: the reload was not adopted", step.name)
		}
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, step.want) {
			t.Errorf("%s: the pass after the reload holds %v of the routes that count, want %v", step.name, got, step.want)
		}
		if got := fake.heldRules(); !maps.Equal(got, rules) {
			t.Errorf("%s: the rules moved to %v from %v", step.name, slices.Collect(maps.Keys(got)), slices.Collect(maps.Keys(rules)))
		}
		if fake.fallback == nil || !reflect.DeepEqual(*fake.fallback, *switched) || fake.fallbackDeletes != 0 {
			t.Errorf("%s: the switch's chains moved to %+v from %+v, deleted %d times", step.name, fake.fallback, switched, fake.fallbackDeletes)
		}
	}
}

type reloadProtectionKernel struct{ *recordingKernel }

func (k *reloadProtectionKernel) writeFallback(s fallbackSets, remake bool) error {
	if err := k.fakeKernel.writeFallback(s, remake); err != nil {
		return err
	}
	k.note(kernelWrite{op: "write switch"})
	return nil
}

// A reload that deletes capturing defaults under a new refusal puts the switch and both 5450 in ahead of the delete, a pass that
// cannot list the rules counting the 5450 its blind adds landed, and one whose switch or 5450 fails deletes none
func TestReloadProtectsCapturingDefaultsBeforeWithdrawal(t *testing.T) {
	for _, step := range []struct {
		name     string
		fail     string
		unlisted bool
	}{
		{name: "protected"},
		{name: "switch refused", fail: "switch"},
		{name: "rule refused", fail: "rule"},
		{name: "rules unlisted, refusal added blind", unlisted: true},
		{name: "rules unlisted, blind refusal refused", fail: "rule", unlisted: true},
	} {
		t.Run(step.name, func(t *testing.T) {
			two := Table{}.WithMode(&ExitMode{Fallback: FallbackUplink})
			table := netstack.NewRouteTable()
			k := &reloadProtectionKernel{newRecording(t)}
			r := newReconciler(two.Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, table, k)
			for _, entry := range learnedDefaults() {
				table.Set(entry.source, entry.destination, entry.value)
			}
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			old := countedHeld(k.fakeKernel, steeredOverlay)
			if len(old) == 0 || k.fallback != nil {
				t.Fatalf("mode 2 holds %v capturing routes and switch %+v", old, k.fallback)
			}
			before := len(k.taken())
			failure := errors.New("protection refused")
			switch step.fail {
			case "switch":
				k.failWrite = failure
			case "rule":
				k.failAddRule[Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}] = failure
			}
			unlisted := errors.New("the rule dump fails")
			if step.unlisted {
				k.failRules = unlisted
			}
			if err := r.setTable(modeThree(exitSID), steeredOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if !r.adopt() {
				t.Fatal("the reload was not adopted")
			}
			_, err := r.reconcileTurn()
			writes := k.taken()[before:]
			if step.fail != "" {
				if !errors.Is(err, failure) {
					t.Errorf("protection failure returned %v, want %v", err, failure)
				}
				if got := countedHeld(k.fakeKernel, steeredOverlay); !slices.Equal(got, old) {
					t.Errorf("failed protection changed capturing routes from %v to %v", old, got)
				}
				for _, w := range writes {
					if w.op == "delete route" && schema.CapturesTheMachine(w.route.Destination, steeredOverlay) {
						t.Errorf("failed protection deleted capturing route %v", w.route)
					}
				}
				return
			}
			switch {
			case step.unlisted && !errors.Is(err, unlisted):
				t.Errorf("the pass whose rule listing failed returned %v, want %v", err, unlisted)
			case !step.unlisted && err != nil:
				t.Fatal(err)
			}
			switched := false
			refused := map[Family]bool{}
			deleted := false
			for _, w := range writes {
				switch {
				case w.op == "write switch":
					switched = true
				case w.op == "add rule" && w.rule.Priority == priorityRefused && w.rule.IIF == linuxLoopback:
					refused[w.rule.Family] = true
				case w.op == "delete route" && schema.CapturesTheMachine(w.route.Destination, steeredOverlay):
					deleted = true
					if !switched || !refused[FamilyIPv4] || !refused[FamilyIPv6] {
						t.Errorf("deleted %v before switch and both 5450 rules stood: %+v", w.route, writes)
					}
				}
			}
			if !deleted {
				t.Errorf("reload deleted no capturing default: %+v", writes)
			}
		})
	}
}

// Both modes protect the host unless fallback explicitly permits the uplink.
func TestModeThreeRefusesUnlessFallbackSaysUplink(t *testing.T) {
	refused := func(fake *fakeKernel) bool {
		return slices.ContainsFunc(slices.Collect(maps.Keys(fake.heldRules())), func(rule Rule) bool { return rule.Priority == priorityRefused })
	}
	reconciler, table, fake := harness(t, modeThree(exitSID), Runtime{Overlay: steeredOverlay, Sessions: func() int { return 1 }})
	for _, entry := range learnedDefaults() {
		table.Set(entry.source, entry.destination, entry.value)
	}
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), learned)
	for _, step := range []struct {
		name    string
		table   Table
		sid     bool
		refuses bool
		state   FallbackState
	}{
		{"mode 3, the path down", modeThree(exitSID), false, true, FallbackHolding},
		{"mode 3, the path up", modeThree(exitSID), true, true, FallbackPassing},
		{"mode 3, the path down again", modeThree(exitSID), false, true, FallbackHolding},
		{"mode 3 under fallback = \"uplink\"", Table{}.WithExit(&ExitMode{Fallback: FallbackUplink}, steeredSource, []netip.Addr{exitSID}, false, 0), true, false, ""},
		{"mode 2 with fallback unwritten", Table{}.WithMode(&ExitMode{}), true, true, FallbackPassing},
		{"mode 2 under fallback = \"none\"", Table{}.WithMode(&ExitMode{Fallback: FallbackNone}), true, true, FallbackPassing},
		{"mode 2 under fallback = \"uplink\"", Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), true, false, ""},
		{"mode 3 again, the path down", modeThree(exitSID), false, true, FallbackHolding},
	} {
		if step.sid {
			table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
		} else {
			table.Remove(netip.Prefix{}, netip.PrefixFrom(exitSID, 128))
		}
		step.table.Addresses = prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))
		if err := reconciler.setTable(step.table, steeredOverlay, nil); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !reconciler.adopt() {
			t.Fatalf("%s: the reload was not adopted", step.name)
		}
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if held, unreachable := fake.fallback != nil, refused(fake); held != step.refuses || unreachable != step.refuses {
			t.Errorf("%s: the table is held %v and 5450 written %v, want %v", step.name, held, unreachable, step.refuses)
		}
		if got := reconciler.fallbackState; got != step.state {
			t.Errorf("%s: the switch reads %q, want %q", step.name, got, step.state)
		}
		exit := reconciler.Stats().Exit
		if exit == nil {
			t.Fatalf("%s: the pass reported no exit mode", step.name)
		}
		if present := exit.Fallback != nil; present != step.refuses {
			t.Errorf("%s: fallback status present %v, want %v", step.name, present, step.refuses)
		} else if present && exit.Fallback.State != step.state {
			t.Errorf("%s: the fallback status is %q, want %q", step.name, exit.Fallback.State, step.state)
		}
	}
}
