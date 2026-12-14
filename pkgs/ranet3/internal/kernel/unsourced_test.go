// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	leftOutLine = "kernel is not installing a route whose source holds the unspecified address but not every IPv6 address of the tun"
	unlistedTun = "kernel could not list the tun's addresses, so it keeps what the last listing found"
)

var (
	// ownedAddresses is the tun's address of each family inside exitPassOverlay, as cap.table assigns them
	ownedAddresses = []netip.Prefix{prefix("192.0.2.1/32"), prefix("3fff::1/128")}
	// outsideS is an address of the tun's that neither sourceS nor sourceHalf holds
	outsideS = prefix("fd00::1/128")
	// sourceS and sourceNested inside it hold the tun's IPv6 address, sourceOther none, and sourceHalf it and the
	// unspecified address
	sourceS      = prefix("3fff::/20")
	sourceNested = prefix("3fff::/32")
	sourceOther  = prefix("2001:db8:bb::/48")
	sourceHalf   = prefix("::/2")
	ipv6Zero     = prefix("::/0")
	// half is a counted destination other than ::/0
	half = prefix("2000::/3")
	// narrow counts as no default
	narrow = prefix("2001:db8:300::/64")
)

// plainHarness is harness over exitPassOverlay under tbl, cap.table assigning addresses, with a session live and eth0
// carrying both defaults, on the fake with no policy rules and no source to a key, as darwin's table
func plainHarness(t *testing.T, tbl Table, addresses ...netip.Prefix) (*Reconciler, *netstack.RouteTable, *fakeKernel) {
	t.Helper()
	tbl.Addresses = prefixes(addresses...)
	network := &hostNetwork{state: exitPassHost()}
	reconciler, table, fake := harness(t, tbl, Runtime{Overlay: exitPassOverlay, Network: network.read, Sessions: func() int { return 1 }, Events: events.New()})
	reconciler.rules = nil
	return reconciler, table, fake
}

// sourcingHarness is plainHarness on the fake as linux's table holds routes, with the policy rules, before any pass
func sourcingHarness(t *testing.T, tbl Table, addresses ...netip.Prefix) (*Reconciler, *netstack.RouteTable, *sourcingKernel) {
	t.Helper()
	reconciler, table, fake := plainHarness(t, tbl, addresses...)
	kernel := &sourcingKernel{fakeKernel: fake}
	reconciler.use(kernel)
	return reconciler, table, kernel
}

// ownedHarness is sourcingHarness past the pass that put addresses on the tun, with nothing learned yet
func ownedHarness(t *testing.T, tbl Table, addresses ...netip.Prefix) (*Reconciler, *netstack.RouteTable, *sourcingKernel) {
	t.Helper()
	reconciler, table, kernel := sourcingHarness(t, tbl, addresses...)
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	return reconciler, table, kernel
}

// switchedTable is the kill switch's table, mode 2 under fallback = "none"
func switchedTable() Table { return Table{}.WithMode(&ExitMode{Fallback: FallbackNone}) }

// learnedRoute is the route a learned entry of destination from source gives
func learnedRoute(source, destination netip.Prefix) Route {
	return Route{Destination: destination, Source: source, Metric: routeMetric(destination, false)}
}

// unsourced is each unsourced default the fake holds, whatever it prefers
func (k *sourcingKernel) unsourced() []Route {
	return slices.DeleteFunc(k.snapshot(), func(route Route) bool { return !isUnsourcedDefault(route) })
}

// failing sets the errors of the fake's writes of route, nil for none
func (f *fakeKernel) failing(route Route, add, del error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAdd[route], f.failDel[route] = add, del
}

// pass runs one pass, which fails exactly where failing
func pass(t *testing.T, reconciler *Reconciler, step string, failing bool) error {
	t.Helper()
	err := reconciler.reconcile()
	if (err != nil) != failing {
		t.Fatalf("%s: the pass returned %v, want an error %v", step, err, failing)
	}
	return err
}

// reassign has reconciler adopt its table with addresses
func reassign(t *testing.T, reconciler *Reconciler, addresses ...netip.Prefix) {
	t.Helper()
	next := reconciler.Table()
	next.Addresses = prefixes(addresses...)
	if err := reconciler.SetTable(next, reconciler.rt.Overlay, nil); err != nil {
		t.Fatal(err)
	}
	if !reconciler.adopt() {
		t.Fatal("the reload was not taken")
	}
}

// In mode 2 a learned ::/0 from a source holding an address of cap.table's gets one route from ::/128 beside it that
// prefers the first such address, however many sources do. A split default, a default from another source alone and a
// route that counts as no default get none. Each learned route that counts keeps its source, and one that does not
// stays out of the table.
func TestModeTwoAddsUnsourcedDefaultBesideLearnedOnes(t *testing.T) {
	high, low := prefix("3fff:2::1/128"), prefix("3fff:1::1/128")
	for _, test := range []struct {
		name      string
		addresses []netip.Prefix
		entries   []mirrorEntry
		prefers   string
	}{
		{"::/0 from S", ownedAddresses, []mirrorEntry{{source: sourceS, destination: ipv6Zero}}, "3fff::1"},
		{"::/0 from S and from another", ownedAddresses, []mirrorEntry{{source: sourceS, destination: ipv6Zero}, {source: sourceOther, destination: ipv6Zero}}, "3fff::1"},
		{"::/0 from S, from one inside it and from none", ownedAddresses, []mirrorEntry{{source: sourceS, destination: ipv6Zero}, {source: sourceNested, destination: ipv6Zero}, {destination: ipv6Zero}}, "3fff::1"},
		{"::/0 and a half from S", ownedAddresses, []mirrorEntry{{source: sourceS, destination: ipv6Zero}, {source: sourceS, destination: half}}, "3fff::1"},
		{"::/0 from S past an owned address outside it", []netip.Prefix{prefix("2001:db8:cc::1/128"), high}, []mirrorEntry{{source: sourceS, destination: ipv6Zero}}, "3fff:2::1"},
		{"the lowest address, last in the file", []netip.Prefix{high, low}, []mirrorEntry{{source: sourceS, destination: ipv6Zero}}, "3fff:1::1"},
		{"the lowest address across two sources", []netip.Prefix{high, low}, []mirrorEntry{{source: prefix("3fff:2::/32"), destination: ipv6Zero}, {source: prefix("3fff:1::/32"), destination: ipv6Zero}}, "3fff:1::1"},
		{"both halves from S", ownedAddresses, []mirrorEntry{{source: sourceS, destination: prefix("::/1")}, {source: sourceS, destination: prefix("8000::/1")}}, ""},
		{"a half from S beside a plain one", ownedAddresses, []mirrorEntry{{source: sourceS, destination: half}, {destination: half}}, ""},
		{"a narrow route from S", ownedAddresses, []mirrorEntry{{source: sourceS, destination: narrow}}, ""},
		{"::/0 from another alone", ownedAddresses, []mirrorEntry{{source: sourceOther, destination: ipv6Zero}}, ""},
		{"::/0 from ::/0, which is no source", ownedAddresses, []mirrorEntry{{source: ipv6Zero, destination: ipv6Zero}}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, table, kernel := ownedHarness(t, Table{}.WithMode(&ExitMode{}), test.addresses...)
			for _, entry := range test.entries {
				table.Set(entry.source, entry.destination, learned)
			}
			pass(t, reconciler, test.name, false)
			for _, entry := range test.entries {
				source := entry.source
				if source.Bits() == 0 {
					source = netip.Prefix{}
				}
				if counts := entry.destination != narrow; kernel.has(learnedRoute(source, entry.destination)) != counts {
					t.Errorf("the kernel holds %s from %v %v, want %v", entry.destination, source, !counts, counts)
				}
			}
			var want []Route
			if test.prefers != "" {
				want = []Route{unsourcedDefault(addr(test.prefers))}
			}
			if got := kernel.unsourced(); !slices.Equal(got, want) {
				t.Errorf("the kernel holds %v from ::/128, want %v", got, want)
			}
			if (len(reconciler.pickable) > 0) != (test.prefers != "") {
				t.Errorf("the pass could pick %v", reconciler.pickable)
			}
			if s := reconciler.Stats(); s.Skipped != 0 || s.Desired != s.Installed || s.Installed != len(kernel.snapshot()) {
				t.Errorf("the pass counts %d desired, %d installed and %d skipped, the kernel holding %d", s.Desired, s.Installed, s.Skipped, len(kernel.snapshot()))
			}
		})
	}
}

// Mode off keeps the learned defaults with their sources and mode 3 its steered ones, and neither adds a route from
// ::/128
func TestModesOffAndThreeAddNoUnsourcedDefault(t *testing.T) {
	for name, test := range map[string]struct {
		table Table
		want  []Route
	}{
		"mode off": {Table{}, []Route{learnedRoute(sourceS, ipv6Zero)}},
		"mode 3":   {modeThree(waypointSID, exitSID), steered()},
	} {
		reconciler, table, kernel := ownedHarness(t, test.table, ownedAddresses...)
		for _, entry := range []mirrorEntry{host(waypointSID, learned), host(exitSID, learned), {source: sourceS, destination: ipv6Zero}} {
			table.Set(entry.source, entry.destination, cmp.Or(entry.value, learned))
		}
		pass(t, reconciler, name, false)
		if got := countedHeld(kernel.fakeKernel, exitPassOverlay); !slices.Equal(got, test.want) {
			t.Errorf("%s: the kernel holds %v of the routes that count, want %v", name, got, test.want)
		}
		if _, armed := reconciler.captureDeadline(); !armed {
			t.Errorf("%s: the wake of the capture's grace is not armed", name)
		}
	}
}

// At ::/0 a learned route from ::/2 stands while the tun's addresses all lie inside it. With another writer's address
// outside, the pass leaves it out, warning once, and the route is back once that address leaves. From ::/128 it never
// stands, so it takes neither the key of the reconciler's own route nor a place among the skipped ones.
func TestDefaultWhoseSourceMissesTunAddressIsLeftOut(t *testing.T) {
	for name, tbl := range map[string]Table{"mode off": {}, "fallback uplink": Table{}.WithMode(&ExitMode{}), "fallback none": switchedTable()} {
		t.Run(name, func(t *testing.T) {
			said := logged(t)
			reconciler, table, kernel := ownedHarness(t, tbl, ownedAddresses...)
			route := learnedRoute(sourceHalf, ipv6Zero)
			table.Set(route.Source, route.Destination, learned)
			table.Set(unspecifiedSource, ipv6Zero, learned)
			for i, outside := range []bool{false, true, true, false} {
				kernel.byHand(outsideS, outside)
				pass(t, reconciler, name, false)
				if kernel.has(route) == outside {
					t.Errorf("pass %d: the kernel holds %s %v", i, route, !outside)
				}
				if kernel.has(learnedRoute(unspecifiedSource, ipv6Zero)) || reconciler.Stats().Skipped != 0 {
					t.Errorf("pass %d: the pass skipped %d routes, the kernel holding %v", i, reconciler.Stats().Skipped, kernel.snapshot())
				}
			}
			if n := strings.Count(said.String(), leftOutLine+`" destination=::/0 source=::/2`); n != 1 {
				t.Errorf("the warning came %d times:\n%s", n, said)
			}
		})
	}
}

// A source holding the unspecified address is judged by every IPv6 address of the tun but link-local ones, whoever put
// it there, and by one at least
func TestSourceHoldingUnspecifiedAddressIsJudgedByTunAddresses(t *testing.T) {
	for _, test := range []struct {
		name    string
		source  netip.Prefix
		tun     []netip.Prefix
		stands  bool
		another bool
	}{
		{"every address inside", sourceHalf, ownedAddresses, true, false},
		{"a link-local address beside them", sourceHalf, append(slices.Clone(ownedAddresses), prefix("fe80::1/128")), true, false},
		{"one address outside", sourceHalf, append(slices.Clone(ownedAddresses), outsideS), false, false},
		{"no address inside", prefix("::/96"), ownedAddresses, false, false},
		{"no IPv6 address", sourceHalf, ownedAddresses[:1], false, false},
		{"another writer's address alone, with no mode and nothing of cap.table's", sourceHalf, []netip.Prefix{prefix("3fff::5/128")}, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			assigned := test.tun
			if test.another {
				assigned = nil
			}
			reconciler, table, kernel := ownedHarness(t, Table{}, assigned...)
			for _, address := range test.tun {
				kernel.byHand(address, true)
			}
			table.Set(test.source, ipv6Zero, learned)
			pass(t, reconciler, test.name, false)
			if got := kernel.has(learnedRoute(test.source, ipv6Zero)); got != test.stands {
				t.Errorf("the kernel holds the default from %s %v, want %v", test.source, got, test.stands)
			}
		})
	}
}

// With no mode and no address of cap.table's, a listing of the tun that fails keeps the last one, so the default it
// admitted stands, fails no pass and warns once until a listing answers
func TestDefaultKeepsLastTunListingWithNoMode(t *testing.T) {
	said := logged(t)
	reconciler, table, kernel := ownedHarness(t, Table{})
	kernel.byHand(prefix("3fff::5/128"), true)
	route := learnedRoute(sourceHalf, ipv6Zero)
	table.Set(route.Source, route.Destination, learned)
	for i, test := range []struct {
		fails bool
		warns int
	}{{false, 0}, {true, 1}, {true, 1}, {false, 1}, {true, 2}} {
		kernel.mu.Lock()
		kernel.failAddrs = nil
		if test.fails {
			kernel.failAddrs = errors.New("the link will not list")
		}
		kernel.mu.Unlock()
		pass(t, reconciler, "listing the tun", false)
		if !kernel.has(route) {
			t.Errorf("pass %d: the kernel lacks %s", i, route)
		}
		if got := strings.Count(said.String(), unlistedTun); got != test.warns {
			t.Errorf("pass %d: %d warnings so far, want %d:\n%s", i, got, test.warns, said)
		}
	}
}

// The route from ::/128 follows the addresses the tun's listing held before the pass assigned any: an address this
// pass assigns waits for the next one, and no pass fails for it or deletes the route to move it. Another writer's
// address never counts, and with none left the route goes.
func TestUnsourcedDefaultFollowsTheHeldAddresses(t *testing.T) {
	low, high, lowest := prefix("3fff::5/128"), prefix("3fff::6/128"), prefix("3fff::3/128")
	reconciler, table, kernel := sourcingHarness(t, Table{}.WithMode(&ExitMode{}), ownedAddresses[0], low, high)
	table.Set(sourceS, ipv6Zero, learned)
	check := func(step, prefers string, failing bool) {
		t.Helper()
		pass(t, reconciler, step, failing)
		var want []Route
		if prefers != "" {
			want = []Route{unsourcedDefault(addr(prefers))}
		}
		if got := kernel.unsourced(); !slices.Equal(got, want) {
			t.Errorf("%s: the kernel holds %v from ::/128, want %v", step, got, want)
		}
	}
	check("the pass that assigns the first addresses", "", false)
	check("the pass after", "3fff::5", false)
	kernel.leave(low)
	if got := kernel.unsourced(); len(got) != 1 || got[0].Prefsrc.IsValid() {
		t.Fatalf("the address left and the kernel holds %v", got)
	}
	check("the pass that assigns the address again", "3fff::6", false)
	check("the pass after the address came back", "3fff::5", false)
	reassign(t, reconciler, ownedAddresses[0], low, high, lowest)
	kernel.mu.Lock()
	kernel.failAssign[lowest] = errors.New("the link refuses the address")
	kernel.mu.Unlock()
	check("while the link refuses a lower one", "3fff::5", true)
	kernel.mu.Lock()
	delete(kernel.failAssign, lowest)
	kernel.mu.Unlock()
	check("the pass that assigns it", "3fff::5", false)
	check("the pass after it is on", "3fff::3", false)
	if kernel.dels != 0 || kernel.replaced != 3 {
		t.Errorf("the passes deleted %d routes and replaced %d, want none and 3", kernel.dels, kernel.replaced)
	}
	kernel.byHand(prefix("3fff::2/128"), true)
	check("beside another writer's lower address", "3fff::3", false)
	reassign(t, reconciler, ownedAddresses[0])
	check("with no address of cap.table's in the source", "", false)
}

// Where the link refuses the lowest address the route goes in with the lowest one the tun holds
func TestUnsourcedDefaultTakesTheLowestHeldAddress(t *testing.T) {
	lowest := prefix("3fff::3/128")
	reconciler, table, kernel := sourcingHarness(t, Table{}.WithMode(&ExitMode{}), ownedAddresses[0], lowest, prefix("3fff::4/128"))
	kernel.failAssign[lowest] = errors.New("the link refuses the address")
	table.Set(sourceS, ipv6Zero, learned)
	for _, step := range []string{"the pass that assigns the other", "the pass after"} {
		pass(t, reconciler, step, true)
	}
	if got, want := kernel.unsourced(), []Route{unsourcedDefault(addr("3fff::4"))}; !slices.Equal(got, want) {
		t.Errorf("the kernel holds %v from ::/128, want %v", got, want)
	}
}

// A replace the kernel refuses fails the pass, is told with the writes that may have landed, leaves the old route
// counted as installed, and is worked out again by the next pass
func TestRefusedReplaceIsAccountedAndRetried(t *testing.T) {
	reconciler, table, kernel := ownedHarness(t, Table{}.WithMode(&ExitMode{}), ownedAddresses[0], prefix("3fff::2/128"), prefix("3fff::3/128"))
	table.Set(sourceS, ipv6Zero, learned)
	pass(t, reconciler, "the first pass", false)
	reassign(t, reconciler, ownedAddresses[0], prefix("3fff::3/128"))
	moved := unsourcedDefault(addr("3fff::3"))
	kernel.failing(moved, errors.New("the kernel refuses the replace"), nil)
	if err := pass(t, reconciler, "the refused replace", true); !strings.Contains(err.Error(), "replace route "+moved.String()) {
		t.Errorf("the pass returned %v, want the replace named", err)
	}
	if got, want := kernel.unsourced(), []Route{unsourcedDefault(addr("3fff::2"))}; !slices.Equal(got, want) {
		t.Errorf("the refused replace left %v, want %v", got, want)
	}
	if !slices.Contains(reconciler.unanswered, moved) {
		t.Errorf("the unanswered writes are %v, want %s among them", reconciler.unanswered, moved)
	}
	if s := reconciler.Stats(); s.Installed != len(kernel.snapshot()) || s.Added != 0 || s.Removed != 0 {
		t.Errorf("the pass counts %d installed, %d added and %d removed, the kernel holding %d", s.Installed, s.Added, s.Removed, len(kernel.snapshot()))
	}
	kernel.failing(moved, nil, nil)
	pass(t, reconciler, "the pass after", false)
	if got := kernel.unsourced(); !slices.Equal(got, []Route{moved}) {
		t.Errorf("the pass after holds %v, want %s", got, moved)
	}
}

// A replace that finds the route gone since the listing fails the pass with none left on record, and the next pass adds one
func TestReplaceOfRouteGoneLeavesNoneInstalled(t *testing.T) {
	reconciler, table, kernel := ownedHarness(t, Table{}.WithMode(&ExitMode{}), ownedAddresses[0], prefix("3fff::2/128"), prefix("3fff::3/128"))
	table.Set(sourceS, ipv6Zero, learned)
	pass(t, reconciler, "the first pass", false)
	reassign(t, reconciler, ownedAddresses[0], prefix("3fff::3/128"))
	kernel.vanishes = true
	pass(t, reconciler, "the replace", true)
	for route := range reconciler.installed {
		if isUnsourcedDefault(route) {
			t.Errorf("the pass counts %s installed, which the kernel lacks", route)
		}
	}
	if s := reconciler.Stats(); s.Installed != len(kernel.snapshot()) {
		t.Errorf("the pass counts %d installed, the kernel holding %d", s.Installed, len(kernel.snapshot()))
	}
	kernel.vanishes = false
	pass(t, reconciler, "the pass after", false)
	if got, want := kernel.unsourced(), []Route{unsourcedDefault(addr("3fff::3"))}; !slices.Equal(got, want) {
		t.Errorf("the pass after holds %v, want %v", got, want)
	}
}

// On a platform holding no source mode 2 installs a default from a source holding an address of cap.table's with no
// source, one route for such sources and a plain entry alike. A default from another source keeps it.
func TestPlatformHoldingNoSourceTakesOwnedDefaultWithNone(t *testing.T) {
	for _, destination := range []netip.Prefix{ipv6Zero, half} {
		t.Run(destination.String(), func(t *testing.T) {
			reconciler, table, fake := plainHarness(t, switchedTable(), ownedAddresses...)
			table.Set(sourceOther, destination, learned)
			table.Set(sourceS, narrow, learned)
			pass(t, reconciler, "from another source", false)
			for _, source := range []netip.Prefix{sourceS, sourceNested, {}} {
				table.Set(source, destination, learned)
			}
			pass(t, reconciler, "from the tun's sources", false)
			want := []Route{learnedRoute(sourceOther, destination), learnedRoute(netip.Prefix{}, destination)}
			if got := countedHeld(fake, exitPassOverlay); !slices.Equal(got, want) {
				t.Errorf("the kernel holds %v of the routes that count, want %v", got, want)
			}
			if !fake.has(learnedRoute(sourceS, narrow)) {
				t.Errorf("the kernel lacks %s from %s", narrow, sourceS)
			}
			if s := reconciler.Stats(); s.Desired != s.Installed+s.Skipped || s.Installed != len(fake.snapshot()) {
				t.Errorf("the pass counts %d desired, %d installed and %d skipped, the kernel holding %d", s.Desired, s.Installed, s.Skipped, len(fake.snapshot()))
			}
		})
	}
}

// On that platform a source holding the unspecified address is judged at every destination, and a default from one that
// holds another writer's address alone keeps its source
func TestPlatformHoldingNoSourceJudgesEveryDestination(t *testing.T) {
	reconciler, table, fake := plainHarness(t, switchedTable(), ownedAddresses[0])
	fake.byHand(prefix("3fff::5/128"), true)
	for _, destination := range []netip.Prefix{ipv6Zero, narrow} {
		table.Set(sourceHalf, destination, learned)
	}
	for _, outside := range []bool{false, true} {
		fake.byHand(outsideS, outside)
		pass(t, reconciler, "the first pass", false)
		for _, destination := range []netip.Prefix{ipv6Zero, narrow} {
			if got := fake.has(learnedRoute(sourceHalf, destination)); got == outside {
				t.Errorf("with the address outside held %v the kernel holds %s from %s %v", outside, destination, sourceHalf, got)
			}
		}
	}
}

// On a covering platform such a default goes in as the cover's IPv6 members unscoped, once a reload moves an address of
// cap.table's into its source, and back out for the default from the source, scoped, once one moves it out
func TestCoveredOwnedDefaultGoesInAsCover(t *testing.T) {
	source := prefix("3fff:c:2::/48")
	reconciler, table, kernel := coveredHarness(t, Table{Addresses: prefixes(coverAddresses...)}.WithMode(&ExitMode{}), Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
	table.Set(source, ipv6Zero, learned)
	sourced := learnedRoute(source, ipv6Zero)
	sourced.Scoped = true
	for _, test := range []struct {
		step    string
		inside  []netip.Prefix
		covered bool
	}{{"with no address inside", nil, false}, {"with one", []netip.Prefix{prefix("3fff:c:2::1/128")}, true}, {"with none again", nil, false}} {
		reassign(t, reconciler, slices.Concat(coverAddresses, test.inside)...)
		pass(t, reconciler, test.step, false)
		members := 0
		for _, route := range kernel.snapshot() {
			if route.Cover && route.Destination.Addr().Is6() && !route.Scoped {
				members++
			}
		}
		if want := map[bool]int{true: len(zeroFreeCover[false])}[test.covered]; members != want || kernel.has(sourced) == test.covered {
			t.Errorf("%s: the kernel holds %d members unscoped and the default from %s %v, want %d: %v", test.step, members, source, kernel.has(sourced), want, kernel.snapshot())
		}
	}
}

// The routes the keyed mirror takes are the same with and without the route from ::/128, and deriving them leaves the
// pass's pick alone
func TestSourcedProjectionHoldsNoUnsourcedDefault(t *testing.T) {
	reconciler, table, _ := ownedHarness(t, Table{}.WithMode(&ExitMode{}), ownedAddresses...)
	table.Set(sourceS, narrow, learned)
	table.Set(sourceS, half, learned)
	pass(t, reconciler, "without the default", false)
	project := func() []Route {
		snapshot, network := reconciler.src.Snapshot(), reconciler.readNetwork()
		desired := reconciler.desired(snapshot, network)
		if slices.ContainsFunc(desired, isUnsourcedDefault) != (len(reconciler.pickable) > 0) {
			t.Fatalf("the pass wants %v and could pick %v", desired, reconciler.pickable)
		}
		picked := slices.Clone(reconciler.pickable)
		sourced := reconciler.projected(snapshot, network, true)
		if !slices.Equal(reconciler.pickable, picked) {
			t.Errorf("deriving the mirror's routes moved the pick from %v to %v", picked, reconciler.pickable)
		}
		return sourced
	}
	before := project()
	table.Set(sourceS, ipv6Zero, learned)
	after := project()
	if len(reconciler.pickable) == 0 {
		t.Fatal("the default from S gave no pick")
	}
	if !slices.Equal(before, after) || !slices.Contains(after, learnedRoute(sourceS, narrow)) {
		t.Errorf("the mirror wants %v beside the default and %v without", after, before)
	}
	if slices.ContainsFunc(after, func(route Route) bool { return schema.CapturesTheMachine(route.Destination, exitPassOverlay) }) {
		t.Errorf("the mirror wants a route that counts: %v", after)
	}
}

// The fake refuses a second route at a key it holds whatever the preferred source, as linux answers an exclusive add
// at an equal metric, and a preferred source assigned since its last listing
func TestSourcingKernelHoldsOneRouteAKey(t *testing.T) {
	kernel := &sourcingKernel{fakeKernel: newFakeKernel(t)}
	if err := kernel.AddAddr(prefix("3fff::1/128")); err != nil {
		t.Fatal(err)
	}
	first := unsourcedDefault(addr("3fff::1"))
	if err := kernel.AddRoute(first); !errors.Is(err, errInvalidSource) {
		t.Errorf("a source just assigned gives %v, want %v", err, errInvalidSource)
	}
	if _, err := kernel.Addrs(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		route Route
		want  error
	}{
		{first, nil},
		{unsourcedDefault(netip.Addr{}), errRouteSkipped},
		{unsourcedDefault(addr("3fff::2")), errInvalidSource},
		{learnedRoute(sourceS, ipv6Zero), nil},
	} {
		if err := kernel.AddRoute(test.route); !errors.Is(err, test.want) {
			t.Errorf("adding %s gives %v, want %v", test.route, err, test.want)
		}
	}
}
