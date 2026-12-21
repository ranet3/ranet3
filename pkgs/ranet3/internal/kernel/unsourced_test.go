// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"cmp"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// ownTrafficLine is the line of the pass that first carries the host's own traffic
	ownTrafficLine = "kernel is installing the routes that carry this machine's own traffic over the mesh"
	leftOutLine    = "kernel is not installing a route whose source holds the unspecified address but not every IPv6 address of the tun"
	unlistedTun    = "kernel could not list the tun's addresses, so it keeps what the last listing found"

	noteUnlisted = "the pass did not list the routes, so the state reads the last listing"
	noteSources  = "the mesh's ipv6 default takes only the sources it names"
	noteLeftOut  = "the mesh's ipv6 default is left out for its source"
	noteNo4      = "no ipv4 default from the mesh is installed"
	noteNo6      = "no ipv6 default from the mesh is installed"
	noteStray    = "the tun holds an ipv6 address the mesh's ipv6 default does not take"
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
	ipv4Zero     = prefix("0.0.0.0/0")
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
	if _, err := reconciler.reconcileTurn(); err != nil {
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

// failLists sets the error of the fake's route listings
func (f *fakeKernel) failLists(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failList = err
}

// pass runs one pass, which fails exactly where failing
func pass(t *testing.T, reconciler *Reconciler, step string, failing bool) error {
	t.Helper()
	_, err := reconciler.reconcileTurn()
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
	if err := reconciler.setTable(next, reconciler.rt.Overlay, nil); err != nil {
		t.Fatal(err)
	}
	if !reconciler.adopt() {
		t.Fatal("the reload was not taken")
	}
}

// wantSwitch checks the word and the note the last pass gave the switch
func wantSwitch(t *testing.T, reconciler *Reconciler, step string, state FallbackState, notes ...string) {
	t.Helper()
	exit := reconciler.Stats().Exit
	if exit == nil || exit.Fallback == nil {
		t.Fatalf("%s: the status carries no switch: %+v", step, exit)
	}
	if got, note := exit.Fallback, strings.Join(notes, ", "); got.State != state || got.Fault != note {
		t.Errorf("%s: the switch reads %s with %q, want %s with %q", step, got.State, got.Fault, state, note)
	}
}

func wantUplink(t *testing.T, reconciler *Reconciler, step string) {
	t.Helper()
	if exit := reconciler.Stats().Exit; exit == nil || exit.Fallback != nil || reconciler.Table().writesFallback() {
		t.Fatalf("%s expected an active exit without a kill switch for explicit uplink", step)
	}
}

// switchEvents is each change of the switch's state reconciler recorded
func switchEvents(reconciler *Reconciler) []string {
	var out []string
	for _, event := range reconciler.rt.Events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.fallback" }, 0) {
		out = append(out, event.Attrs["was"]+" to "+event.Attrs["state"])
	}
	return out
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
			if !reconciler.Table().writesFallback() {
				t.Fatal("auto without an explicit fallback did not request the kill switch")
			}
			if slices.Equal(test.addresses, ownedAddresses) && len(test.entries) == 1 && test.entries[0].destination == ipv6Zero {
				switch test.entries[0].source {
				case sourceS:
					wantSwitch(t, reconciler, test.name, FallbackPassing, noteNo4)
				case sourceOther:
					wantSwitch(t, reconciler, test.name, FallbackHolding, noteSources)
				}
			}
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
	sids := []netip.Addr{waypointSID, exitSID}
	uplink := Table{}.WithExit(&ExitMode{Fallback: FallbackUplink}, steeredSource, sids, false, 0)
	slices.Reverse(sids)
	for name, test := range map[string]struct {
		table  Table
		want   []Route
		uplink bool
	}{
		"mode off":           {Table{}, []Route{learnedRoute(sourceS, ipv6Zero)}, false},
		"mode 3":             {modeThree(waypointSID, exitSID), steered(), false},
		"mode 3 with uplink": {uplink, steered(), true},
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
		stats := reconciler.Stats()
		if test.table.Mode() == nil {
			if stats.Exit != nil || stats.Path != nil {
				t.Error("mode off reported an exit or path")
			}
			continue
		}
		if path := stats.Path; path == nil || path.Source != steeredSource || !slices.Equal(path.SIDs, []netip.Addr{waypointSID, exitSID}) {
			t.Errorf("%s reported path %+v, want %s then %s from %s", name, path, waypointSID, exitSID, steeredSource)
		}
		if test.uplink {
			wantUplink(t, reconciler, name)
		} else {
			wantSwitch(t, reconciler, name, FallbackPassing)
		}
	}
}

// At ::/0 a learned route from ::/2 stands while the tun's addresses all lie inside it. With another writer's address
// outside, the pass leaves it out, warning once, and the route is back once that address leaves. From ::/128 it never
// stands, so it takes neither the key of the reconciler's own route nor a place among the skipped ones.
func TestDefaultWhoseSourceMissesTunAddressIsLeftOut(t *testing.T) {
	for name, test := range map[string]struct {
		table  Table
		uplink bool
	}{
		"mode off":        {Table{}, false},
		"fallback uplink": {Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), true},
		"fallback none":   {switchedTable(), false},
	} {
		t.Run(name, func(t *testing.T) {
			said := logged(t)
			reconciler, table, kernel := ownedHarness(t, test.table, ownedAddresses...)
			route := learnedRoute(sourceHalf, ipv6Zero)
			table.Set(route.Source, route.Destination, learned)
			table.Set(unspecifiedSource, ipv6Zero, learned)
			for i, outside := range []bool{false, true, true, false} {
				kernel.byHand(outsideS, outside)
				pass(t, reconciler, name, false)
				if test.uplink {
					wantUplink(t, reconciler, name)
				}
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

// At a counted destination other than ::/0 a learned route whose source holds the unspecified address stands whatever
// the tun holds, and counts for the switch while its source holds every address the tun does. An address coming and
// going outside the source moves the word and writes nothing there.
func TestSplitDefaultKeepsItsSourceWhateverTheTunHolds(t *testing.T) {
	for _, destination := range []netip.Prefix{half, prefix("::/1"), prefix("3000::/12")} {
		t.Run(destination.String(), func(t *testing.T) {
			reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses...)
			kernel.byHand(outsideS, true)
			route := learnedRoute(sourceHalf, destination)
			table.Set(route.Source, route.Destination, learned)
			pass(t, reconciler, "the address outside the source held", false)
			wantSwitch(t, reconciler, "the address outside the source held", FallbackHolding, noteSources)
			for _, outside := range []bool{false, true} {
				kernel.byHand(outsideS, outside)
				adds, dels := kernel.counts()
				pass(t, reconciler, "the address moved", false)
				if after, gone := kernel.counts(); after != adds || gone != dels || !kernel.has(route) {
					t.Errorf("with the address held %v the pass added %d and deleted %d, the kernel holding %v", outside, after-adds, gone-dels, kernel.snapshot())
				}
				if outside {
					wantSwitch(t, reconciler, "the address back", FallbackHolding, noteSources)
				} else {
					wantSwitch(t, reconciler, "the address gone", FallbackPassing, noteNo4)
				}
			}
			if got := kernel.unsourced(); len(got) != 0 {
				t.Errorf("the kernel holds %v from ::/128", got)
			}
		})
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

// A pass that moves the preferred source replaces the route before its deletes, the switch keeps its word across it
// with no event, and the line of the host's traffic is not logged again
func TestMovedPreferredSourceIsNoChangeOfTheSwitch(t *testing.T) {
	a, b := prefix("3fff:0:1::5/128"), prefix("3fff:0:2::5/128")
	sourceA, sourceB := prefix("3fff:0:1::/48"), prefix("3fff:0:2::/48")
	said := logged(t)
	reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses[0], a, b)
	table.Set(sourceA, ipv6Zero, learned)
	pass(t, reconciler, "the default from A", false)
	before := switchEvents(reconciler)
	table.Remove(sourceA, ipv6Zero)
	table.Set(sourceB, ipv6Zero, learned)
	pass(t, reconciler, "the default moved to B", false)
	if got, want := kernel.unsourced(), []Route{unsourcedDefault(b.Addr())}; !slices.Equal(got, want) || kernel.replaced != 1 {
		t.Errorf("the kernel holds %v from ::/128 after %d replaces, want %v after one", got, kernel.replaced, want)
	}
	wantSwitch(t, reconciler, "the default moved to B", FallbackPassing, noteNo4)
	if after := switchEvents(reconciler); !slices.Equal(after, before) {
		t.Errorf("the move recorded %v, want nothing past %v", after, before)
	}
	if n := strings.Count(said.String(), ownTrafficLine); n != 1 {
		t.Errorf("the line of the host's traffic came %d times:\n%s", n, said)
	}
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
	// the address left with the reload, and linux took it off the route
	if got, want := kernel.unsourced(), []Route{unsourcedDefault(netip.Addr{})}; !slices.Equal(got, want) {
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

// Under fallback = "none" the switch passes where a family the mode covers holds an installed default that meets a
// send with no source yet. Its note names each family cap.table assigns an overlay address of that holds none: for the
// sources its default names, for a default left out, or while the other family passes.
func TestSwitchNamesEachFamilyTheMeshDoesNotCarry(t *testing.T) {
	plain4, plain6 := mirrorEntry{destination: ipv4Zero}, mirrorEntry{destination: ipv6Zero}
	fromS, fromOther := mirrorEntry{source: sourceS, destination: ipv6Zero}, mirrorEntry{source: sourceOther, destination: ipv6Zero}
	paths := []mirrorEntry{host(waypointSID, learned), host(exitSID, learned)}
	for _, test := range []struct {
		name      string
		table     Table
		addresses []netip.Prefix
		entries   []mirrorEntry
		refused   []Route
		state     FallbackState
		note      string
	}{
		{"both families with no source", switchedTable(), ownedAddresses, []mirrorEntry{plain4, plain6}, nil, FallbackPassing, ""},
		{"ipv6 from S beside ipv4", switchedTable(), ownedAddresses, []mirrorEntry{plain4, fromS}, nil, FallbackPassing, ""},
		{"ipv6 from S alone", switchedTable(), ownedAddresses, []mirrorEntry{fromS}, nil, FallbackPassing, noteNo4},
		{"ipv6 from another source alone", switchedTable(), ownedAddresses, []mirrorEntry{fromOther}, nil, FallbackHolding, noteSources},
		{"ipv6 from another source beside ipv4", switchedTable(), ownedAddresses, []mirrorEntry{plain4, fromOther}, nil, FallbackPassing, noteSources},
		{"a plain ::/0 beside one from another source", switchedTable(), ownedAddresses, []mirrorEntry{plain6, fromOther}, nil, FallbackPassing, noteNo4},
		{"a plain half beside one from another source", switchedTable(), ownedAddresses, []mirrorEntry{{destination: half}, {source: sourceOther, destination: half}}, nil, FallbackHolding, noteSources},
		{"a plain half beside one the kernel refuses", switchedTable(), ownedAddresses, []mirrorEntry{{destination: half}, {source: sourceOther, destination: half}}, []Route{learnedRoute(sourceOther, half)}, FallbackHolding, noteSources},
		{"ipv4 alone", switchedTable(), ownedAddresses, []mirrorEntry{plain4}, nil, FallbackPassing, noteNo6},
		{"ipv4 alone on a tun with no ipv6 address", switchedTable(), ownedAddresses[:1], []mirrorEntry{plain4, fromOther}, nil, FallbackPassing, ""},
		{"ipv6 alone on a tun with no ipv6 address", switchedTable(), ownedAddresses[:1], []mirrorEntry{plain6}, nil, FallbackHolding, ""},
		{"ipv4 alone beside an ipv6 address outside the overlay", switchedTable(), []netip.Prefix{ownedAddresses[0], prefix("2001:db8:cc::1/128")}, []mirrorEntry{plain4}, nil, FallbackPassing, ""},
		{"ipv6 left out for its source", switchedTable(), append(slices.Clone(ownedAddresses), outsideS), []mirrorEntry{{source: sourceHalf, destination: ipv6Zero}}, nil, FallbackHolding, noteLeftOut},
		{"ipv6 left out for its source beside ipv4", switchedTable(), ownedAddresses, []mirrorEntry{plain4, {source: unspecifiedSource, destination: ipv6Zero}}, nil, FallbackPassing, noteLeftOut},
		{"ipv6 from a source holding every address", switchedTable(), ownedAddresses, []mirrorEntry{{source: sourceHalf, destination: ipv6Zero}}, nil, FallbackPassing, noteNo4},
		{"a half from ::/128", switchedTable(), ownedAddresses, []mirrorEntry{{source: unspecifiedSource, destination: half}}, nil, FallbackHolding, noteSources},
		{"routes that count as no default", switchedTable(), ownedAddresses, []mirrorEntry{{destination: narrow}}, nil, FallbackHolding, ""},
		{"a default another writer holds the key of", switchedTable(), ownedAddresses, []mirrorEntry{plain6}, []Route{learnedRoute(netip.Prefix{}, ipv6Zero)}, FallbackHolding, ""},
		{"ipv6 from S whose route from ::/128 another writer holds the key of", switchedTable(), ownedAddresses, []mirrorEntry{fromS}, []Route{unsourcedDefault(addr("3fff::1"))}, FallbackHolding, noteSources},
		{"no default", switchedTable(), ownedAddresses, nil, nil, FallbackHolding, ""},
		{"mode 3 with its path up", modeThree(waypointSID, exitSID), ownedAddresses, append(slices.Clone(paths), fromOther), nil, FallbackPassing, ""},
		{"mode 3 with its path down", modeThree(waypointSID, exitSID), ownedAddresses, append(slices.Clone(paths[:1]), plain4, plain6), nil, FallbackHolding, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, table, kernel := ownedHarness(t, test.table, test.addresses...)
			for _, route := range test.refused {
				kernel.failing(route, errRouteSkipped, nil)
			}
			for _, entry := range test.entries {
				table.Set(entry.source, entry.destination, cmp.Or(entry.value, learned))
			}
			pass(t, reconciler, test.name, false)
			wantSwitch(t, reconciler, test.name, test.state, test.note)
		})
	}
}

// hostScopedKernel is sourcingKernel whose link holds scoped at scope host
type hostScopedKernel struct {
	*sourcingKernel
	scoped netip.Prefix
}

func (k hostScopedKernel) hostScoped(address netip.Prefix) bool { return address == k.scoped }

// A family whose one overlay address is of scope host is left out of the mode, so the note does not name it
func TestSwitchNamesNoFamilyTheModeLeavesOut(t *testing.T) {
	reconciler, table, kernel := sourcingHarness(t, switchedTable(), ownedAddresses...)
	reconciler.use(hostScopedKernel{kernel, ownedAddresses[0]})
	table.Set(netip.Prefix{}, ipv6Zero, learned)
	pass(t, reconciler, "the first pass", false)
	if got := reconciler.Stats().Exit.Unaddressed; !slices.Equal(got, []Family{FamilyIPv4}) {
		t.Fatalf("the mode leaves out %v, want ipv4", got)
	}
	wantSwitch(t, reconciler, "the first pass", FallbackPassing)
}

// A note that changes under the same word logs no second line and records no event
func TestSwitchNoteAloneLogsNoStateLine(t *testing.T) {
	said := logged(t)
	reconciler, table, _ := ownedHarness(t, switchedTable(), ownedAddresses...)
	table.Set(netip.Prefix{}, ipv4Zero, learned)
	table.Set(sourceOther, ipv6Zero, learned)
	pass(t, reconciler, "with a default from another source", false)
	wantSwitch(t, reconciler, "with a default from another source", FallbackPassing, noteSources)
	table.Remove(sourceOther, ipv6Zero)
	pass(t, reconciler, "with none", false)
	wantSwitch(t, reconciler, "with none", FallbackPassing, noteNo6)
	if n := strings.Count(said.String(), "kernel's kill switch passes"); n != 1 {
		t.Errorf("the state's line came %d times:\n%s", n, said)
	}
	if got, want := switchEvents(reconciler), []string{"off to holding", "holding to passing"}; !slices.Equal(got, want) {
		t.Errorf("the passes recorded %v, want %v", got, want)
	}
}

// A pass whose route listing fails keeps the switch's word in each family and says first that it read the last
// listing, with no event, no line and no change of a rule. The next listing takes the marker away, and the word then
// follows it.
func TestFailedRouteListingKeepsTheWordAndMarksIt(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries []mirrorEntry
		note    []string
	}{
		{"both families", []mirrorEntry{{destination: ipv4Zero}, {source: sourceS, destination: ipv6Zero}}, nil},
		{"ipv4 alone", []mirrorEntry{{destination: ipv4Zero}}, []string{noteNo6}},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses...)
			for _, entry := range test.entries {
				table.Set(entry.source, entry.destination, learned)
			}
			pass(t, reconciler, "the pass before", false)
			rules, recorded := kernel.heldRules(), switchEvents(reconciler)
			said := logged(t)
			kernel.failLists(errors.New("the routes will not list"))
			if err := pass(t, reconciler, "the failed listing", true); !strings.Contains(err.Error(), "list routes") {
				t.Errorf("the pass returned %v, want the listing named", err)
			}
			wantSwitch(t, reconciler, "the failed listing", FallbackPassing, append([]string{noteUnlisted}, test.note...)...)
			if strings.Contains(said.String(), "kill switch") || !slices.Equal(switchEvents(reconciler), recorded) {
				t.Errorf("the failed listing recorded %v and logged:\n%s", switchEvents(reconciler), said)
			}
			if after := kernel.heldRules(); !maps.Equal(after, rules) {
				t.Errorf("the failed listing left the rules %v, were %v", after, rules)
			}
			kernel.failLists(nil)
			pass(t, reconciler, "the listing back", false)
			wantSwitch(t, reconciler, "the listing back", FallbackPassing, test.note...)
			if !slices.Equal(switchEvents(reconciler), recorded) {
				t.Errorf("the listing back recorded %v", switchEvents(reconciler))
			}
			for _, entry := range test.entries {
				table.Remove(entry.source, entry.destination)
			}
			pass(t, reconciler, "with the defaults gone", false)
			wantSwitch(t, reconciler, "with the defaults gone", FallbackHolding)
			if got := switchEvents(reconciler); len(got) != len(recorded)+1 {
				t.Errorf("the defaults' end recorded %v", got)
			}
		})
	}
}

// A pass that leaves the routes unchanged, since the refusal behind them does not stand, reads the switch not holding for it
func TestPassThatLeavesRoutesUnchangedMarksTheWord(t *testing.T) {
	reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses...)
	table.Set(netip.Prefix{}, ipv4Zero, learned)
	pass(t, reconciler, "the pass before", false)
	wantSwitch(t, reconciler, "the pass before", FallbackPassing, noteNo6)
	refusal := Rule{Family: FamilyIPv6, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
	kernel.mu.Lock()
	if !kernel.rules[refusal] {
		t.Fatalf("the kernel lacks %s", refusal)
	}
	delete(kernel.rules, refusal)
	kernel.failAddRule[refusal] = errors.New("the kernel refuses the rule")
	kernel.mu.Unlock()
	if err := pass(t, reconciler, "the refusal missing", true); !strings.Contains(err.Error(), "leave routes unchanged") {
		t.Errorf("the pass returned %v, want the routes left unchanged", err)
	}
	wantSwitch(t, reconciler, "the refusal missing", FallbackNotHolding, "its rules lack "+refusal.String())
}

// With no listing yet the switch holds and says so, and after a withdrawal that listed the routes it reads none of them
func TestSwitchHoldsWithNoRouteOnRecord(t *testing.T) {
	reconciler, table, kernel := sourcingHarness(t, switchedTable(), ownedAddresses...)
	table.Set(netip.Prefix{}, ipv6Zero, learned)
	kernel.failLists(errors.New("the routes will not list"))
	pass(t, reconciler, "the first pass", true)
	wantSwitch(t, reconciler, "the first pass", FallbackHolding, noteUnlisted)
	kernel.failLists(nil)
	pass(t, reconciler, "the pass after", false)
	wantSwitch(t, reconciler, "the pass after", FallbackPassing, noteNo4)
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
	if state, _ := reconciler.switchState(); state != FallbackHolding {
		t.Errorf("after the withdrawal the switch reads %s", state)
	}
}

// A reload that takes the preferred address away moves the word in its own pass though the routes do not list
func TestReloadInPassThatListsNoRoutesMovesTheWord(t *testing.T) {
	reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses[1], prefix("3fff::2/128"))
	table.Set(sourceS, ipv6Zero, learned)
	pass(t, reconciler, "the first pass", false)
	wantSwitch(t, reconciler, "the first pass", FallbackPassing)
	kernel.failLists(errors.New("the routes will not list"))
	reassign(t, reconciler, prefix("3fff::2/128"))
	pass(t, reconciler, "the reload", true)
	wantSwitch(t, reconciler, "the reload", FallbackHolding, noteUnlisted, noteSources)
	if got, want := switchEvents(reconciler), []string{"off to holding", "holding to passing", "passing to holding"}; !slices.Equal(got, want) {
		t.Errorf("the passes recorded %v, want %v", got, want)
	}
}

// A route from ::/128 left behind by a write that failed counts for the switch exactly while the pass could still pick
// the address it prefers, and a learned default whose delete failed while its source holds every address of the tun
func TestSwitchCountsStaleDefaultByThePassesAddresses(t *testing.T) {
	first, second := prefix("3fff::2/128"), prefix("3fff::3/128")
	refuse := errors.New("the kernel refuses the write")
	for _, test := range []struct {
		name  string
		stale func(*testing.T, *Reconciler, *netstack.RouteTable, *sourcingKernel)
		state FallbackState
		notes []string
	}{
		{"a cleared preferred source and a failed replace", func(_ *testing.T, _ *Reconciler, _ *netstack.RouteTable, kernel *sourcingKernel) {
			kernel.leave(first)
			kernel.failing(unsourcedDefault(second.Addr()), refuse, nil)
		}, FallbackHolding, []string{noteSources}},
		{"a preferred source the config dropped, another writer's, and a failed replace", func(t *testing.T, reconciler *Reconciler, _ *netstack.RouteTable, kernel *sourcingKernel) {
			delete(reconciler.owned, first)
			reassign(t, reconciler, ownedAddresses[0], second)
			kernel.failing(unsourcedDefault(second.Addr()), refuse, nil)
		}, FallbackHolding, []string{noteSources}},
		{"a preferred source no wanted default's source holds and a failed replace", func(_ *testing.T, _ *Reconciler, table *netstack.RouteTable, kernel *sourcingKernel) {
			table.Remove(sourceS, ipv6Zero)
			table.Set(prefix("3fff::3/128"), ipv6Zero, learned)
			kernel.failing(unsourcedDefault(second.Addr()), refuse, nil)
		}, FallbackHolding, []string{noteSources}},
		{"a preferred source still pickable and a failed replace", func(t *testing.T, reconciler *Reconciler, _ *netstack.RouteTable, kernel *sourcingKernel) {
			kernel.byHand(prefix("3fff::1/128"), true)
			reassign(t, reconciler, ownedAddresses[0], prefix("3fff::1/128"), first, second)
			kernel.failing(unsourcedDefault(addr("3fff::1")), refuse, nil)
		}, FallbackPassing, []string{noteNo4}},
		{"no default left and a failed delete", func(_ *testing.T, _ *Reconciler, table *netstack.RouteTable, kernel *sourcingKernel) {
			table.Remove(sourceS, ipv6Zero)
			kernel.failing(unsourcedDefault(first.Addr()), nil, refuse)
		}, FallbackHolding, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses[0], first, second)
			table.Set(sourceS, ipv6Zero, learned)
			pass(t, reconciler, "the pass before", false)
			wantSwitch(t, reconciler, "the pass before", FallbackPassing, noteNo4)
			test.stale(t, reconciler, table, kernel)
			pass(t, reconciler, test.name, true)
			if got := kernel.unsourced(); len(got) != 1 {
				t.Fatalf("the kernel holds %v from ::/128, want the stale one", got)
			}
			wantSwitch(t, reconciler, test.name, test.state, test.notes...)
		})
	}
	t.Run("a preferred source still pickable on a route gone before its replace", func(t *testing.T) {
		reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses[0], first, second)
		table.Set(sourceS, ipv6Zero, learned)
		pass(t, reconciler, "the pass before", false)
		kernel.byHand(ownedAddresses[1], true)
		reassign(t, reconciler, ownedAddresses[0], ownedAddresses[1], first, second)
		kernel.vanishes = true
		pass(t, reconciler, "the replace", true)
		wantSwitch(t, reconciler, "the replace", FallbackHolding, noteSources)
		kernel.vanishes = false
		pass(t, reconciler, "the pass after", false)
		wantSwitch(t, reconciler, "the pass after", FallbackPassing, noteNo4)
	})
	t.Run("a learned default whose delete failed beside an address outside its source", func(t *testing.T) {
		reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses[0])
		kernel.byHand(ownedAddresses[1], true)
		route := learnedRoute(sourceHalf, ipv6Zero)
		table.Set(route.Source, route.Destination, learned)
		pass(t, reconciler, "the pass before", false)
		wantSwitch(t, reconciler, "the pass before", FallbackPassing, noteNo4)
		kernel.failing(route, nil, refuse)
		kernel.byHand(outsideS, true)
		pass(t, reconciler, "the failed delete", true)
		if !kernel.has(route) {
			t.Fatal("the stale route went")
		}
		wantSwitch(t, reconciler, "the failed delete", FallbackHolding)
	})
	t.Run("a half whose delete failed beside a plain one", func(t *testing.T) {
		reconciler, table, kernel := ownedHarness(t, switchedTable(), ownedAddresses...)
		table.Set(sourceS, half, learned)
		pass(t, reconciler, "the pass before", false)
		kernel.failing(learnedRoute(sourceS, half), nil, refuse)
		table.Remove(sourceS, half)
		table.Set(netip.Prefix{}, half, learned)
		pass(t, reconciler, "the failed delete", true)
		wantSwitch(t, reconciler, "the failed delete", FallbackHolding, noteSources)
	})
}

// The line of the host's traffic comes with the first route that meets a send with no source yet, and neither a default
// from another source nor a route that counts as no default brings it
func TestOwnTrafficLineComesWithTheFirstRouteMeetingIt(t *testing.T) {
	for name, test := range map[string]struct {
		table  Table
		source netip.Prefix
	}{
		"mode off":      {Table{}, netip.Prefix{}},
		"mode 2":        {Table{}.WithMode(&ExitMode{}), netip.Prefix{}},
		"mode 2 from S": {Table{}.WithMode(&ExitMode{}), sourceS},
	} {
		said := logged(t)
		reconciler, table, _ := ownedHarness(t, test.table, ownedAddresses...)
		table.Set(sourceOther, ipv6Zero, learned)
		table.Set(netip.Prefix{}, narrow, learned)
		pass(t, reconciler, name, false)
		if strings.Contains(said.String(), ownTrafficLine) {
			t.Errorf("%s: a default from %s alone logged %q", name, sourceOther, ownTrafficLine)
		}
		table.Set(test.source, ipv6Zero, learned)
		pass(t, reconciler, name, false)
		if !strings.Contains(said.String(), ownTrafficLine) {
			t.Errorf("%s: the default logged no %q:\n%s", name, ownTrafficLine, said)
		}
	}
}

// Where no session is live any longer a default leaves the table, and the line of the host's traffic goes with one that
// carried it alone, as it came
func TestWithdrawalLineGoesWithARouteMeetingOwnTraffic(t *testing.T) {
	const withdrawn = "kernel is withdrawing the routes that would carry this machine's own traffic"
	for _, test := range []struct {
		source netip.Prefix
		want   int
	}{{sourceS, 1}, {sourceOther, 0}} {
		said := logged(t)
		tbl := Table{Grace: schema.Duration(10 * time.Second)}.WithMode(&ExitMode{Fallback: FallbackUplink})
		reconciler, table, kernel := ownedHarness(t, tbl, ownedAddresses...)
		live, clock := 1, reconciler.now()
		reconciler.rt.Sessions = func() int { return live }
		reconciler.now = func() time.Time { return clock }
		table.Set(test.source, ipv6Zero, learned)
		pass(t, reconciler, "with a session live", false)
		live, clock = 0, clock.Add(time.Minute)
		pass(t, reconciler, "with none live", false)
		if got := countedHeld(kernel.fakeKernel, exitPassOverlay); len(got) != 0 {
			t.Errorf("from %s: with no session live the kernel holds %v", test.source, got)
		}
		if in, out := strings.Count(said.String(), ownTrafficLine), strings.Count(said.String(), withdrawn); in != test.want || out != test.want {
			t.Errorf("from %s: logged the install %d times and the withdrawal %d times, want %d of each:\n%s", test.source, in, out, test.want, said)
		}
	}
}

// On a platform holding no source mode 2 installs a default from a source holding an address of cap.table's with no
// source, one route for such sources and a plain entry alike, and the switch passes for it. A default from another
// source keeps it and leaves the switch holding.
func TestPlatformHoldingNoSourceTakesOwnedDefaultWithNone(t *testing.T) {
	for _, destination := range []netip.Prefix{ipv6Zero, half} {
		t.Run(destination.String(), func(t *testing.T) {
			reconciler, table, fake := plainHarness(t, switchedTable(), ownedAddresses...)
			table.Set(sourceOther, destination, learned)
			table.Set(sourceS, narrow, learned)
			pass(t, reconciler, "from another source", false)
			wantSwitch(t, reconciler, "from another source", FallbackHolding, noteSources)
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
			wantSwitch(t, reconciler, "from the tun's sources", FallbackPassing, noteNo4)
		})
	}
}

// On that platform an address of the tun's, whoever assigned it, can be the source of a send the default with no source
// brings into the tun, so the passing switch names one the mesh takes by no default there, and a link-local one is none
func TestPlatformHoldingNoSourceNamesAddressTheDefaultDoesNotTake(t *testing.T) {
	stray, lower, upper := prefix("2001:db8:bb::1/128"), prefix("::/1"), prefix("8000::/1")
	fromS := mirrorEntry{source: sourceS, destination: ipv6Zero}
	for _, test := range []struct {
		name    string
		held    netip.Prefix
		entries []mirrorEntry
		notes   []string
	}{
		{"no other address", netip.Prefix{}, []mirrorEntry{fromS}, []string{noteNo4}},
		{"a link-local address", prefix("fe80::1/64"), []mirrorEntry{fromS}, []string{noteNo4}},
		{"an address outside", stray, []mirrorEntry{fromS}, []string{noteNo4, noteStray}},
		{"an address another default takes", stray, []mirrorEntry{fromS, {source: sourceOther, destination: ipv6Zero}}, []string{noteNo4}},
		{"an address another default takes for half", stray, []mirrorEntry{fromS, {source: sourceOther, destination: lower}}, []string{noteNo4, noteStray}},
		{"an address outside beside a default with no source", stray, []mirrorEntry{fromS, {destination: ipv6Zero}}, []string{noteNo4}},
		{"a default that keeps its source beside one with none", netip.Prefix{}, []mirrorEntry{{destination: half}, {source: sourceOther, destination: ipv6Zero}}, []string{noteNo4}},
		{"an address outside one half's source alone", stray, []mirrorEntry{{destination: lower}, {source: sourceS, destination: upper}}, []string{noteNo4, noteStray}},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, table, fake := plainHarness(t, switchedTable(), ownedAddresses...)
			if test.held.IsValid() {
				fake.byHand(test.held, true)
			}
			for _, entry := range test.entries {
				table.Set(entry.source, entry.destination, learned)
			}
			pass(t, reconciler, test.name, false)
			wantSwitch(t, reconciler, test.name, FallbackPassing, test.notes...)
		})
	}
}

// On that platform a default keeps its source while the address inside it fails to go on the tun, beside another address
// of the tun's, and drops it once the address is there
func TestPlatformHoldingNoSourceKeepsSourceUntilItsAddressIsHeld(t *testing.T) {
	reconciler, table, fake := plainHarness(t, switchedTable(), ownedAddresses...)
	fake.byHand(prefix("2001:db8:cc::1/128"), true)
	fake.failAssign[ownedAddresses[1]] = errors.New("the link refuses the address")
	table.Set(sourceS, ipv6Zero, learned)
	pass(t, reconciler, "the failed assignment", true)
	if got, want := countedHeld(fake, exitPassOverlay), []Route{learnedRoute(sourceS, ipv6Zero)}; !slices.Equal(got, want) {
		t.Errorf("with the address refused the kernel holds %v of the routes that count, want %v", got, want)
	}
	delete(fake.failAssign, ownedAddresses[1])
	pass(t, reconciler, "the assignment", false)
	if got, want := countedHeld(fake, exitPassOverlay), []Route{learnedRoute(netip.Prefix{}, ipv6Zero)}; !slices.Equal(got, want) {
		t.Errorf("with the address held the kernel holds %v of the routes that count, want %v", got, want)
	}
}

// On that platform a source holding the unspecified address is judged at every destination, and a default from one that
// holds another writer's address alone keeps its source, so the switch holds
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
		wantSwitch(t, reconciler, "the first pass", FallbackHolding)
	}
}

// On a covering platform such a default goes in as the cover's IPv6 members unscoped, once a reload moves an address of
// cap.table's into its source, and back out for the default from the source, scoped, once one moves it out
func TestCoveredOwnedDefaultGoesInAsCover(t *testing.T) {
	source := prefix("3fff:c:2::/48")
	tbl := Table{Addresses: prefixes(coverAddresses...)}.WithMode(&ExitMode{Fallback: FallbackUplink})
	reconciler, table, kernel := coveredHarness(t, tbl, Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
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
	kernel.failAddrs = errors.New("the addresses will not list")
	if _, err := kernel.Addrs(); err == nil {
		t.Fatal("the failing listing succeeded")
	}
	if err := kernel.AddRoute(first); !errors.Is(err, errInvalidSource) {
		t.Errorf("a source just assigned gives %v after a failed listing, want %v", err, errInvalidSource)
	}
	kernel.failAddrs = nil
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
