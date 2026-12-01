// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// heldPair is the two rules heldRules writes for address, in the order a pass adds them
func heldPair(address netip.Addr) []Rule {
	family, key := familyOf(address), schema.PrefixFrom(netip.PrefixFrom(address, address.BitLen()))
	return []Rule{
		{Family: family, Priority: priorityHeldUnreachable, To: key, action: actionUnreachable},
		{Family: family, Priority: priorityHeldLookup, To: key, Table: DefaultTable, suppress: SuppressUpTo(address.BitLen() - 1)},
	}
}

// A pass adds each held address's pair beside the derived rules, the
// unreachable one first, a pass with the hold ended deletes both, and the pair
// comes in at the release's first step ahead of 5405 and 5410
func TestPassInstallsTheHeldPairAndRemovesItWithTheHold(t *testing.T) {
	overlay := netip.MustParsePrefix("3fff::/20")
	reconciler, routes, fake := harness(t, Table{}, Runtime{Overlay: prefixes(overlay)})
	v4, v6 := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8:9::9")
	reconciler.held.Store(&[]netip.Addr{v4, v6})
	routes.Set(netip.Prefix{}, netip.PrefixFrom(v6, 128), netstack.Unreachable)
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	want := slices.Concat(heldPair(v4), heldPair(v6))
	added := slices.DeleteFunc(slices.Clone(fake.ruleAdded), func(rule Rule) bool {
		return rule.Priority != priorityHeldLookup && rule.Priority != priorityHeldUnreachable
	})
	if !slices.Equal(added, want) {
		t.Fatalf("the pass added the held rules\n%v\nwant\n%v", added, want)
	}
	for _, rule := range want {
		if !fake.rules[rule] {
			t.Errorf("%s does not stand after the pass", rule)
		}
		if stepOf(rule.Priority, false) != stepFirst || stepOf(rule.Priority, true) != stepFirst {
			t.Errorf("%s comes in at another step than the release's first", rule)
		}
	}
	order := func(priority uint32) int {
		return slices.IndexFunc(startOrder, func(at struct {
			priority uint32
			step     startStep
			refusing bool
		}) bool {
			return at.priority == priority
		})
	}
	if !(order(priorityUnderlayPastMesh) < order(priorityHeldUnreachable) && order(priorityHeldUnreachable) < order(priorityHeldLookup) && order(priorityHeldLookup) < order(priorityUplinkSource)) {
		t.Error("startOrder does not bring the pair in after 5400, the unreachable rule ahead of the lookup, and both ahead of 5405")
	}
	reconciler.held.Store(&[]netip.Addr{})
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	for _, rule := range want {
		if fake.rules[rule] {
			t.Errorf("%s outlived the hold", rule)
		}
	}
}

// The pair stands whatever becomes of the hold's route: a failed install of
// the route still leaves the rules, which fail the lookup closed
func TestHeldPairStandsWhenTheHoldRouteFails(t *testing.T) {
	reconciler, routes, fake := harness(t, Table{}, Runtime{Overlay: prefixes(netip.MustParsePrefix("3fff::/20"))})
	held := netip.MustParseAddr("2001:db8:9::9")
	reconciler.held.Store(&[]netip.Addr{held})
	routes.Set(netip.Prefix{}, netip.PrefixFrom(held, 128), netstack.Unreachable)
	failed := Route{Destination: netip.PrefixFrom(held, 128), Metric: holdMetric, Unreachable: true}
	fake.failAdd[failed] = errors.New("scripted route add failure")
	if err := reconciler.reconcile(); err == nil || fake.routes[failed] {
		t.Fatalf("the pass answered %v with the hold route standing %v, want the scripted failure", err, fake.routes[failed])
	}
	for _, rule := range heldPair(held) {
		if !fake.rules[rule] {
			t.Errorf("%s does not stand beside a failed hold route", rule)
		}
	}
}

func TestSetHeldWithTheReconcilerOffStoresTheSet(t *testing.T) {
	reconciler, _, _ := harness(t, Table{})
	reconciler.enabled.Store(false)
	addresses := []netip.Addr{netip.MustParseAddr("2001:db8:9::9"), netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.9")}
	if err := reconciler.SetHeld(addresses); err != nil {
		t.Fatal(err)
	}
	if got := reconciler.heldNow(); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8:9::9")}) {
		t.Fatalf("held %v", got)
	}
}

// SetHeld answers for the pair alone: a pass that fails at a route of the mesh
// answers nil once the pair of every held address reads back standing, and a
// pass whose add of a new address's pair fails answers a HoldError naming that
// address's key alone, the key whose pair stands left out
func TestSetHeldAnswersForThePairAlone(t *testing.T) {
	reconciler, routes, fake := harness(t, Table{}, Runtime{Overlay: prefixes(netip.MustParsePrefix("3fff::/20"))})
	held, added := netip.MustParseAddr("2001:db8:9::9"), netip.MustParseAddr("2001:db8:9::a")
	unrelated := netip.MustParsePrefix("3fff:1::/48")
	for _, destination := range []netip.Prefix{netip.PrefixFrom(held, 128), netip.PrefixFrom(added, 128), unrelated} {
		routes.Set(netip.Prefix{}, destination, netstack.Unreachable)
	}
	fake.failAdd[Route{Destination: unrelated, Metric: holdMetric, Unreachable: true}] = errors.New("scripted route add failure")
	runThroughFirstPass(t, reconciler)
	if err := reconciler.SetHeld([]netip.Addr{held}); err != nil {
		t.Fatalf("a pass failing at a route of the mesh answered %v, want nil once the pair stands", err)
	}
	if reconciler.Stats().Err == "" {
		t.Fatal("the pass SetHeld waited on did not fail at the route")
	}
	fake.mu.Lock()
	fake.failAddRule[heldPair(added)[0]] = errors.New("scripted rule add failure")
	fake.mu.Unlock()
	err := reconciler.SetHeld([]netip.Addr{held, added})
	var unheld *HoldError
	if !errors.As(err, &unheld) || !slices.Equal(unheld.Keys, []netip.Prefix{netip.PrefixFrom(added, 128)}) {
		t.Fatalf("a pass whose add of the pair of %s failed answered %v, want a HoldError naming its key alone", added, err)
	}
}

// Where the reconciler writes no rules, as on darwin, SetHeld answers for the
// hold's route among the routes the kernel holds
func TestSetHeldWithoutRulesAnswersForTheHoldRoute(t *testing.T) {
	table := Table{}.Normalized()
	fake, routes := newFakeKernel(t), netstack.NewRouteTable()
	reconciler := newReconciler(table, Runtime{Interface: "ranet0", Overlay: prefixes(netip.MustParsePrefix("3fff::/20"))}, table.Assigned(nil), routes, struct{ platform }{fake})
	held, refused := netip.MustParseAddr("2001:db8:9::9"), netip.MustParseAddr("2001:db8:9::a")
	for _, address := range []netip.Addr{held, refused} {
		routes.Set(netip.Prefix{}, netip.PrefixFrom(address, 128), netstack.Unreachable)
	}
	fake.failAdd[Route{Destination: netip.PrefixFrom(refused, 128), Metric: holdMetric, Unreachable: true}] = errors.New("scripted route add failure")
	runThroughFirstPass(t, reconciler)
	err := reconciler.SetHeld([]netip.Addr{held, refused})
	var unheld *HoldError
	if !errors.As(err, &unheld) || !slices.Equal(unheld.Keys, []netip.Prefix{netip.PrefixFrom(refused, 128)}) {
		t.Fatalf("a pass whose add of the hold of %s failed answered %v, want a HoldError naming its key alone", refused, err)
	}
}
