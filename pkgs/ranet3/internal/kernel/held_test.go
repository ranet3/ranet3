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
		{Family: family, Priority: priorityHeldLookup, To: key, Table: DefaultTable},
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
	fake.failAdd[Route{Destination: netip.PrefixFrom(held, 128), Unreachable: true}] = errors.New("scripted route add failure")
	_ = reconciler.reconcile()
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
