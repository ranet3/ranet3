// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"iter"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/trust"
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

// Where the reconciler writes rules SetHeld answers for the routes at each
// held key too: a peer's route a first pass installed at a key, whose delete
// then fails, stays ahead of the hold's route, so the pass answers a HoldError
// naming that key alone, the key held beside it whose routes are refusals left
// out, and nil once the delete lands
func TestSetHeldAnswersForALiveRouteAtTheHeldKey(t *testing.T) {
	for _, family := range []struct {
		name        string
		overlay     netip.Prefix
		other, live netip.Addr
	}{
		{"ipv4", netip.MustParsePrefix("192.0.2.0/24"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")},
		{"ipv6", netip.MustParsePrefix("2001:db8::/32"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")},
	} {
		t.Run(family.name, func(t *testing.T) {
			reconciler, routes, fake := harness(t, Table{}, Runtime{Overlay: prefixes(family.overlay)})
			otherKey, liveKey := netip.PrefixFrom(family.other, family.other.BitLen()), netip.PrefixFrom(family.live, family.live.BitLen())
			routes.Set(netip.Prefix{}, otherKey, netstack.Unreachable)
			routes.Set(netip.Prefix{}, liveKey, &netstack.Peer{ID: "example/peer"})
			reconciler.held.Store(&[]netip.Addr{family.other})
			runThroughFirstPass(t, reconciler)
			live := Route{Destination: liveKey, Metric: routeMetric(liveKey, false)}
			hold := Route{Destination: liveKey, Metric: holdMetric, Unreachable: true}
			fake.mu.Lock()
			installed := fake.routes[live]
			fake.failDel[live] = errors.New("scripted route delete failure")
			fake.mu.Unlock()
			if !installed {
				t.Fatalf("the first pass did not install the peer's route %s", live)
			}
			// the speaker's hold makes the key unreachable, and the pass fails to delete the peer's route
			routes.Set(netip.Prefix{}, liveKey, netstack.Unreachable)
			err := reconciler.SetHeld([]netip.Addr{family.other, family.live})
			var unheld *HoldError
			if !errors.As(err, &unheld) || !slices.Equal(unheld.Keys, []netip.Prefix{liveKey}) {
				t.Fatalf("a pass that could not delete the peer's route at %s answered %v, want a HoldError naming its key alone", liveKey, err)
			}
			fake.mu.Lock()
			stands := fake.routes[live] && fake.routes[hold]
			for _, rule := range heldPair(family.live) {
				stands = stands && fake.rules[rule]
			}
			delete(fake.failDel, live)
			fake.mu.Unlock()
			if !stands {
				t.Fatal("the pass did not leave the peer's route beside the hold's route and the pair, which the HoldError rests on")
			}
			if err := reconciler.SetHeld([]netip.Addr{family.other, family.live}); err != nil {
				t.Fatalf("a pass whose delete of the peer's route landed answered %v, want nil", err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.routes[live] || !fake.routes[hold] {
				t.Fatalf("after the delete landed the peer's route stands %v and the hold's route %v", fake.routes[live], fake.routes[hold])
			}
		})
	}
}

// Where the reconciler writes rules and the pass did not read the routes back,
// SetHeld reads no refusal standing and names every held key, though the pair
// of each stands, and nil once a pass reads them
func TestSetHeldNamesEveryKeyWhereThePassReadNoRoutes(t *testing.T) {
	reconciler, routes, fake := harness(t, Table{}, Runtime{Overlay: prefixes(netip.MustParsePrefix("2001:db8::/32"))})
	held := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	routes.Set(netip.Prefix{}, netip.PrefixFrom(held[1], 128), netstack.Unreachable)
	runThroughFirstPass(t, reconciler)
	fake.mu.Lock()
	fake.failList = errors.New("scripted route listing failure")
	fake.mu.Unlock()
	err := reconciler.SetHeld(held)
	var unheld *HoldError
	if !errors.As(err, &unheld) || !slices.Equal(unheld.Keys, hostKeys(held)) {
		t.Fatalf("a pass that listed no routes answered %v, want a HoldError naming every held key", err)
	}
	fake.mu.Lock()
	stands := true
	for _, rule := range slices.Concat(heldPair(held[0]), heldPair(held[1])) {
		stands = stands && fake.rules[rule]
	}
	fake.failList = nil
	fake.mu.Unlock()
	if !stands {
		t.Fatal("the pair does not stand, so the HoldError does not rest on the unread routes alone")
	}
	if err := reconciler.SetHeld(held); err != nil {
		t.Fatalf("a pass that read the routes back answered %v, want nil", err)
	}
}

// walkCounted is seq with each walk of it counted in walks and each element it
// hands over in visits. A walk after the first hands over nothing, so a
// validation that walks the readback again for each address still ends soon.
func walkCounted[T any](seq iter.Seq[T], walks, visits *int) iter.Seq[T] {
	return func(yield func(T) bool) {
		*walks++
		if *walks > 1 {
			return
		}
		for v := range seq {
			*visits++
			if !yield(v) {
				return
			}
		}
	}
}

// SetHeld's validation walks each readback once however large the held set:
// at the trust document's limits, 131,072 nodes with an IPv4 and an IPv6
// address each, it reads every rule and every route once, by count rather than
// by time, and names exactly the addresses whose refusal the readback lacks,
// a rule of the pair counting only where it matches whole, and in the same walk
// of the routes each key at which a route stands that is neither unreachable
// nor a throw
func TestHeldValidationWalksEachReadbackOnce(t *testing.T) {
	var held []netip.Addr
	v4, v6 := netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("2001:db8::")
	for range trust.MaxEntries {
		held = append(held, v4, v6)
		v4, v6 = v4.Next(), v6.Next()
	}
	slices.SortFunc(held, netip.Addr.Compare)
	// every 4099th address has its refusal broken, by its count among those mod 4
	broken := func(i int) (int, bool) { return i / 4099 % 4, i%4099 == 0 }
	// beside its hold, a throw stands at throwAt's key and a live route with a
	// source at liveAt's, an IPv6 address, neither of them broken
	throwAt, liveAt := 1, len(held)-2
	if _, ok := broken(throwAt); ok || !held[liveAt].Is6() {
		t.Fatal("throwAt or liveAt is a broken address, or liveAt not an IPv6 one")
	}
	if _, ok := broken(liveAt); ok {
		t.Fatal("liveAt is a broken address")
	}
	var want, wantOpen []netip.Prefix
	for i, address := range held {
		key := netip.PrefixFrom(address, address.BitLen())
		if kind, ok := broken(i); ok {
			want = append(want, key)
			// a broken hold of kind 2 is a route at the key that is not unreachable
			if kind == 2 {
				wantOpen = append(wantOpen, key)
			}
		}
		if i == liveAt {
			wantOpen = append(wantOpen, key)
		}
	}
	// beside the pairs stand the derived rules and the pair of an address outside the held set
	others := slices.Concat(derivedRules(DefaultTable, nil, nil, exitView{}), heldPair(netip.MustParseAddr("192.0.2.1")))
	rules := func(yield func(Rule) bool) {
		for i, address := range held {
			for j, rule := range heldPair(address) {
				if kind, ok := broken(i); ok {
					switch {
					case kind == 0 && j == 0, kind == 1 && j == 1:
						continue
					case kind == 2 && j == 1:
						rule.Table = DefaultTable + 1
					case kind == 3 && j == 1:
						rule.suppress = Suppress{}
					}
				}
				if !yield(rule) {
					return
				}
			}
		}
		for _, rule := range others {
			if !yield(rule) {
				return
			}
		}
	}
	routes := func(yield func(Route) bool) {
		for i, address := range held {
			route := Route{Destination: netip.PrefixFrom(address, address.BitLen()), Metric: holdMetric, Unreachable: true}
			if kind, ok := broken(i); ok {
				switch kind {
				case 0:
					continue
				case 1:
					route.Scoped = true
				case 2:
					route.Unreachable = false
				case 3:
					route.Source = netip.MustParsePrefix("2001:db8:20:1::/64")
					if address.Is4() {
						route.Source = netip.MustParsePrefix("198.51.100.0/24")
					}
				}
			}
			if !yield(route) {
				return
			}
		}
		// a throw at a held key opens nothing, and a live route with a source does
		throw := Route{Destination: netip.PrefixFrom(held[throwAt], held[throwAt].BitLen()), Metric: holdMetric, Throw: true}
		sourced := Route{Destination: netip.PrefixFrom(held[liveAt], 128), Source: netip.MustParsePrefix("2001:db8:ffff::/48"), Metric: defaultIPv6Metric}
		if !yield(throw) || !yield(sourced) {
			return
		}
		// an unreachable route covering held addresses is no hold of theirs
		yield(Route{Destination: netip.MustParsePrefix("10.0.0.0/8"), Metric: holdMetric, Unreachable: true})
	}
	ruleCount, routeCount := 0, 0
	for range rules {
		ruleCount++
	}
	for range routes {
		routeCount++
	}
	walks, visits := 0, 0
	missing := missingPairs(DefaultTable, held, walkCounted(iter.Seq[Rule](rules), &walks, &visits))
	if walks != 1 || visits != ruleCount {
		t.Errorf("the rules' validation walked the readback %d times and read %d of its %d rules, want one walk reading each once", walks, visits, ruleCount)
	}
	if !slices.Equal(missing, want) {
		t.Errorf("the rules' validation named %d keys, want the %d whose pair is broken", len(missing), len(want))
	}
	walks, visits = 0, 0
	missing, open := holdRouteKeys(held, walkCounted(iter.Seq[Route](routes), &walks, &visits))
	if walks != 1 || visits != routeCount {
		t.Errorf("the routes' validation walked the readback %d times and read %d of its %d routes, want one walk reading each once", walks, visits, routeCount)
	}
	if !slices.Equal(missing, want) {
		t.Errorf("the routes' validation named %d keys, want the %d whose hold route is broken", len(missing), len(want))
	}
	if !slices.Equal(open, wantOpen) {
		t.Errorf("the routes' validation named %d keys open, want the %d at which a route stands that is neither unreachable nor a throw", len(open), len(wantOpen))
	}
}

// A SetHeld whose wait the loop takes after a disable is answered by the
// withdrawal, which applies the set as an off reconciler does, so it answers
// nil though the pair no longer stands: a pass held on the fake kernel's lock
// keeps the loop from the wait while SetHeld passes its enabled check and
// queues it, the disable comes next, and the pass that takes the wait withdraws
func TestSetHeldDuringADisableIsAnsweredByTheWithdrawal(t *testing.T) {
	reconciler, routes, fake := harness(t, Table{}, Runtime{Overlay: prefixes(netip.MustParsePrefix("3fff::/20"))})
	held, added := netip.MustParseAddr("2001:db8:9::9"), netip.MustParseAddr("2001:db8:9::a")
	for _, address := range []netip.Addr{held, added} {
		routes.Set(netip.Prefix{}, netip.PrefixFrom(address, 128), netstack.Unreachable)
	}
	reconciler.held.Store(&[]netip.Addr{held})
	runThroughFirstPass(t, reconciler)
	fake.mu.Lock()
	locked := true
	defer func() {
		if locked {
			fake.mu.Unlock()
		}
	}()
	reconciler.reload <- struct{}{}
	waitFor(t, func() bool { return len(reconciler.reload) == 0 })
	answer := make(chan error, 1)
	go func() { answer <- reconciler.SetHeld([]netip.Addr{held, added}) }()
	waitFor(t, func() bool { return len(reconciler.holdWake) == 1 })
	if err := reconciler.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	fake.mu.Unlock()
	locked = false
	select {
	case err := <-answer:
		if err != nil {
			t.Fatalf("a SetHeld the withdrawal took answered %v, want nil", err)
		}
	case <-time.After(waitBudget):
		t.Fatal("SetHeld was not answered")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, rule := range heldPair(held) {
		if fake.rules[rule] {
			t.Errorf("%s stands, so the pass that answered did not withdraw", rule)
		}
	}
}
