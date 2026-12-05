// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// refusingAdd is the fake with another writer's entry at refused landing just before the reconciler's add of it, which the platform
// then refuses, as linux's exclusive create and darwin's listing and event checks do
type refusingAdd struct {
	*fakeKernel
	refused netip.Prefix
}

func (p *refusingAdd) AddAddr(address netip.Prefix) error {
	if address != p.refused {
		return p.fakeKernel.AddAddr(address)
	}
	p.mu.Lock()
	p.addrs[address] = true
	p.mu.Unlock()
	return errors.New("another writer holds the address")
}

// custodyKernel is the fake with a platform's evidence of which entry the reconciler's own request made: unproved names the prefixes
// whose creation nothing proves, and recreated those another writer deleted and assigned again since the claim
type custodyKernel struct {
	*fakeKernel
	unproved, recreated map[netip.Prefix]bool
}

func (p *custodyKernel) claimed(prefix netip.Prefix) bool { return !p.unproved[prefix] }

func (p *custodyKernel) intact(prefix netip.Prefix) (bool, error) { return !p.recreated[prefix], nil }

// the reconciler owns no address whose creation by its own request the platform cannot prove, reports no error for it, and leaves
// it at the withdrawal
func TestPassOwnsNoAddressItCannotProveItCreated(t *testing.T) {
	ours := prefix("198.51.100.7/32")
	tbl := (Table{Addresses: prefixes(ours)}).Normalized()
	fake := newFakeKernel(t)
	plat := &custodyKernel{fakeKernel: fake, unproved: map[netip.Prefix]bool{ours: true}}
	r := newReconciler(tbl, Runtime{Interface: "ranet0"}, tbl.Assigned(nil), netstack.NewRouteTable(), plat)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("assign %s: %v", ours, err)
	}
	if r.owned[ours] {
		t.Errorf("the reconciler owns %s, whose creation nothing proves", ours)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if !fake.addrs[ours] {
		t.Fatalf("the withdrawal removed %s, deleting %v", ours, fake.deleted)
	}
}

// another writer deletes the reconciler's address and assigns the same prefix again between two listings, which then read alike, and
// the platform's read right before the delete shows the entry is not the one the reconciler's request made, so the withdrawal leaves it
func TestWithdrawalLeavesAnAddressRecreatedSinceItsClaim(t *testing.T) {
	ours := prefix("198.51.100.7/32")
	tbl := (Table{Addresses: prefixes(ours)}).Normalized()
	fake := newFakeKernel(t)
	plat := &custodyKernel{fakeKernel: fake, recreated: make(map[netip.Prefix]bool)}
	r := newReconciler(tbl, Runtime{Interface: "ranet0"}, tbl.Assigned(nil), netstack.NewRouteTable(), plat)
	if _, _, err := r.applyAddresses(); err != nil || !r.owned[ours] {
		t.Fatalf("the first pass assigned %s and owns it %t: %v", ours, r.owned[ours], err)
	}
	plat.recreated[ours] = true
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if !fake.addrs[ours] {
		t.Fatalf("the withdrawal removed another writer's %s, deleting %v", ours, fake.deleted)
	}
}

// an address the reconciler added and the link then lost is no longer its own: another writer puts the same prefix on before the
// reconciler's add of it again, which the platform refuses, and the withdrawal leaves that writer's address
func TestPassForgetsAnAddressTheLinkLost(t *testing.T) {
	ours := prefix("198.51.100.7/32")
	tbl := (Table{Addresses: prefixes(ours)}).Normalized()
	fake := newFakeKernel(t)
	plat := &refusingAdd{fakeKernel: fake}
	r := newReconciler(tbl, Runtime{Interface: "ranet0"}, tbl.Assigned(nil), netstack.NewRouteTable(), plat)
	if _, _, err := r.applyAddresses(); err != nil || !r.owned[ours] {
		t.Fatalf("the first pass assigned %s and owns it %t: %v", ours, r.owned[ours], err)
	}
	fake.mu.Lock()
	delete(fake.addrs, ours)
	fake.mu.Unlock()
	plat.refused = ours
	if _, _, err := r.applyAddresses(); err == nil {
		t.Error("the refused add reported no error")
	}
	if r.owned[ours] {
		t.Errorf("the reconciler still owns %s, which another writer holds", ours)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if !fake.addrs[ours] {
		t.Fatalf("the withdrawal removed another writer's %s, deleting %v", ours, fake.deleted)
	}
}
