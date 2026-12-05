// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// racedHost is the running kernel with another writer's SIOCAIFADDR of foreign landing just before each assignment, after the
// reconciler's listing
type racedHost struct {
	runningKernel
	t       *testing.T
	foreign netip.Prefix
}

func (h racedHost) Assign(add bool, device string, prefix netip.Prefix) error {
	if add {
		request, err := aliasRequest4(device, h.foreign)
		if err != nil {
			h.t.Fatal(err)
		}
		fd, err := controlSocket(unix.AF_INET)
		if err != nil {
			h.t.Fatal(err)
		}
		defer func() { _ = unix.Close(fd) }()
		if err := ioctlRequest(fd, uintptr(unix.SIOCAIFADDR), request); err != nil {
			h.t.Fatalf("assign %s to %s as another writer: %v", h.foreign, device, err)
		}
	}
	return h.runningKernel.Assign(add, device, prefix)
}

// addressReconciler is a reconciler that assigns address on a test utun of its own, through host where one is given
func addressReconciler(t *testing.T, address netip.Prefix, host Host) (*Reconciler, platform) {
	t.Helper()
	device := createUTUN(t)
	setInterfaceUp(t, device)
	tbl := (Table{ID: DefaultTable, Proto: DefaultProtocol, Addresses: prefixes(address)}).Normalized()
	rt := Runtime{Interface: device, Host: host}
	plat, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the darwin platform on %s: %v", device, err)
	}
	t.Cleanup(func() { _ = plat.Close() })
	return newReconciler(tbl, rt, tbl.Assigned(nil), netstack.NewRouteTable(), plat), plat
}

// utunHolding is the prefix plat's utun holds address under, invalid where it holds none
func utunHolding(t *testing.T, plat platform, address netip.Addr) netip.Prefix {
	t.Helper()
	held, err := plat.Addrs()
	if err != nil {
		t.Fatalf("list the utun's addresses: %v", err)
	}
	for _, prefix := range held {
		if prefix.Addr() == address {
			return prefix
		}
	}
	return netip.Prefix{}
}

// the reconciler owns an address it assigned new on a utun, and its withdrawal takes it off again
func TestDarwinAssignmentOfANewAddressIsClaimedAndRemoved(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.77/32")
	r, plat := addressReconciler(t, ours, nil)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("assign %s: %v", ours, err)
	}
	if !r.owned[ours] {
		t.Fatalf("the reconciler does not own the %s it assigned", ours)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held.IsValid() {
		t.Fatalf("the withdrawal left %s on the utun", held)
	}
}

// another writer assigns the address at another length between the reconciler's listing and its assignment, which rewrites that entry
// to the reconciler's length and answers as for a new one: the reconciler does not own it, and its withdrawal leaves it
func TestDarwinAssignmentOverAnotherWritersAddressIsNotClaimed(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.78/32")
	foreign := netip.PrefixFrom(ours.Addr(), 24)
	r, plat := addressReconciler(t, ours, racedHost{t: t, foreign: foreign})
	if _, _, err := r.applyAddresses(); !errors.Is(err, errAssignedOver) {
		t.Errorf("the assignment over another writer's %s answered %v, want %v", foreign, err, errAssignedOver)
	}
	if r.owned[ours] {
		t.Errorf("the reconciler owns %s, which it rewrote from another writer's %s", ours, foreign)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); !held.IsValid() {
		t.Fatalf("the withdrawal removed the address another writer assigned as %s", foreign)
	}
}
