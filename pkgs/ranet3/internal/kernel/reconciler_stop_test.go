// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func stopAddressHarness(t *testing.T, profile string, loseAck bool) (*Reconciler, *passPlatform, *fakeKernel) {
	t.Helper()

	tbl := (Table{Addresses: prefixes(passAddress), Reconcile: schema.Duration(time.Minute)}).Normalized()
	source := &passSource{RouteTable: netstack.NewRouteTable()}
	recorded := newRecording(t)
	fake := recorded.fakeKernel
	model := &passModel{
		profile: profile, addresses: map[netip.Prefix]bool{}, ownedAddresses: map[netip.Prefix]bool{},
		routes: map[Route]bool{}, foreignRoutes: map[Route]bool{}, rules: map[Rule]bool{}, foreignRules: map[Rule]bool{},
	}
	writeAt := "unreached"
	var writeErr error
	if loseAck {
		writeAt = "add address"
		writeErr = errors.New("scripted lost write")
	}
	base := &passPlatform{
		platform: recorded, fake: fake, model: model, foreignAt: "unreached",
		writeAt: writeAt, writeLands: true, writeErr: writeErr,
	}
	var plat platform
	if profile == "linux" {
		plat = &passLinux{passPlatform: base}
	} else {
		base.platform = routesOnly{inner: fake}
		initial := newReconciler(tbl, Runtime{Interface: "ranet0", Overlay: downOverlay}, tbl.Assigned(nil), source, routesOnly{inner: fake})
		cover := onCovering(initial, fake)
		plat = &passDarwin{passPlatform: base, covering: cover}
	}
	rt := Runtime{
		Interface: "ranet0", Overlay: downOverlay,
		Sessions: func() int { return 1 }, Network: func() NetworkState { return NetworkState{} },
	}
	r := newReconciler(tbl, rt, tbl.Assigned(nil), source, plat)
	return r, base, fake
}

func TestStopLeavesAnAddressWhoseAddWasNotAcknowledged(t *testing.T) {
	for _, profile := range []string{"linux", "darwin"} {
		t.Run(profile, func(t *testing.T) {
			t.Run("lost acknowledgment", func(t *testing.T) {
				r, pass, fake := stopAddressHarness(t, profile, true)
				if _, err := r.reconcileTurn(); err == nil {
					t.Fatal("reconcile succeeded after a lost add acknowledgment")
				}
				if err := r.withdraw(nil); err != nil {
					t.Fatalf("withdraw: %v", err)
				}
				for _, attempt := range pass.model.attempts {
					if attempt.name == "delete address" {
						t.Fatalf("withdraw attempted to delete an unacknowledged address: %v", pass.model.attempts)
					}
				}
				if !fake.addrs[passAddress] {
					t.Fatal("withdraw removed the address whose add acknowledgment was lost")
				}
				if len(r.owned) != 0 {
					t.Fatalf("unacknowledged add became owned: %v", r.owned)
				}
			})

			t.Run("acknowledged add", func(t *testing.T) {
				r, pass, fake := stopAddressHarness(t, profile, false)
				if _, err := r.reconcileTurn(); err != nil {
					t.Fatalf("reconcile: %v", err)
				}
				if !fake.addrs[passAddress] || !r.owned[passAddress] {
					t.Fatal("acknowledged add was not installed and owned")
				}
				if err := r.withdraw(nil); err != nil {
					t.Fatalf("withdraw: %v", err)
				}
				deletes := 0
				for _, attempt := range pass.model.attempts {
					if attempt.name == "delete address" && attempt.address == passAddress {
						deletes++
					}
				}
				if deletes != 1 || fake.addrs[passAddress] || len(r.owned) != 0 {
					t.Fatalf("acknowledged address withdrawal: deletes %d, held %t, owned %v", deletes, fake.addrs[passAddress], r.owned)
				}
			})
		})
	}
}
