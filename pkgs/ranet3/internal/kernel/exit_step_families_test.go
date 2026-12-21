// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type familiesStepKernel struct {
	*keyKernel
	addAttempts, delAttempts []Route
}

func (k *familiesStepKernel) AddRoute(route Route) error {
	k.addAttempts = append(k.addAttempts, route)
	return k.keyKernel.AddRoute(route)
}

func (k *familiesStepKernel) DelRoute(route Route) error {
	k.delAttempts = append(k.delAttempts, route)
	return k.keyKernel.DelRoute(route)
}

func TestExitStepFamilies(t *testing.T) {
	// The IPv4 /7 has one member and the IPv6 /8 has just the two NAT64 members.
	desired := []Route{
		{Destination: prefix("::/8"), Metric: defaultIPv6Metric},
		{Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 7)},
	}
	first := Route{Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{1}), 8), Cover: true}
	kept := Route{Destination: prefix("64:ff9b::/96"), Metric: defaultIPv6Metric, Cover: true}
	later := Route{Destination: prefix("64:ff9b:1::/48"), Metric: defaultIPv6Metric, Cover: true}
	families := []Family{familyOf(first.Destination.Addr()), familyOf(later.Destination.Addr())}

	r, base, _ := keyHarness(t)
	if err := base.fakeKernel.AddRoute(kept); err != nil {
		t.Fatalf("adding initial IPv6 member %v returned %v", kept, err)
	}
	k := &familiesStepKernel{keyKernel: base}
	r.use(k)
	r.rules = nil

	familiesStepCheck := func(pass string, want ...Route) {
		t.Helper()
		if len(k.delAttempts) != 0 {
			t.Fatalf("%s attempted to delete %v, want no removals", pass, k.delAttempts)
		}
		held := k.snapshot()
		if len(held) != len(want) || len(r.installed) != len(want) {
			t.Fatalf("%s holds %v and records %v, want %v", pass, held, r.installed, want)
		}
		for _, member := range want {
			if !slices.Contains(held, member) || !r.installed[member] {
				t.Fatalf("%s lost %v from kernel %v or installed routes %v", pass, member, held, r.installed)
			}
		}
		s := r.routePass
		if s.Desired != 3 || s.Installed != len(want) || s.Added != 1 || s.Removed != 0 || s.Skipped != 0 {
			t.Fatalf("%s reports %d desired, %d installed, %d added, %d removed and %d skipped, want 3, %d, 1, 0 and 0",
				pass, s.Desired, s.Installed, s.Added, s.Removed, s.Skipped, len(want))
		}
	}

	fault := errors.New("IPv4 member add failed")
	k.taken[first.Destination] = fault
	complete, err := r.applyRoutes(desired, families, nil, nil)
	if !slices.Equal(k.failed, []failedAdd{{first, fault}}) {
		t.Fatalf("failed adds were %v, want only %v with %v", k.failed, first, fault)
	}
	if !slices.Contains(k.addAttempts, later) {
		t.Fatalf("IPv4 failure withheld the IPv6 add of %v, attempts were %v", later, k.addAttempts)
	}
	if !slices.Equal(k.addAttempts, []Route{first, later}) {
		t.Fatalf("cover add order was %v, want %v then %v", k.addAttempts, first, later)
	}
	familiesStepCheck("IPv4 failure", kept, later)
	if !errors.Is(err, fault) {
		t.Fatalf("applyRoutes returned %v, want the IPv4 add error %v", err, fault)
	}
	if !complete {
		t.Fatal("applyRoutes reported incomplete after attempting both required adds")
	}

	delete(k.taken, first.Destination)
	k.addAttempts = nil
	k.failed = nil
	complete, err = r.applyRoutes(desired, families, nil, nil)
	if !complete || err != nil {
		t.Fatalf("retry returned (%t, %v), want (true, nil)", complete, err)
	}
	if !slices.Equal(k.addAttempts, []Route{first}) || len(k.failed) != 0 {
		t.Fatalf("retry attempted %v and failed %v, want only a successful add of %v", k.addAttempts, k.failed, first)
	}
	familiesStepCheck("retry", first, kept, later)
}
