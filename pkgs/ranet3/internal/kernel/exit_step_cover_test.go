// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type coverStepWant struct {
	complete         bool
	err              error
	failed           []failedAdd
	added, removed   int
	desired, skipped int
	held             []Route
}

func coverStep(t *testing.T, r *Reconciler, k *keyKernel, desired []Route, want coverStepWant) {
	t.Helper()
	adds, dels := k.counts()
	failed := len(k.failed)
	complete, err := r.applyRoutes(desired, []Family{FamilyIPv6}, nil, nil)
	if complete != want.complete || !errors.Is(err, want.err) {
		t.Fatalf("applyRoutes returned (%t, %v), want (%t, %v)", complete, err, want.complete, want.err)
	}
	if got := k.failed[failed:]; !slices.Equal(got, want.failed) {
		t.Fatalf("failed adds were %v, want %v", got, want.failed)
	}
	nowAdds, nowDels := k.counts()
	if nowAdds-adds != want.added || nowDels-dels != want.removed {
		t.Fatalf("added %d and removed %d, want %d and %d", nowAdds-adds, nowDels-dels, want.added, want.removed)
	}
	held := k.snapshot()
	if len(held) != len(want.held) || len(r.installed) != len(want.held) {
		t.Fatalf("kernel holds %v and reconciler records %v, want %v", held, r.installed, want.held)
	}
	for _, route := range want.held {
		if !slices.Contains(held, route) || !r.installed[route] {
			t.Fatalf("missing %v from kernel %v or installed routes %v", route, held, r.installed)
		}
	}
	s := r.routePass
	if s.Desired != want.desired || s.Installed != len(want.held) || s.Skipped != want.skipped {
		t.Fatalf("got %d desired, %d installed and %d skipped, want %d, %d and %d",
			s.Desired, s.Installed, s.Skipped, want.desired, len(want.held), want.skipped)
	}
}

func TestExitStepCover(t *testing.T) {
	// Only the two NAT64 members lie in ::/8. Their common /47 has a key of its own.
	zero := Route{Destination: prefix("::/8"), Metric: defaultIPv6Metric}
	wellKnown := Route{Destination: prefix("64:ff9b::/96"), Metric: zero.Metric, Cover: true}
	local := Route{Destination: prefix("64:ff9b:1::/48"), Metric: zero.Metric, Cover: true}
	parent := Route{Destination: netip.PrefixFrom(wellKnown.Destination.Addr(), 47), Metric: zero.Metric}
	ordinary := Route{Destination: wellKnown.Destination, Metric: zero.Metric}
	fault := errors.New("route add failed")

	t.Run("Memberless", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		hole := Route{Destination: prefix("::/12"), Metric: zero.Metric}
		k.taken[hole.Destination] = errRouteSkipped
		want := coverStepWant{complete: true, desired: 1, skipped: 1}
		coverStep(t, r, k, []Route{hole}, want)
		delete(k.taken, hole.Destination)
		coverStep(t, r, k, []Route{hole}, want)
	})

	t.Run("WithheldOnRetry", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		k.flaky[parent.Destination] = errRouteSkipped
		coverStep(t, r, k, []Route{parent}, coverStepWant{
			complete: true, failed: []failedAdd{{parent, errRouteSkipped}}, desired: 1, skipped: 1,
		})
		delete(k.flaky, parent.Destination)
		// The prior refusal puts both members in the diff behind the parent.
		coverStep(t, r, k, []Route{zero, parent}, coverStepWant{
			complete: true, added: 1, desired: 1, held: []Route{parent},
		})
	})

	t.Run("FailedMemberBesideOrdinary", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		target := []Route{zero, ordinary}
		k.taken[local.Destination] = fault
		coverStep(t, r, k, target, coverStepWant{
			complete: true, err: fault, failed: []failedAdd{{local, fault}},
			added: 1, desired: 2, held: []Route{ordinary},
		})
		delete(k.taken, local.Destination)
		coverStep(t, r, k, target, coverStepWant{
			complete: true, added: 1, desired: 2, held: []Route{ordinary, local},
		})
		coverStep(t, r, k, target, coverStepWant{
			complete: true, desired: 2, held: []Route{ordinary, local},
		})
	})

	t.Run("BrokenFamilySkipsSibling", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		first := wellKnown
		if comparePrefixes(local.Destination, wellKnown.Destination) < 0 {
			first = local
		}
		k.taken[first.Destination] = fault
		coverStep(t, r, k, []Route{zero}, coverStepWant{
			complete: false, err: fault, failed: []failedAdd{{first, fault}}, desired: 2, skipped: 1,
		})
		delete(k.taken, first.Destination)
		coverStep(t, r, k, []Route{zero}, coverStepWant{
			complete: true, added: 2, desired: 2, held: []Route{wellKnown, local},
		})
	})

	t.Run("BrokenFamilyRemovesSibling", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		coverStep(t, r, k, []Route{zero, ordinary}, coverStepWant{
			complete: true, added: 2, desired: 2, held: []Route{ordinary, local},
		})
		k.taken[wellKnown.Destination] = fault
		coverStep(t, r, k, []Route{zero}, coverStepWant{
			complete: false, err: fault, failed: []failedAdd{{wellKnown, fault}},
			removed: 2, desired: 2, skipped: 1,
		})
		delete(k.taken, wellKnown.Destination)
		coverStep(t, r, k, []Route{zero}, coverStepWant{
			complete: true, added: 2, desired: 2, held: []Route{wellKnown, local},
		})
	})

	t.Run("BrokenFamilyWithReplacements", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		k.flaky[parent.Destination] = errRouteSkipped
		coverStep(t, r, k, []Route{zero, parent}, coverStepWant{
			complete: true, failed: []failedAdd{{parent, errRouteSkipped}},
			added: 2, desired: 3, skipped: 1, held: []Route{wellKnown, local},
		})
		delete(k.flaky, parent.Destination)

		// The wider zero route needs one more member outside the parent's prefix.
		wider := Route{Destination: netip.PrefixFrom(zero.Destination.Addr(), 7), Metric: zero.Metric}
		extra := Route{Destination: prefix("100::/8"), Metric: zero.Metric, Cover: true}
		target := []Route{wider, parent}
		k.taken[extra.Destination] = fault
		coverStep(t, r, k, target, coverStepWant{
			complete: true, err: fault, failed: []failedAdd{{extra, fault}},
			added: 1, removed: 2, desired: 2, held: []Route{parent},
		})
		delete(k.taken, extra.Destination)
		coverStep(t, r, k, target, coverStepWant{
			complete: true, added: 1, desired: 2, held: []Route{parent, extra},
		})
	})

	for _, tc := range []struct {
		name    string
		failure error
		err     error
		skipped int
	}{
		{"FailedOrdinaryHandback", fault, fault, 0},
		{"SkippedOrdinaryHandback", errRouteSkipped, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k, _ := keyHarness(t)
			target := []Route{zero, parent}
			k.flaky[parent.Destination] = tc.failure
			coverStep(t, r, k, target, coverStepWant{
				complete: true, err: tc.err, failed: []failedAdd{{parent, tc.failure}},
				added: 2, desired: 3, skipped: tc.skipped, held: []Route{wellKnown, local},
			})
			delete(k.flaky, parent.Destination)
			coverStep(t, r, k, target, coverStepWant{
				complete: true, added: 1, removed: 2, desired: 1, held: []Route{parent},
			})
			coverStep(t, r, k, target, coverStepWant{
				complete: true, desired: 1, held: []Route{parent},
			})
		})
	}
}
