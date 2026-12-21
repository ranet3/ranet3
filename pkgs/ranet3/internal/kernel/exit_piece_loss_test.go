// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"maps"
	"net/netip"
	"slices"
	"testing"
)

type lossPieceKernel struct {
	*coveringKernel
	skipped []Route
}

func (k *lossPieceKernel) holdsPiece(piece Route) bool {
	piece.Scoped = true
	return k.has(piece)
}

func (k *lossPieceKernel) AddRoute(r Route) error {
	if r.Source.IsValid() && !platformWrites(r, k.heldAddresses(), k.bare) {
		if k.holdsPiece(Route{Destination: r.Destination, Metric: r.Metric, Cover: true}) {
			k.t.Fatalf("cover piece still held when offering %v", r)
		}
		r.Scoped = k.scopes(r)
		k.skipped = append(k.skipped, r)
		return omitNonlocal
	}
	return k.coveringKernel.AddRoute(r)
}

func TestExitPieceLoss(t *testing.T) {
	families := []Family{FamilyIPv6}
	zero := Route{Destination: prefix("::/0"), Metric: defaultIPv6Metric}
	member := Route{Destination: prefix("2000::/3"), Metric: zero.Metric, Cover: true}
	inside := Route{Destination: prefix("3fff:c::/32"), Metric: zero.Metric, Cover: true}
	outside := Route{Destination: prefix("3fff:d::/32"), Metric: zero.Metric, Cover: true, Scoped: true}
	exact := Route{Destination: outside.Destination, Source: prefix("2001:db8:1::/48"), Metric: zero.Metric}
	longer := exact
	longer.Destination = prefix("3fff:d::/33")

	host := hostRoute{destination: member.Destination, index: 2}
	hosts := hostTable{mesh: 1, routes: []hostRoute{host}}
	if got, ok := hosts.holding(member); !ok || got != host.destination {
		t.Fatalf("host holding %v was (%v, %t)", member, got, ok)
	}
	if got := hosts.overlaid(member, coverOverlay); !slices.Equal(got, []netip.Prefix{inside.Destination}) {
		t.Fatalf("overlay inside %v was %v", member, got)
	}
	if got, ok := hosts.beneath(outside, coverOverlay); !ok || got != host.destination {
		t.Fatalf("outside piece beneath (%v, %t), want %v", got, ok, host.destination)
	}

	full := map[Route]bool{inside: true}
	for _, dst := range membersOf(zero.Destination) {
		if dst != member.Destination {
			full[Route{Destination: dst, Metric: zero.Metric, Cover: true}] = true
		}
	}
	for _, dst := range without(member.Destination, []netip.Prefix{inside.Destination}) {
		full[Route{Destination: dst, Metric: zero.Metric, Cover: true, Scoped: true}] = true
	}
	if !full[outside] {
		t.Fatalf("cut around %v did not produce %v", inside, outside)
	}

	for _, tc := range []struct {
		name     string
		offer    Route
		standing bool
	}{
		{"NoSource", Route{}, false},
		{"ExactScopedPieceFresh", exact, false},
		{"ExactScopedPieceStanding", exact, true},
		{"LongerPrefixFresh", longer, false},
		{"LongerPrefixStanding", longer, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := Runtime{Selection: &listingStepKernel{hosts: hosts}, Sessions: func() int { return 1 }}
			r, _, covering := coveredHarness(t, Table{}.WithMode(&ExitMode{}), rt, coverAddresses[0], coverAddresses[1])
			k := &lossPieceKernel{coveringKernel: covering}
			r.use(k)
			r.rules, r.look = nil, nil
			r.tun = k.heldAddresses()

			step := func(offer Route, standing bool) {
				t.Helper()
				desired := []Route{zero}
				var skipped []Route
				if offer.Source.IsValid() {
					if _, ok := hosts.holding(offer); ok || r.leavesOut(offer.Source, offer.Destination) || platformWrites(offer, r.tun, nil) {
						t.Fatalf("want a retained nonlocal source excluded by hostTable.holding, got %v", offer)
					}
					desired = append(desired, offer)
					offer.Scoped = true
					skipped = []Route{offer}
				}
				whole := coverDefaults(desired, families, nil)
				if !slices.Contains(whole, member) {
					t.Fatalf("missing whole %v before cutting %v", member, whole)
				}
				want := maps.Clone(full)
				pending := ""
				if offer.Destination == outside.Destination {
					delete(want, outside)
					pending = "a skipped source displaced a required route"
				}
				added, removed := len(want), 0
				if standing {
					added, removed = 0, len(full)-len(want)
				}

				a, d := k.counts()
				input := &routeInput{listed: true}
				done, err := r.applyRoutes(desired, families, input, nil)
				if err != nil || done != (pending == "") || input.pending != pending {
					t.Fatalf("applyRoutes returned (%t, %v) with %q, want (%t, nil) with %q", done, err, input.pending, pending == "", pending)
				}
				if !slices.Equal(k.skipped, skipped) {
					t.Fatalf("skipped offers %v, want %v", k.skipped, skipped)
				}
				if na, nd := k.counts(); na-a != added || nd-d != removed {
					t.Fatalf("wrote %d adds and %d deletes, want %d and %d", na-a, nd-d, added, removed)
				}
				installed := make(map[Route]bool)
				for route, held := range r.installed {
					route.Scoped = route.Scoped || k.scopes(route)
					installed[route] = held
				}
				if !maps.Equal(k.routes, want) || !maps.Equal(installed, want) || len(r.installed) != len(want) {
					t.Fatalf("kernel holds %v and reconciler records %v, want %v", k.routes, r.installed, want)
				}
				var members []netip.Prefix
				for route := range want {
					members = append(members, route.Destination)
				}
				slices.SortFunc(members, comparePrefixes)
				s := r.routePass
				if s.Desired != len(want)+len(skipped) || s.Installed != len(want) || s.Skipped != len(skipped) ||
					s.Added != added || s.Removed != removed || !slices.Equal(s.Members, members) {
					t.Fatalf("unexpected route counts for %d members, %d skipped, %d added and %d removed, got %+v", len(want), len(skipped), added, removed, s)
				}
			}
			if tc.standing {
				step(Route{}, false)
			}
			step(tc.offer, tc.standing)
		})
	}
}
