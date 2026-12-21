// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"maps"
	"net/netip"
	"slices"
	"testing"
)

type ordinaryPieceKernel struct {
	*coveringKernel
	confirmed       Route
	offers, queries []Route
}

func (k *ordinaryPieceKernel) AddRoute(route Route) error {
	k.offers = append(k.offers, route)
	return k.coveringKernel.AddRoute(route)
}

func (k *ordinaryPieceKernel) holdsPiece(piece Route) bool {
	k.queries = append(k.queries, piece)
	h := k.confirmed
	return h.Scoped && h.Destination == piece.Destination && h.Unreachable == piece.Unreachable && k.has(h)
}

func ordinaryPieceScoped(route Route) Route {
	route.Scoped = true
	return route
}

// A piece that gave its key to a skipped source holds a change back only where the exit in force needs it.
func TestExitPieceOrdinary(t *testing.T) {
	uplink := &ExitMode{Fallback: FallbackUplink}
	for _, tc := range []struct {
		name         string
		mode         *ExitMode
		parent, host string
		waits        bool
	}{
		{"prefix of the mesh", uplink, "2001:db8:1::/63", "2001:db8:1::/48", false},
		{"prefix of the mesh with no exit asked for", nil, "2001:db8:1::/63", "2001:db8:1::/48", false},
		{"as wide as a default", uplink, "2000::/12", "2000::/3", true},
		{"as wide as a default with no exit asked for", nil, "2000::/12", "2000::/3", false},
	} {
		t.Run(tc.name, func(t *testing.T) { ordinaryPieceCheck(t, tc.mode, prefix(tc.parent), prefix(tc.host), tc.waits) })
	}
}

func ordinaryPieceCheck(t *testing.T, mode *ExitMode, whole, host netip.Prefix, waits bool) {
	parent := Route{Destination: whole, Metric: defaultIPv6Metric}
	inside, outside := parent, parent
	parts := halves(whole)
	inside.Destination, outside.Destination = parts[0], parts[1]
	local := prefix("2001:db8:1::1/64")
	hosts := hostTable{mesh: 1, routes: []hostRoute{{destination: host, index: 2}}}

	skip := outside
	skip.Source = prefix("2001:db8:1::2/128")
	longer, otherScope := skip, skip
	longer.Destination = halves(outside.Destination)[0]
	otherScope.Destination = inside.Destination
	owner := outside
	owner.Source = prefix("2001:db8:1::1/128")
	nearby := owner
	nearby.Destination = longer.Destination

	reason := ""
	if waits {
		reason = "a skipped source displaced a required route"
	}
	lost := []Route{outside}
	for _, tc := range []struct {
		name           string
		omit, standing Route
		removed        int
		unconfirmed    bool
		displaced      []Route
		pending        string
	}{
		{name: "SameScopedKey", omit: skip, displaced: lost, pending: reason},
		{name: "PieceWithdrawnBeforeSkip", omit: skip, standing: outside, removed: 1, displaced: lost, pending: reason},
		{name: "EquivalentStillOwned", omit: skip, standing: owner, displaced: lost},
		{name: "EquivalentUnconfirmed", omit: skip, standing: owner, unconfirmed: true, displaced: lost, pending: reason},
		{name: "OwnerAtLongerPrefix", omit: skip, standing: nearby, displaced: lost, pending: reason},
		{name: "LongerScopedPrefix", omit: longer},
		{name: "SameDestinationDifferentScope", omit: otherScope},
		{name: "DisplacedAtOtherKey", omit: longer, standing: owner, unconfirmed: true, displaced: lost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := Runtime{Overlay: prefixes(inside.Destination), Selection: &listingStepKernel{hosts: hosts}}
			r, _, fake := harness(t, Table{}.WithMode(mode), rt)
			k := &ordinaryPieceKernel{coveringKernel: onCovering(r, fake, local)}
			r.use(k)
			r.rules, r.look = nil, nil
			r.tun = k.heldAddresses()

			omitted := ordinaryPieceScoped(tc.omit)
			k.failAdd[omitted] = omitNonlocal
			desired := []Route{parent, tc.omit}
			wantPieces := []Route{tc.omit}
			offers := []Route{inside, omitted}
			held := map[Route]bool{inside: true}
			recorded := map[Route]bool{}
			if tc.standing.Destination.IsValid() {
				standing := ordinaryPieceScoped(tc.standing)
				k.routes[standing] = true
				if !tc.unconfirmed {
					k.confirmed = standing
				}
				if tc.removed == 0 {
					desired = append(desired, tc.standing)
					wantPieces = append(wantPieces, tc.standing)
					held[standing], recorded[standing] = true, true
				}
			}
			if len(tc.displaced) == 0 {
				wantPieces = append(wantPieces, outside)
				offers = append(offers, ordinaryPieceScoped(outside))
				held[ordinaryPieceScoped(outside)] = true
			}
			wantPieces = append(wantPieces, inside)

			input := &routeInput{listed: true, bare: []Family{FamilyIPv4}}
			done, err := r.applyRoutes(slices.Clone(desired), nil, input, nil)
			if err != nil || done != (tc.pending == "") || input.pending != tc.pending {
				t.Fatalf("applyRoutes returned (%t, %v) with %q, want (%t, nil) with %q", done, err, input.pending, tc.pending == "", tc.pending)
			}
			if !slices.Equal(r.wanted, desired) {
				t.Fatalf("wanted routes %v, want %v", r.wanted, desired)
			}
			var displaced []Route
			pieces, _ := cutHoles(r.wanted, k.scopes, nil, k.hosts, k.overlay, func(piece Route) {
				displaced = append(displaced, piece)
			})
			if !slices.Equal(pieces, wantPieces) || !slices.Equal(displaced, tc.displaced) {
				t.Fatalf("cut left %v and displaced %v, want %v and %v", pieces, displaced, wantPieces, tc.displaced)
			}
			var queries []Route
			if waits && tc.omit == skip {
				queries = lost
			}
			if !slices.Equal(k.queries, queries) {
				t.Fatalf("ownership queries %v, want %v", k.queries, queries)
			}

			for i, route := range k.offers {
				k.offers[i].Scoped = route.Scoped || k.scopes(route)
				if k.offers[i] != omitted {
					recorded[route] = true
				}
			}
			slices.SortFunc(offers, compareRoutes)
			slices.SortFunc(k.offers, compareRoutes)
			if !slices.Equal(k.offers, offers) || !maps.Equal(k.routes, held) {
				t.Fatalf("offers %v, held %v, want %v and %v", k.offers, k.routes, offers, held)
			}
			if !maps.Equal(r.installed, recorded) {
				t.Fatalf("installed %v, want %v", r.installed, recorded)
			}
			adds, dels := k.counts()
			s := r.routePass
			if adds != len(offers)-1 || dels != tc.removed || s.Added != adds || s.Removed != dels ||
				s.Desired != len(wantPieces) || s.Installed != len(held) || s.Skipped != 1 || len(s.Members) != 0 || len(s.Cover) != 0 {
				t.Fatalf("got %d adds and %d deletes, want %d and %d for %v, stats %+v", adds, dels, len(offers)-1, tc.removed, wantPieces, s)
			}
		})
	}
}
