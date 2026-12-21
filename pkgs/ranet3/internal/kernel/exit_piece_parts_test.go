// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func partsPieceAt(parent Route, destination netip.Prefix) Route {
	parent.Destination = destination
	return parent
}

func partsPieceCheck(t *testing.T, want []Route, cut func(func(Route))) {
	t.Helper()
	var got []Route
	cut(func(r Route) { got = append(got, r) })
	if !slices.Equal(got, want) {
		t.Fatalf("displaced %#v, want %#v", got, want)
	}
	cut(nil)
}

func TestExitPieceParts(t *testing.T) {
	wide := Route{Destination: prefix("2001:db8::/124"), Metric: 11, Cover: true}
	narrow := Route{Destination: prefix("2001:db8::/125"), Metric: 12}
	far := prefix("2001:db8::8/125")
	outside := prefix("2001:db8::4/126")
	inside := prefix("2001:db8::/126")
	left := prefix("2001:db8::/127")
	right := prefix("2001:db8::2/127")
	firstHost := prefix("2001:db8::/128")
	host := prefix("2001:db8::2/128")
	firstEndpoint := addr("2001:db8::1")
	endpoint := addr("2001:db8::3")
	source := prefix("2001:db8:1::/64")
	atOutside := Route{Destination: outside, Source: source, Metric: 13}
	atHost := Route{Destination: host, Source: source, Metric: 14}
	whole := Route{Destination: inside, Metric: 15}
	half := Route{Destination: right, Metric: 16, Cover: true}
	plain := Route{Destination: host, Metric: 17}
	atInside := partsPieceAt(atOutside, inside)

	k := &coveringKernel{
		hosts:    hostTable{mesh: 1, routes: []hostRoute{{destination: prefix("2001:db8::/64"), index: 2}}},
		overlay:  prefixes(inside),
		families: []Family{FamilyIPv6},
	}
	// Synthetic scope lets a host inside the overlay acquire scope after the endpoint cut.
	partsPieceHostScope := func(r Route) bool { return r.Destination == host || k.scopes(r) }

	for _, tc := range []struct {
		name              string
		desired           []Route
		scoped            func(Route) bool
		endpoints         []netip.Addr
		displaced, routes []Route
		holes             []Hole
	}{
		{
			name:      "OverlayLongerParentWins",
			desired:   []Route{wide, narrow},
			scoped:    k.scopes,
			displaced: []Route{partsPieceAt(wide, outside)},
			routes:    []Route{partsPieceAt(narrow, outside), partsPieceAt(narrow, inside), partsPieceAt(wide, far)},
		},
		{
			name:    "OverlayHolderInOtherScope",
			desired: []Route{narrow, atInside},
			scoped:  k.scopes,
			routes:  []Route{atInside, partsPieceAt(narrow, outside), partsPieceAt(narrow, inside)},
		},
		{
			name:      "UncutHoldersWinBothCuts",
			desired:   []Route{wide, narrow, atHost, atOutside},
			scoped:    partsPieceHostScope,
			endpoints: []netip.Addr{endpoint},
			displaced: []Route{partsPieceAt(narrow, outside), partsPieceAt(wide, outside), partsPieceAt(narrow, host)},
			routes:    []Route{atHost, atOutside, partsPieceAt(wide, far), partsPieceAt(narrow, left)},
			holes:     []Hole{{Route: narrow.Destination, Endpoints: []netip.Addr{endpoint}, Pieces: []netip.Prefix{left}}},
		},
		{
			name:      "EndpointLongerParentWins",
			desired:   []Route{half, whole},
			scoped:    partsPieceHostScope,
			endpoints: []netip.Addr{firstEndpoint, endpoint},
			displaced: []Route{partsPieceAt(whole, host)},
			routes:    []Route{partsPieceAt(half, host), partsPieceAt(whole, firstHost)},
			holes: []Hole{
				{Route: inside, Endpoints: []netip.Addr{firstEndpoint, endpoint}, Pieces: []netip.Prefix{firstHost}},
				{Route: right, Endpoints: []netip.Addr{endpoint}, Pieces: []netip.Prefix{host}},
			},
		},
		{
			name:      "EndpointScopedHolderWins",
			desired:   []Route{half, atHost},
			scoped:    partsPieceHostScope,
			endpoints: []netip.Addr{endpoint},
			displaced: []Route{partsPieceAt(half, host)},
			routes:    []Route{atHost},
			holes:     []Hole{{Route: right, Endpoints: []netip.Addr{endpoint}}},
		},
		{
			name:      "EndpointHolderInOtherScope",
			desired:   []Route{half, atHost},
			scoped:    k.scopes,
			endpoints: []netip.Addr{endpoint},
			routes:    []Route{atHost, partsPieceAt(half, host)},
			holes:     []Hole{{Route: right, Endpoints: []netip.Addr{endpoint}, Pieces: []netip.Prefix{host}}},
		},
		{
			name:      "EndpointUnscopedLossIsSilent",
			desired:   []Route{half, plain},
			scoped:    k.scopes,
			endpoints: []netip.Addr{endpoint},
			routes:    []Route{plain},
			holes:     []Hole{{Route: right, Endpoints: []netip.Addr{endpoint}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			partsPieceCheck(t, tc.displaced, func(observe func(Route)) {
				routes, holes := cutHoles(slices.Clone(tc.desired), tc.scoped, slices.Clone(tc.endpoints), k.hosts, k.overlay, observe)
				if !slices.Equal(routes, tc.routes) {
					t.Fatalf("cutHoles with observer %t returned routes %#v, want %#v", observe != nil, routes, tc.routes)
				}
				if !reflect.DeepEqual(holes, tc.holes) {
					t.Fatalf("cutHoles with observer %t returned holes %v, want %v", observe != nil, holes, tc.holes)
				}
			})
		})
	}

	t.Run("SplitPartsKeepsOriginAndOtherScope", func(t *testing.T) {
		parent := part{
			route: Route{Destination: inside, Source: prefix("2001:db8:2::/64"), Metric: 18, Scoped: true, Unreachable: true},
			of:    wide.Destination, around: []netip.Addr{endpoint},
		}
		other := part{route: Route{Destination: left, Metric: 19}, of: left}
		holder := part{route: atHost, of: host}
		kept := part{route: partsPieceAt(parent.route, left), of: wide.Destination, around: []netip.Addr{endpoint}}
		// Synthetic scope puts both host routes at one key and the two left routes at separate keys.
		partsPieceScope := func(r Route) bool { return r.Scoped || r.Destination == host }
		partsPieceSplit := func(p part) ([]netip.Prefix, bool) {
			return []netip.Prefix{left, host}, len(p.around) != 0
		}
		partsPieceCheck(t, []Route{partsPieceAt(parent.route, host)}, func(observe func(Route)) {
			input := parent
			input.around = slices.Clone(parent.around)
			got := splitParts([]part{input, other, holder}, partsPieceScope, partsPieceSplit, observe)
			if want := []part{other, holder, kept}; !reflect.DeepEqual(got, want) {
				t.Fatalf("splitParts with observer %t returned %#v, want %#v", observe != nil, got, want)
			}
		})
	})
}
