// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"
)

func TestExitPieceHalves(t *testing.T) {
	// The well-known NAT64 member has a /95 parent containing no other switch key.
	members := zeroFreeCover[false]
	key := members[len(members)-2]
	member := Route{Destination: key, Metric: defaultIPv6Metric, Cover: true}
	parts := halves(key)
	left, right := member, member
	left.Destination, right.Destination = parts[0], parts[1]
	source := Route{Destination: left.Destination, Source: prefix("2001:db8:1::/64"), Metric: member.Metric}
	parent := Route{Destination: netip.PrefixFrom(key.Addr(), key.Bits()-1).Masked(), Metric: member.Metric}
	ordinaryLeft, ordinaryRight := left, right
	ordinaryLeft.Cover, ordinaryRight.Cover = false, false

	hosts := hostTable{mesh: 1, routes: []hostRoute{{destination: left.Destination, index: 2}}}
	k := coveringKernel{hosts: hosts, families: []Family{FamilyIPv6}}
	plain := coveringKernel{families: k.families}

	t.Run("SwitchMemberBeforeCut", func(t *testing.T) {
		want := []Route{source, right}
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			cut := func(in []Route) ([]Route, []Hole) {
				if !slices.Equal(in, want) {
					t.Fatalf("cut received %v, want %v", in, want)
				}
				return in, nil
			}
			got, _ := cutAround([]Route{member, source}, rejectKeys, rejectKeys, nil, k.scopes, hosts, cut, displaced)
			return got
		}, want, []Route{left})
	})

	t.Run("SwitchMemberAfterSyntheticCut", func(t *testing.T) {
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			cut := func(in []Route) ([]Route, []Hole) {
				return append(in, member), []Hole{{Route: key}}
			}
			got, holes := cutAround([]Route{source}, rejectKeys, rejectKeys, nil, k.scopes, hosts, cut, displaced)
			if len(holes) != 1 || holes[0].Route != key {
				t.Fatalf("got holes %v, want one for %s", holes, key)
			}
			return got
		}, []Route{source, right}, []Route{left})
	})

	t.Run("RejectedKeyInsideOrdinaryRoute", func(t *testing.T) {
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			cut := func(in []Route) ([]Route, []Hole) { return in, nil }
			got, _ := cutAround([]Route{parent, source}, rejectKeys, rejectKeys, nil, k.scopes, hosts, cut, displaced)
			return got
		}, []Route{parent, source, ordinaryRight}, []Route{ordinaryLeft})
	})

	t.Run("SameDestinationDifferentScopes", func(t *testing.T) {
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			return halvesInside([]Route{parent, source, ordinaryRight}, rejectKeys, plain.scopes, hostTable{}, displaced)
		}, []Route{parent, source, ordinaryRight, ordinaryLeft}, nil)
	})

	t.Run("UnscopedHalfGivesWaySilently", func(t *testing.T) {
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			return splitAtKeys([]Route{member, source, ordinaryRight}, rejectKeys, plain.scopes, displaced)
		}, []Route{source, ordinaryRight, left}, nil)
	})

	t.Run("LongerDestinationLeavesBothHalves", func(t *testing.T) {
		longer := source
		longer.Destination = halves(left.Destination)[0]
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			return splitAtKeys([]Route{member, longer}, rejectKeys, k.scopes, displaced)
		}, []Route{longer, left, right}, nil)
	})

	t.Run("SyntheticNestedKeyReportsOnlyFinalHalf", func(t *testing.T) {
		keys := []netip.Prefix{key, left.Destination}
		inner := halves(left.Destination)
		first, second := left, left
		first.Destination, second.Destination = inner[0], inner[1]
		nested := source
		nested.Destination = first.Destination
		halvesPieceCheck(t, func(displaced func(Route)) []Route {
			return splitAtKeys([]Route{member, source, nested}, keys, k.scopes, displaced)
		}, []Route{source, nested, right, second}, []Route{first})
	})
}

func halvesPieceCheck(t *testing.T, run func(func(Route)) []Route, want, lost []Route) {
	t.Helper()
	var seen []Route
	got := run(func(piece Route) { seen = append(seen, piece) })
	if !slices.Equal(seen, lost) {
		t.Errorf("displaced %#v, want %#v", seen, lost)
	}
	if !slices.Equal(got, want) {
		t.Errorf("routes %#v, want %#v", got, want)
	}
	if got := run(nil); !slices.Equal(got, want) {
		t.Errorf("routes with nil observer %#v, want %#v", got, want)
	}
}
