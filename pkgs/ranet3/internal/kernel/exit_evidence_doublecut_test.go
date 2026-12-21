// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import "testing"

func TestExitEvidenceDoubleCut(t *testing.T) {
	parent := Route{Destination: prefix("64:ff9b::/95"), Metric: defaultIPv6Metric}
	at := Route{Destination: prefix("64:ff9b::/96"), Metric: defaultIPv6Metric}
	left := Route{Destination: prefix("64:ff9b::/97"), Metric: defaultIPv6Metric}
	right := Route{Destination: prefix("64:ff9b::8000:0/97"), Metric: defaultIPv6Metric}
	member, coverLeft, coverRight := at, left, right
	member.Cover, coverLeft.Cover, coverRight.Cover = true, true, true
	fromLeft, fromRight := left, right
	fromLeft.Source = prefix("2001:db8:1::/64")
	fromRight.Source = prefix("2001:db8:2::/64")

	hosts := hostTable{mesh: 1, routes: []hostRoute{
		{destination: left.Destination, index: 2},
		{destination: right.Destination, index: 2},
	}}
	k := coveringKernel{hosts: hosts, families: []Family{FamilyIPv6}}

	for _, tc := range []struct {
		name string
		run  func(func(Route)) []Route
		want []Route
		lost []Route
	}{
		{
			name: "BothScopedHalvesDisplaced",
			run: func(displaced func(Route)) []Route {
				return splitAtKeys([]Route{fromRight, member, fromLeft}, rejectKeys, k.scopes, displaced)
			},
			want: []Route{fromRight, fromLeft},
			lost: []Route{coverLeft, coverRight},
		},
		{
			name: "ScopedMemberHalvesBesideUnscopedRoutes",
			run: func(displaced func(Route)) []Route {
				scoped := func(r Route) bool { return r == coverLeft || r == coverRight }
				return splitAtKeys([]Route{right, member, left}, rejectKeys, scoped, displaced)
			},
			want: []Route{right, left, coverLeft, coverRight},
		},
		{
			name: "ScopedOrdinaryHalvesBesideUnscopedRoutes",
			run: func(displaced func(Route)) []Route {
				scoped := func(r Route) bool { return r == left || r == right }
				return halvesInside([]Route{parent, coverRight, coverLeft}, rejectKeys, scoped, hosts, displaced)
			},
			want: []Route{parent, coverRight, coverLeft, left, right},
		},
		{
			name: "EnclosingRouteGeneratesBothHalvesAgain",
			run: func(displaced func(Route)) []Route {
				whole := splitAtKeys([]Route{parent, at, fromLeft}, rejectKeys, k.scopes, displaced)
				return halvesInside(whole, rejectKeys, k.scopes, hosts, displaced)
			},
			want: []Route{parent, fromLeft, right},
			lost: []Route{left, left, right},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			halvesPieceCheck(t, tc.run, tc.want, tc.lost)
		})
	}
}
