// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"testing"
)

func TestExitEvidenceBareProof(t *testing.T) {
	dst4 := prefix("192.0.2.128/25")
	dst6 := prefix("3fff:c:1::/64")
	only4 := []Family{FamilyIPv4}
	only6 := []Family{FamilyIPv6}
	host := coverAddresses[:1]
	const unavailable = "bare family evidence is unavailable"

	for _, tc := range []struct {
		name      string
		dst       netip.Prefix
		bare      []Family
		held      []netip.Prefix
		requested []netip.Prefix
		pending   string
	}{
		{name: "no families", dst: dst4, pending: unavailable},
		{name: "IPv4 with only IPv4 bare", dst: dst4, bare: only4},
		{name: "IPv4 with only IPv6 bare", dst: dst4, bare: only6, pending: unavailable},
		{name: "IPv6 with only IPv6 bare", dst: dst6, bare: only6},
		{name: "IPv6 with only IPv4 bare", dst: dst6, bare: only4, pending: unavailable},
		{name: "held IPv4", dst: dst4, bare: only4, held: host, pending: "the tun holds an address in a family marked bare"},
		{name: "requested IPv4", dst: dst4, bare: only4, requested: host, pending: "a requested tun address is missing from a bare family"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := bareSkipHarness(t, Table{Addresses: prefixes(tc.requested...)}, tc.held...)
			var assignErr error
			if len(tc.requested) != 0 {
				assignErr = errors.New("assignment failed")
				k.failAssign[tc.requested[0]] = assignErr
			}
			in := bareSkipList(t, r, true, assignErr)
			// A real empty listing marks both families bare.
			in.bare = tc.bare
			route := Route{Destination: tc.dst, Metric: routeMetric(tc.dst, false)}
			if tc.pending == unavailable {
				// Only the fake can return omitBare for a family missing from the list.
				k.cover(r.rt.Overlay, nil, in.bare, hostTable{})
				key := route
				key.Scoped = k.scopes(route)
				k.failAdd[key] = omitBare
			}
			bareSkipPass(t, r, k, in, tc.pending == "", nil, route)
			if in.pending != tc.pending {
				t.Fatalf("skip of %v with bare %v, held %v, requested %v gave %q, want %q", tc.dst, in.bare, r.tun, r.addresses, in.pending, tc.pending)
			}
		})
	}
}
