// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestExitEvidenceRequestHost(t *testing.T) {
	route := Route{Destination: prefix("3fff:c:1::/64"), Source: prefix("3fff:c:2::80/121")}
	skip := failedAdd{route, omitNonlocal}
	assignErr := errors.New("address assignment failed")

	for _, tc := range []struct {
		name    string
		request netip.Prefix
		pending string
	}{
		{"host outside source", prefix("3fff:c:2::7f/64"), ""},
		{"host inside source", prefix("3fff:c:2::81/64"), "a requested tun address is missing from the skipped source prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k, _ := keyHarness(t)
			r.addresses = []netip.Prefix{tc.request}
			k.failAssign[tc.request] = assignErr
			in := nonlocalSkipList(t, r, true, assignErr)
			if len(r.assigned) != 0 || k.addrs[tc.request] || slices.ContainsFunc(r.tun, route.Source.Overlaps) {
				t.Fatalf("failed assignment of %v left assigned %v, held %v, want no overlap with %v", tc.request, r.assigned, r.tun, route.Source)
			}
			if got := nonlocalSkipCheck(t, r, k, in, tc.pending == "", skip); got != tc.pending {
				t.Fatalf("failed assignment of %v gave pending %q, want %q", tc.request, got, tc.pending)
			}
			if tc.pending == "" {
				return
			}

			delete(k.failAssign, tc.request)
			nonlocalSkipList(t, r, true, nil)
			if !slices.Equal(r.assigned, []netip.Prefix{tc.request}) || !k.addrs[tc.request] {
				t.Fatalf("retry assigned %v, held %v, want %v assigned and held", r.assigned, k.addrs, tc.request)
			}

			in = nonlocalSkipList(t, r, true, nil)
			if len(r.assigned) != 0 || !slices.Contains(r.tun, tc.request) || !slices.Contains(r.addresses, tc.request) {
				t.Fatalf("want %v listed and still requested without reassignment, tun %v, requested %v, assigned %v", tc.request, r.tun, r.addresses, r.assigned)
			}
			delete(k.addrs, tc.request)
			const listed = "a listed tun address falls inside the skipped source prefix"
			if got := nonlocalSkipCheck(t, r, k, in, false, skip); got != listed {
				t.Fatalf("lookup missed listed address %v, got pending %q, want %q", tc.request, got, listed)
			}
		})
	}
}
