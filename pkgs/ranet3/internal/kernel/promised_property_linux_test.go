// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// For each entry, Promised names the route a pass writes into the tun that
// counts as no default, in the mesh's table or in the sourced one, and no
// other. A prefix the mesh cannot carry and an IPv4 entry with a source, which
// a pass leaves out of both, may be named all the same.
func TestPromisedNamesWhatAPassWritesForEachEntry(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var overlay []schema.Prefix
		for _, prefix := range hegel.Draw(ht, hegel.Lists(anyNearPrefix()).MaxSize(2)) {
			if taken := append(slices.Clone(overlay), schema.PrefixFrom(prefix)); (egress.Border{Overlay: taken}).Validate() == nil {
				overlay = taken
			}
		}
		var sourced []schema.Prefix
		if key := (&Sourced{To: []schema.Prefix{schema.PrefixFrom(hegel.Draw(ht, nearPrefixes(true)))}}); key.validate(DefaultTable) == nil {
			sourced = key.To
		}
		r := newReconciler(Table{}.Normalized(), Runtime{Interface: "ranet0", Overlay: overlay}, nil, netstack.NewRouteTable(), newFakeKernel(t))
		r.capture = true
		destinations := func(routes []Route) []netip.Prefix {
			var out []netip.Prefix
			for _, route := range routes {
				if !route.Unreachable && !route.Throw && !schema.CapturesTheMachine(route.Destination, overlay) && !slices.Contains(out, route.Destination) {
					out = append(out, route.Destination)
				}
			}
			return out
		}
		for _, entry := range hegel.Draw(ht, mirrorEntries()) {
			routes := netstack.NewRouteTable()
			routes.Set(entry.source, entry.destination, entry.value)
			snapshot := routes.Snapshot()
			written := destinations(slices.AppendSeq(r.projected(snapshot, passNetwork{}, false),
				sourcedMirrors(sourced, r.projected(snapshot, passNetwork{}, true), overlay)))
			promised := destinations(Promised(snapshot, overlay, sourced))
			leftOut := classWhole(entry.destination) || entry.source.IsValid() && entry.destination.Addr().Is4()
			if !slices.Equal(promised, written) && !(leftOut && len(written) == 0) {
				ht.Fatalf("for %s from %s via %v under the overlay %v and the sourced destinations %v a pass writes %v and Promised names %v",
					entry.destination, entry.source, entry.value, overlay, sourced, written, promised)
			}
		}
	})
}
