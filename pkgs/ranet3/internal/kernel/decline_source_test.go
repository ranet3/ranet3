// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"maps"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
)

func TestDeclineSource(t *testing.T) {
	type entry = sadr.Route[*netstack.Peer]
	type projection struct {
		routes           []Route
		pickable         []netip.Addr
		leftOut, strayed bool
	}

	owned := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 5: 1, 15: 1}), 128)
	other := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 5: 2, 15: 1}), 128)
	tun := []netip.Prefix{owned, other}
	source := netip.PrefixFrom(owned.Addr(), 64).Masked()
	unowned := netip.PrefixFrom(other.Addr(), 64).Masked()
	root, partial := prefix("::/0"), prefix("::/3")
	split := netip.PrefixFrom(owned.Addr(), 3).Masked()
	subnet := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 5: 3}), 64)

	peer := new(netstack.Peer)
	plainSplit := entry{Destination: split, Value: peer}
	wildSplit := entry{Destination: split, Source: root, Value: peer}
	plainSubnet := entry{Destination: subnet, Value: peer}
	wildSubnet := entry{Destination: subnet, Source: root, Value: netstack.Unreachable}
	specific := entry{Destination: subnet, Source: source, Value: peer}
	learned := entry{Destination: root, Source: source, Value: peer}
	foreign := entry{Destination: root, Source: unowned, Value: peer}
	excluded := entry{Destination: root, Source: partial, Value: peer}
	sourced := []entry{learned, excluded, plainSplit, wildSplit, specific}

	hold := Route{Destination: subnet, Metric: holdMetric, Unreachable: true}
	aliases := projection{routes: []Route{{Destination: split, Metric: defaultIPv6Metric}, hold}}
	retained := projection{routes: []Route{hold}}
	keyed := Route{Destination: root, Source: source, Metric: defaultIPv6Metric}
	onlyKeyed := projection{routes: []Route{keyed}}
	preferred := projection{
		routes: []Route{keyed, {
			Destination: root, Source: prefix("::/128"), Metric: defaultIPv6Metric, Prefsrc: owned.Addr(),
		}},
		pickable: []netip.Addr{owned.Addr()},
	}
	leftOut := projection{leftOut: true}
	unmatched := projection{routes: []Route{{Destination: root, Source: unowned, Metric: defaultIPv6Metric}}}

	declineSourceCheck := func(t *testing.T, r *Reconciler, phase string, snapshot []entry, decline bool, want projection) {
		t.Helper()
		r.table.decline = decline
		var warnings map[Route]bool
		if want.leftOut {
			warnings = map[Route]bool{{Destination: root, Source: partial}: true}
		}
		declineSourceState := func(pass string) {
			t.Helper()
			if !slices.Equal(r.pickable, want.pickable) || r.defaultLeftOut != want.leftOut || r.defaultStrayed != want.strayed {
				t.Errorf("%s %s got pickable %v, left out %t, strayed %t, want %v, %t, %t",
					phase, pass, r.pickable, r.defaultLeftOut, r.defaultStrayed, want.pickable, want.leftOut, want.strayed)
			}
			if !maps.Equal(r.warned.last, warnings) || len(r.warned.seen) != 0 {
				t.Errorf("%s %s got warnings %v, pending %v, want %v and none pending", phase, pass, r.warned.last, r.warned.seen, warnings)
			}
		}
		t.Log(phase, "ordinary")
		checkDeclineRoutes(t, r.projected(snapshot, passNetwork{}, false), want.routes...)
		declineSourceState("ordinary")
		t.Log(phase, "sourced")
		checkDeclineRoutes(t, r.projected(sourced, passNetwork{}, true),
			Route{Destination: subnet, Source: source, Metric: defaultIPv6Metric})
		declineSourceState("sourced")
	}

	for _, tc := range []struct {
		name                string
		snapshot            []entry
		tun, assigned       []netip.Prefix
		withoutSourcer      bool
		off, auto, declined projection
	}{
		{
			name: "plainFirst", tun: tun,
			snapshot: []entry{plainSplit, plainSubnet, wildSplit, wildSubnet, specific},
			off:      aliases, auto: aliases, declined: retained,
		},
		{
			name: "wildcardFirst", tun: tun,
			snapshot: []entry{wildSplit, wildSubnet, plainSplit, plainSubnet, specific},
			off:      aliases, auto: aliases, declined: retained,
		},
		{
			name: "preferred", tun: tun, snapshot: []entry{learned},
			off: onlyKeyed, auto: preferred,
		},
		{
			name: "leftOut", tun: tun, snapshot: []entry{excluded},
			off: leftOut, auto: leftOut,
		},
		{
			name: "strayed", tun: tun, withoutSourcer: true, snapshot: []entry{learned},
			off:  projection{routes: []Route{keyed}, strayed: true},
			auto: projection{routes: []Route{{Destination: root, Metric: defaultIPv6Metric}}, strayed: true},
		},
		{
			name: "unowned", tun: tun, snapshot: []entry{foreign},
			off: unmatched, auto: unmatched,
		},
		{
			name: "unownedWithoutSourcer", tun: tun, withoutSourcer: true, snapshot: []entry{foreign},
			off: unmatched, auto: unmatched,
		},
		{
			name: "unlisted", tun: []netip.Prefix{other}, snapshot: []entry{learned},
			off: onlyKeyed, auto: onlyKeyed,
		},
		{
			name: "newlyAssigned", tun: tun, assigned: []netip.Prefix{owned}, snapshot: []entry{learned},
			off: onlyKeyed, auto: onlyKeyed,
		},
	} {
		for _, mode := range []struct {
			name string
			exit *ExitMode
			want projection
		}{
			{"off-none-off", nil, tc.off},
			{"auto-held-auto/none", &ExitMode{Fallback: FallbackNone}, tc.auto},
			{"auto-held-auto/uplink", &ExitMode{Fallback: FallbackUplink}, tc.auto},
		} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				r := &Reconciler{
					table:     Table{Addresses: prefixes(owned), mode: mode.exit},
					rt:        Runtime{Sessions: func() int { return 1 }},
					capture:   true,
					addresses: []netip.Prefix{owned},
					assigned:  slices.Clone(tc.assigned),
					tun:       slices.Clone(tc.tun),
				}
				if !tc.withoutSourcer {
					k := &sourcingKernel{fakeKernel: newFakeKernel(t)}
					r.rules, r.sourcer = k, k
				}
				declineSourceCheck(t, r, "initial", tc.snapshot, false, mode.want)
				declineSourceCheck(t, r, "declined", tc.snapshot, true, tc.declined)
				declineSourceCheck(t, r, "restored", tc.snapshot, false, mode.want)
				declineSourceCheck(t, r, "empty", nil, false, projection{})
			})
		}
	}
}
