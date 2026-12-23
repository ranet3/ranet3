// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestDeclineMatchesLearnedRouteModel(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		peer := new(netstack.Peer)
		values := []*netstack.Peer{peer, netstack.Local, netstack.Unreachable, netstack.Assigned}
		offset := hegel.Draw(ht, pbt.Spanning(0, 0xffff))
		v4 := netip.AddrFrom4([4]byte{192, 0, 2, byte(offset)})
		v6 := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(offset >> 8), 15: byte(offset)})
		for _, f := range []struct {
			address, sibling netip.Addr
			floor            int
			metric           uint32
		}{
			{v4, netip.AddrFrom4([4]byte{193}), 8, 0},
			{v6, netip.AddrFrom16([16]byte{0x20}), 16, 1024},
		} {
			at := func(bits int) netip.Prefix { return netip.PrefixFrom(f.address, bits).Masked() }
			route := func(p netip.Prefix) Route { return Route{Destination: p, Metric: f.metric} }
			root, half := at(0), at(1)
			split := at(hegel.Draw(ht, pbt.Spanning(2, f.floor-2)))
			parent, child := at(f.floor-1), at(f.floor)
			subnet := at(hegel.Draw(ht, pbt.Spanning(f.floor+1, f.address.BitLen()-1)))
			host := at(f.address.BitLen())
			value := values[hegel.Draw(ht, pbt.Spanning(0, len(values)-1))]
			snapshot := []sadr.Route[*netstack.Peer]{
				{Destination: root, Value: peer},
				{Destination: half, Value: peer},
				{Destination: split, Value: value},
				{Destination: parent, Value: peer},
				{Destination: child, Value: peer},
				{Destination: subnet, Value: value},
				{Destination: host, Value: peer},
			}
			defaults := []Route{route(root), route(half)}
			if value == peer {
				defaults = append(defaults, route(split))
			}
			if f.address.Is6() {
				zero := netip.PrefixFrom(netip.AddrFrom16([16]byte{}), hegel.Draw(ht, pbt.Spanning(f.floor, 126)))
				source := netip.PrefixFrom(v6, 64).Masked()
				snapshot = append(snapshot, sadr.Route[*netstack.Peer]{Destination: zero, Source: source, Value: peer})
				defaults = append(defaults, Route{Destination: zero, Source: source, Metric: f.metric})
			}

			// Only the two children together cover the parent. The first alone covers the subnet.
			children := prefixes(child, netip.PrefixFrom(f.sibling, f.floor))
			for n := len(children); n >= 0; n-- {
				keep := []Route{route(child), route(host)}
				if value == peer {
					keep = append(keep, route(subnet))
				} else if value == netstack.Unreachable || value == netstack.Local && n > 0 {
					keep = append(keep, Route{Destination: subnet, Metric: ^uint32(0), Unreachable: true})
				}
				all := slices.Concat(keep, defaults, []Route{route(parent)})
				if n == len(children) {
					keep = append(keep, route(parent))
				}
				declineModelCheck(ht, snapshot, children[:n], all, keep)
			}
		}
	})
}

func declineModelCheck(t testing.TB, snapshot []sadr.Route[*netstack.Peer], overlay []schema.Prefix, all, keep []Route) {
	t.Helper()
	r := Reconciler{rt: Runtime{Overlay: overlay, Sessions: func() int { return 1 }}, capture: true}
	protected := &ExitMode{Fallback: FallbackNone}
	uplink := &ExitMode{Fallback: FallbackUplink}
	for _, state := range []struct {
		name  string
		table Table
		want  []Route
	}{
		{"off", Table{}, all},
		{"none", Table{decline: true}, keep},
		{"auto/none", Table{mode: protected}, all},
		{"held/none", Table{mode: protected, decline: true}, keep},
		{"auto/uplink", Table{mode: uplink}, all},
		{"held/uplink", Table{mode: uplink, decline: true}, keep},
	} {
		r.table = state.table.Normalized()
		got := r.desired(snapshot, passNetwork{})
		if len(got) != len(state.want) {
			t.Logf("%s under overlay %v projected %d routes, want %d", state.name, overlay, len(got), len(state.want))
		}
		checkDeclineRoutes(t, got, state.want...)
	}
}
