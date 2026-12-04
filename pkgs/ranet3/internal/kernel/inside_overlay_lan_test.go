// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestOwnOverlayLANFollowsConnectedMainAndItsWithdrawal(t *testing.T) {
	overlay := prefix("192.0.2.0/24")
	lan := prefix("192.0.2.128/25")
	connected := true
	r, table, look := lookingHarness(t, Table{}, Runtime{
		Overlay: prefixes(overlay),
		Network: func() NetworkState {
			return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: "lan0", Prefixes: []netip.Prefix{prefix("192.0.2.130/25")}}}}}
		},
	})
	look.answer = func(read RouteRead) BatchAnswer {
		if read.Mark != schema.UnderlayMark || !lan.Contains(read.Destination) {
			t.Errorf("the main lookup was %v", read)
		}
		match := MatchedRoute{Prefix: prefix("0.0.0.0/0"), Table: uint32(schema.TableMain), Type: "unicast", NextHops: []NextHop{{Device: "uplink0"}}}
		if connected {
			match.Prefix = lan
			match.NextHops[0].Device = "lan0"
		}
		return BatchAnswer{Route: match}
	}
	table.Set(netip.Prefix{}, overlay, &netstack.Peer{ID: "example/peer"})
	table.Set(netip.Prefix{}, lan, netstack.Local)
	read := r.readNetwork()
	want := []Route{{Destination: overlay}, {Destination: overlay, Metric: holdMetric, Unreachable: true}, {Destination: lan, Metric: holdMetric, Throw: true}}
	for _, state := range []struct {
		name      string
		connected bool
		own       Route
	}{
		{"connected", true, Route{Destination: lan, Metric: holdMetric, Throw: true}},
		{"withdrawn", false, Route{Destination: lan, Metric: holdMetric, Unreachable: true}},
	} {
		t.Run(state.name, func(t *testing.T) {
			connected = state.connected
			want[2] = state.own
			got := r.desired(table.Snapshot(), read)
			slices.SortFunc(got, compareRoutes)
			slices.SortFunc(want, compareRoutes)
			if !slices.Equal(got, want) {
				t.Errorf("the computed routes are %v, want %v", got, want)
			}
		})
	}
}
