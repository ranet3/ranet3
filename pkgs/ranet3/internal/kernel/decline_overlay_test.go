// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestDeclineOverlay(t *testing.T) {
	root := netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0)
	overlay := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 0}), 24)
	link := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), 26)
	site := link.Masked()
	probe := netip.AddrFrom4([4]byte{192, 0, 2, 62})
	occupied := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 64}), 26)
	assigned := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 128}), 26)
	empty := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, 0}), 25)
	retracted := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, 128}), 25)
	outside := netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, 0}), 24)

	rt := Runtime{Overlay: prefixes(overlay, empty, retracted), Sessions: func() int { return 1 }}
	network := passNetwork{
		network: NetworkState{IPv4: NetworkFamily{
			Addresses: []netip.Addr{link.Addr()},
			Links:     []Link{{Name: "lan0", Prefixes: []netip.Prefix{link}}},
		}},
		carved: []netip.Prefix{site, occupied, assigned, empty},
	}
	peer := new(netstack.Peer)
	snapshot := []sadr.Route[*netstack.Peer]{
		{Destination: root, Value: peer},
		{Destination: site, Value: netstack.Local},
		{Destination: outside, Value: netstack.Local},
		{Destination: occupied, Value: peer},
		{Destination: assigned, Value: netstack.Assigned},
		{Destination: retracted, Value: netstack.Unreachable},
	}

	hold := Route{Destination: overlay, Metric: holdMetric, Unreachable: true}
	retraction := Route{Destination: retracted, Metric: holdMetric, Unreachable: true}
	specific := Route{Destination: occupied}
	siteHold := Route{Destination: site, Metric: holdMetric, Unreachable: true}
	siteThrow := Route{Destination: site, Metric: holdMetric, Throw: true}
	outsideThrow := Route{Destination: outside, Metric: holdMetric, Throw: true}
	emptyThrow := Route{Destination: empty, Metric: holdMetric, Throw: true}
	assignedThrow := Route{Destination: assigned, Metric: holdMetric, Throw: true}
	for _, test := range []struct {
		name       string
		mainDevice string
		keyer      holdKeyer
		want       []Route
	}{
		{"rules/connected", "lan0", nil, []Route{hold, retraction, specific, siteThrow, outsideThrow, emptyThrow, assignedThrow}},
		{"rules/unconfirmed", "lan1", nil, []Route{hold, retraction, specific, siteHold, outsideThrow, emptyThrow, assignedThrow}},
		{"keyer", "", &rejectingKernel{}, []Route{hold, retraction, specific, siteHold}},
		{"neither", "", nil, []Route{retraction, specific, siteHold}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, look := lookingHarness(t, Table{}, rt)
			r.capture = true
			r.keyer = test.keyer
			var asked [][]RouteRead
			if test.mainDevice == "" {
				r.rules = nil
			} else {
				look.answer = func(RouteRead) BatchAnswer {
					return unicastAnswer(uint32(schema.TableMain), site, test.mainDevice)
				}
				asked = [][]RouteRead{{{Destination: probe, Mark: schema.UnderlayMark}}}
			}

			learned := append(test.want, Route{Destination: root})
			none := &ExitMode{Fallback: FallbackNone}
			uplink := &ExitMode{Fallback: FallbackUplink}
			for _, state := range []struct {
				name  string
				table Table
				want  []Route
			}{
				{"off", Table{}, learned},
				{"none", Table{decline: true}, test.want},
				{"offAgain", Table{}, learned},
				{"autoNone", Table{mode: none}, learned},
				{"heldNone", Table{mode: none, decline: true}, test.want},
				{"autoNoneAgain", Table{mode: none}, learned},
				{"autoUplink", Table{mode: uplink}, learned},
				{"heldUplink", Table{mode: uplink, decline: true}, test.want},
				{"autoUplinkAgain", Table{mode: uplink}, learned},
			} {
				t.Run(state.name, func(t *testing.T) {
					r.table = state.table.Normalized()
					look.asked = nil
					input := slices.Clone(snapshot)
					got := r.desired(input, network)
					if !slices.Equal(input, snapshot) {
						t.Error("projection changed the input snapshot")
					}
					if !reflect.DeepEqual(look.asked, asked) {
						t.Errorf("lookups = %v, want %v", look.asked, asked)
					}
					checkDeclineRoutes(t, got, state.want...)
				})
			}
		})
	}
}
