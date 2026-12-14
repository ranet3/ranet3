// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestLookupAnswersAreJudgedByEveryLiveHop(t *testing.T) {
	const tun = "ranet0"
	for _, test := range []struct {
		name     string
		underlay bool
		table    uint32
		hops     []NextHop
		text     string
		taken    bool
	}{
		{"dead uplink then tun", true, uint32(schema.TableMain), []NextHop{{Device: "eth0", Dead: true}, {Device: tun}}, "table main dev ranet0", true},
		{"down uplink then tun", true, uint32(schema.TableMain), []NextHop{{Device: "eth0", LinkDown: true}, {Device: tun}}, "table main dev ranet0", true},
		{"live uplink then tun", true, uint32(schema.TableMain), []NextHop{{Device: "eth0"}, {Device: tun}}, "table main dev ranet0", true},
		{"dead tun then uplink", true, uint32(schema.TableMain), []NextHop{{Device: tun, Dead: true}, {Device: "eth0"}}, "table main dev eth0", false},
		{"local dead uplink then tun", true, uint32(schema.TableLocal), []NextHop{{Device: "eth0", Dead: true}, {Device: tun}}, "table local dev ranet0", false},
		{"overlay dead tun then uplink", false, 200, []NextHop{{Device: tun, Dead: true}, {Device: "eth0"}}, "192.0.2.0/24 dev eth0 table 200", true},
		{"overlay dead uplink then tun", false, 200, []NextHop{{Device: "eth0", Dead: true}, {Device: tun}}, "192.0.2.0/24 dev ranet0 table 200", false},
		{"overlay live tun then uplink", false, 200, []NextHop{{Device: tun}, {Device: "eth0"}}, "192.0.2.0/24 dev eth0 table 200", true},
		{"no live underlay hop", true, uint32(schema.TableMain), []NextHop{{Device: tun, Dead: true}, {Device: "eth0", LinkDown: true}}, "table main dev ranet0", true},
		{"no live overlay hop", false, 200, []NextHop{{Device: tun, Dead: true}, {Device: "eth0", LinkDown: true}}, "192.0.2.0/24 dev ranet0 table 200", false},
		{"no overlay hop at all", false, 200, nil, "192.0.2.0/24 table 200", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			route := MatchedRoute{Prefix: prefix("192.0.2.0/24"), Table: test.table, Type: "unicast", NextHops: test.hops}
			text, taken := judgeLookup(test.underlay, BatchAnswer{Route: route}, tun)
			if text != test.text || taken != test.taken {
				t.Errorf("judged %q taken %v, want %q taken %v", text, taken, test.text, test.taken)
			}
		})
	}
}
