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
		{"overlay dead tun then uplink", false, 200, []NextHop{{Device: tun, Dead: true}, {Device: "eth0"}}, "table 200 dev eth0", true},
		{"overlay dead uplink then tun", false, 200, []NextHop{{Device: "eth0", Dead: true}, {Device: tun}}, "table 200 dev ranet0", false},
		{"overlay live tun then uplink", false, 200, []NextHop{{Device: tun}, {Device: "eth0"}}, "table 200 dev eth0", true},
		{"no live underlay hop", true, uint32(schema.TableMain), []NextHop{{Device: tun, Dead: true}, {Device: "eth0", LinkDown: true}}, "table main dev ranet0", true},
		{"no live overlay hop", false, 200, []NextHop{{Device: tun, Dead: true}, {Device: "eth0", LinkDown: true}}, "table 200 dev ranet0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			text, taken := judgeLookup(test.underlay, BatchAnswer{Route: MatchedRoute{Table: test.table, NextHops: test.hops}}, tun)
			if text != test.text || taken != test.taken {
				t.Errorf("judged %q taken %v, want %q taken %v", text, taken, test.text, test.taken)
			}
		})
	}
}
