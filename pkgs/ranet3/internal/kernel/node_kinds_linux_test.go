// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/goldentest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// The rules and the routes a pass leaves on each kind of node, but for an exit that takes a path itself, are those of the golden file
func TestNodeKindsKeepTheirRulesAndRoutes(t *testing.T) {
	defaults := []netip.Prefix{prefix("0.0.0.0/0"), prefix("::/0")}
	uplink, none := &ExitMode{Fallback: FallbackUplink}, &ExitMode{Fallback: FallbackNone}
	forward := &ExitMode{Fallback: FallbackUplink, Forward: []string{"br-*"}}
	forwardNone := &ExitMode{Fallback: FallbackNone, Forward: []string{"br-*"}}
	auto := func(mode *ExitMode) func(Table) Table {
		return func(tbl Table) Table { return tbl.WithMode(mode) }
	}
	path := func(mode *ExitMode) func(Table) Table {
		return func(tbl Table) Table { return tbl.WithExit(mode, steeredSource, []netip.Addr{exitSID}, false, 0) }
	}
	held := func(mode *ExitMode) func(Table) Table {
		return func(tbl Table) Table { return tbl.WithExit(mode, netip.Addr{}, nil, true, 0) }
	}
	var out strings.Builder
	for _, kind := range []struct {
		name      string
		announced []netip.Prefix
		segment   bool
		choose    func(Table) Table
	}{
		{name: "no exit"},
		{name: "auto beside the uplink", choose: auto(uplink)},
		{name: "auto beside the uplink, forwarding", choose: auto(forward)},
		{name: "auto under none", choose: auto(none)},
		{name: "auto under none, forwarding", choose: auto(forwardNone)},
		{name: "a path beside the uplink", choose: path(uplink)},
		{name: "a path beside the uplink, forwarding", choose: path(forward)},
		{name: "a path under none", choose: path(none)},
		{name: "a path under none, forwarding", choose: path(forwardNone)},
		{name: "held beside the uplink", choose: held(uplink)},
		{name: "held under none", choose: held(none)},
		{name: "exit clear", choose: func(tbl Table) Table { return tbl.WithExit(nil, netip.Addr{}, nil, false, 0) }},
		{name: "an exit by its announced defaults", announced: defaults},
		{name: "an exit by its egress segment", segment: true},
	} {
		tbl := Table{Addresses: leadAddresses}
		if kind.choose != nil {
			tbl = kind.choose(tbl)
		}
		r, table, fake := harness(t, tbl, Runtime{
			Overlay: exitPassOverlay, Announced: kind.announced, EgressSegment: kind.segment,
			Network: (&hostNetwork{state: exitPassHost("br-1")}).read, Sessions: func() int { return 1 },
		})
		for _, own := range []netip.Prefix{prefix("192.0.2.7/32"), prefix("198.51.100.0/24"), prefix("3fff::7/128"), prefix("2001:db8:a::/64")} {
			table.Set(netip.Prefix{}, own, netstack.Local)
		}
		for _, theirs := range slices.Concat(defaults, []netip.Prefix{prefix("203.0.113.0/24"), prefix("2001:db8:b::/48"), netip.PrefixFrom(exitSID, 128)}) {
			table.Set(netip.Prefix{}, theirs, learned)
		}
		for range 2 {
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatalf("%s: %v", kind.name, err)
			}
		}
		fmt.Fprintf(&out, "%s\n", kind.name)
		for _, rule := range slices.SortedFunc(maps.Keys(fake.heldRules()), func(a, b Rule) int {
			return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.String(), b.String()))
		}) {
			fmt.Fprintf(&out, "  rule %s\n", rule)
		}
		for _, route := range fake.snapshot() {
			fmt.Fprintf(&out, "  route %s\n", route)
		}
	}
	goldentest.Check(t, "./internal/kernel", "testdata/node-kinds.golden", []byte(out.String()))
}
