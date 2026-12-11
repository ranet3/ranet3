// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package sadr

import (
	"net/netip"
	"testing"
	"unsafe"
)

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr     { return netip.MustParseAddr(s) }

func TestTableLPMAndSADRSelection(t *testing.T) {
	var table Table[string]
	table.Set(netip.Prefix{}, prefix("2001:db8::/32"), "broad")
	table.Set(prefix("2001:db8:1::/48"), prefix("2001:db8::/32"), "source-specific")
	table.Set(netip.Prefix{}, prefix("2001:db8::/48"), "narrow")

	if got, ok := table.Lookup(addr("2001:db8:1::1"), addr("2001:db8::1")); !ok || got != "narrow" {
		t.Fatalf("got %q, %v; want narrow, true", got, ok)
	}
	if got, ok := table.Lookup(addr("2001:db8:1::1"), addr("2001:db8:2::1")); !ok || got != "source-specific" {
		t.Fatalf("got %q, %v; want source-specific, true", got, ok)
	}
	if got, ok := table.Lookup(addr("2001:db8:3::1"), addr("2001:db8:2::1")); !ok || got != "broad" {
		t.Fatalf("got %q, %v; want broad, true", got, ok)
	}
}

func TestTableRemoveFunc(t *testing.T) {
	var table Table[string]
	table.Set(netip.Prefix{}, prefix("10.0.0.0/8"), "remove")
	table.Set(prefix("192.0.2.0/24"), prefix("10.1.0.0/16"), "remove")
	table.Set(netip.Prefix{}, prefix("10.2.0.0/16"), "keep")

	table.RemoveFunc(func(held string) bool { return held == "remove" })
	if _, ok := table.Lookup(addr("192.0.2.1"), addr("10.1.0.1")); ok {
		t.Fatal("removed value still resolves")
	}
	if got, ok := table.Lookup(addr("192.0.2.1"), addr("10.2.0.1")); !ok || got != "keep" {
		t.Fatalf("got %q, %v; want keep, true", got, ok)
	}
}

func TestTableRemoveFuncCallsPredicateOnce(t *testing.T) {
	var table Table[string]
	table.Set(prefix("192.0.2.0/24"), prefix("10.1.0.0/16"), "specific")
	table.Set(netip.Prefix{}, prefix("10.2.0.0/16"), "any")

	calls := make(map[string]int)
	table.RemoveFunc(func(value string) bool {
		calls[value]++
		return calls[value] == 1
	})

	if _, ok := table.Lookup(addr("192.0.2.1"), addr("10.1.0.1")); ok {
		t.Error("source-specific route still resolves")
	}
	if _, ok := table.Lookup(addr("192.0.2.1"), addr("10.2.0.1")); ok {
		t.Error("route without a source still resolves")
	}
	for route := range table.All() {
		t.Errorf("route still present: %+v", route)
	}
	for _, value := range []string{"specific", "any"} {
		if calls[value] != 1 {
			t.Errorf("predicate called %d times for %q, want once", calls[value], value)
		}
	}
}

func TestTableIPv4AndIPv6(t *testing.T) {
	var table Table[int]
	table.Set(netip.Prefix{}, prefix("192.0.2.0/24"), 4)
	table.Set(netip.Prefix{}, prefix("2001:db8::/32"), 6)

	if got, ok := table.Lookup(addr("198.51.100.1"), addr("192.0.2.1")); !ok || got != 4 {
		t.Fatalf("IPv4 lookup got %d, %v; want 4, true", got, ok)
	}
	if got, ok := table.Lookup(addr("2001:db8::2"), addr("2001:db8::1")); !ok || got != 6 {
		t.Fatalf("IPv6 lookup got %d, %v; want 6, true", got, ok)
	}
	if _, ok := table.Lookup(addr("198.51.100.1"), addr("2001:db9::1")); ok {
		t.Fatal("unexpected cross-family route")
	}
}

// A zoned address is inside no prefix, as Prefix.Contains has it, so a zoned
// source matches only the match-all entry. The scan of a destination's sources
// reads it that way. The index of one holding four sources of a length dropped
// the zone and answered with the source the address falls in without it, so
// the answer turned on how many sources the destination happened to hold.
func TestZonedSourceMatchesNoSourcePrefix(t *testing.T) {
	zoned := addr("1000::%eth0")
	for _, sources := range []int{3, 4} {
		var table Table[int]
		for i := range sources {
			table.Set(netip.PrefixFrom(netip.AddrFrom16([16]byte{byte(i) << 4}), 4), prefix("::/0"), i+1)
		}
		// Both readings are only asked if the four are indexed and the three
		// scanned, which indexThreshold decides, so that is checked first.
		if node := table.roots.Load().ipv6; node.prefixLen != 0 || (node.index() != nil) != (sources == 4) {
			t.Fatalf("with %d sources the node at length %d is indexed %v, want %v",
				sources, node.prefixLen, node.index() != nil, sources == 4)
		}
		if got, ok := table.Lookup(zoned, addr("::")); ok {
			t.Errorf("with %d sources, %v matched the entry holding %d", sources, zoned, got)
		}
		table.Set(netip.Prefix{}, prefix("::/0"), 99)
		if got, ok := table.Lookup(zoned, addr("::")); !ok || got != 99 {
			t.Errorf("with %d sources, %v answered %d, %v, want the match-all entry", sources, zoned, got, ok)
		}
	}
}

// A zoned destination is inside no prefix either, as Prefix.Contains has it.
// It was looked up by its address alone, so one Lookup ignored the zone on its
// destination while honoring it on its source, and a zoned destination
// matched routes a zoned source could not.
func TestZonedDestinationMatchesNoPrefix(t *testing.T) {
	var table Table[int]
	table.Set(netip.Prefix{}, prefix("1000::/4"), 1)
	table.Set(prefix("2000::/4"), prefix("1000::/4"), 2)
	for _, from := range []netip.Addr{addr("2000::1"), addr("2000::1%eth0"), {}} {
		if got, ok := table.Lookup(from, addr("1000::1%eth0")); ok {
			t.Errorf("from %v, a zoned destination matched the entry holding %d", from, got)
		}
	}
	if got, ok := table.Lookup(addr("2000::1"), addr("1000::1")); !ok || got != 2 {
		t.Errorf("the same destination without its zone answered %d, %v, want 2", got, ok)
	}
}

// A lookup reads a node's sources only where its specific flag says one is
// specific, so every edit that writes a node's sources or copies a node keeps
// the flag: a flag left false answers a source-specific route's packets with
// the match-all entry beside it, or with nothing.
func TestSourceSpecificRouteAnswersAfterEveryEdit(t *testing.T) {
	var table Table[string]
	from, elsewhere := addr("2001:db8:ff::1"), addr("2001:db8:ee::1")
	want := func(step string, src, dst netip.Addr, value string) {
		t.Helper()
		if got, ok := table.Lookup(src, dst); !ok || got != value {
			t.Errorf("after %s, %v to %v answered %q, %v, want %q", step, src, dst, got, ok, value)
		}
	}
	table.Set(netip.Prefix{}, prefix("2001:db8::/32"), "any")
	table.Set(prefix("2001:db8:ff::/48"), prefix("2001:db8::/32"), "specific")
	want("a specific source joins the match-all one", from, addr("2001:db8:1::1"), "specific")
	want("a specific source joins the match-all one", elsewhere, addr("2001:db8:1::1"), "any")

	table.Set(netip.Prefix{}, prefix("2001:db8:2::/48"), "below")
	want("a route is set below the node", from, addr("2001:db8:1::1"), "specific")

	table.Remove(prefix("2001:db8:ff::/48"), prefix("2001:db8::/32"))
	want("the specific source is removed", from, addr("2001:db8:1::1"), "any")

	table.Set(prefix("2001:db8:ff::/48"), prefix("2001:db8::/32"), "specific")
	table.RemoveFunc(func(held string) bool { return held == "below" })
	want("the route below the node is removed by value", from, addr("2001:db8:1::1"), "specific")

	table.Set(prefix("2001:db8:ff::/48"), prefix("2001:d00::/24"), "split")
	want("a destination is split above the node", from, addr("2001:d00::1"), "split")
	want("a destination is split above the node", from, addr("2001:db8:1::1"), "specific")

	table.Set(prefix("2001:db8:ff::/48"), prefix("2001:e00::/32"), "beside")
	want("a destination is set beside the root", from, addr("2001:e00::1"), "beside")
	want("a destination is set beside the root", from, addr("2001:db8:1::1"), "specific")
}

// A walk reads the same fields at every node on its path and the sources only
// where one is specific, so for a value of 9 to 24 bytes those fields lie in
// the first cache line of every node allocated.
func TestWalkFieldsShareTheNodesFirstLine(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the field order is set for 8-byte pointers")
	}
	for _, check := range []func(*testing.T){
		walkFieldsInFirstLine[[9]byte], walkFieldsInFirstLine[[10]byte], walkFieldsInFirstLine[[11]byte], walkFieldsInFirstLine[[12]byte],
		walkFieldsInFirstLine[[13]byte], walkFieldsInFirstLine[[14]byte], walkFieldsInFirstLine[[15]byte], walkFieldsInFirstLine[[16]byte],
		walkFieldsInFirstLine[[17]byte], walkFieldsInFirstLine[[18]byte], walkFieldsInFirstLine[[19]byte], walkFieldsInFirstLine[[20]byte],
		walkFieldsInFirstLine[[21]byte], walkFieldsInFirstLine[[22]byte], walkFieldsInFirstLine[[23]byte], walkFieldsInFirstLine[[24]byte],
	} {
		check(t)
	}
}

// walkFieldsInFirstLine fails t when a node of a V table holds the fields a
// walk reads across a cache line.
func walkFieldsInFirstLine[V comparable](t *testing.T) {
	const line, nodes = 64, 4096
	var n trieNode[V]
	end := uintptr(0)
	for _, field := range [][2]uintptr{
		{unsafe.Offsetof(n.address), unsafe.Sizeof(n.address)},
		{unsafe.Offsetof(n.prefixLen), unsafe.Sizeof(n.prefixLen)},
		{unsafe.Offsetof(n.byteIndex), unsafe.Sizeof(n.byteIndex)},
		{unsafe.Offsetof(n.bitShift), unsafe.Sizeof(n.bitShift)},
		{unsafe.Offsetof(n.haveAny), unsafe.Sizeof(n.haveAny)},
		{unsafe.Offsetof(n.specific), unsafe.Sizeof(n.specific)},
		{unsafe.Offsetof(n.child), unsafe.Sizeof(n.child)},
		{unsafe.Offsetof(n.anySrc), unsafe.Sizeof(n.anySrc)},
	} {
		end = max(end, field[0]+field[1])
	}
	held := make([]*trieNode[V], nodes)
	straddling := 0
	for i := range held {
		held[i] = newTrieNode[V]([16]byte{byte(i), byte(i >> 8)}, 128, nil)
		if uintptr(unsafe.Pointer(held[i]))%line+end > line {
			straddling++
		}
	}
	if straddling > 0 {
		t.Errorf("%d of %d nodes of %d bytes for a %d-byte value hold the fields a walk reads, bytes 0 to %d, across a %d-byte line",
			straddling, nodes, unsafe.Sizeof(n), unsafe.Sizeof(n.anySrc), end-1, line)
	}
}

func TestTableFallsBackPastInapplicableDestination(t *testing.T) {
	var table Table[string]
	table.Set(netip.Prefix{}, prefix("2001:db8::/32"), "fallback")
	table.Set(prefix("fd00:1::/64"), prefix("2001:db8:1::/64"), "specific")

	if got, ok := table.Lookup(addr("fd00:2::1"), addr("2001:db8:1::1")); !ok || got != "fallback" {
		t.Fatalf("got %q, %v; want fallback, true", got, ok)
	}
	if got, ok := table.Lookup(addr("fd00:1::1"), addr("2001:db8:1::1")); !ok || got != "specific" {
		t.Fatalf("got %q, %v; want specific, true", got, ok)
	}
}

// The index is one map per distinct source prefix length, not one per entry.
// That is the whole basis of the bound: a lookup costs a map lookup per
// length, which the address width caps at 129 however many sources one
// destination carries. A group per entry is the linear scan again, with the
// map overhead on top.
func TestSourcesAreGroupedByLengthNotByEntry(t *testing.T) {
	var table Table[int]
	dst := prefix("fd00::/16")
	for i := range 64 {
		table.Set(netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, byte(i)}), 48), dst, i+1)
	}
	table.Set(prefix("fd00:1::/32"), dst, 1000)
	table.Set(netip.Prefix{}, dst, 2000)

	root := table.roots.Load().ipv6
	if root == nil {
		t.Fatal("the table holds no IPv6 root")
	}
	node := root
	for node != nil && int(node.prefixLen) != dst.Bits() {
		node = node.child[0]
	}
	if node == nil {
		t.Fatalf("no node for %v", dst)
	}
	if got := len(node.index()); got != 2 {
		t.Errorf("66 sources of two distinct lengths built %d groups, want 2", got)
	}
	if !node.haveAny {
		t.Error("the match-all source is not held apart from the groups")
	}
	// The same lookup BenchmarkLookupBySourceCount is built around, asserted
	// here because `go test` never runs a benchmark: a source no specific
	// entry contains falls through every group to the match-all one.
	if got, ok := table.Lookup(addr("fd7f:ffff::1"), addr("fd00::1")); !ok || got != 2000 {
		t.Errorf("a source no group contains looked up %v, %v, want the match-all entry", got, ok)
	}
	if got, ok := table.Lookup(addr("fd00:1::5"), addr("fd00::1")); !ok || got != 1000 {
		t.Errorf("a source one group contains looked up %v, %v, want the longest match", got, ok)
	}
}

// The index is built only where it pays. Many sources at one length is the
// shape a neighbor can force and the one the maps exist for, while the same number
// spread one to a length is slower indexed than scanned, and the edit path
// would pay to build it either way.
func TestSourceIndexIsBuiltOnlyWhereItPays(t *testing.T) {
	dst := prefix("fd00::/16")
	nodeFor := func(table *Table[int]) *trieNode[int] {
		root := table.roots.Load().ipv6
		for node := root; node != nil; node = node.child[0] {
			if int(node.prefixLen) == dst.Bits() {
				return node
			}
		}
		t.Fatalf("no node for %v", dst)
		return nil
	}

	var grouped Table[int]
	for i := range 64 {
		grouped.Set(netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, byte(i)}), 48), dst, i+1)
	}
	if got := len(nodeFor(&grouped).index()); got != 1 {
		t.Errorf("sixty-four sources at one length built %d groups, want the one map they belong in", got)
	}

	var spread Table[int]
	for i := range 64 {
		spread.Set(netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, byte(i)}), 17+i).Masked(), dst, i+1)
	}
	if node := nodeFor(&spread); node.index() != nil {
		t.Errorf("sixty-four sources at sixty-four lengths built %d groups, which costs more to build and to read than the scan", len(node.index()))
	}
	// And the answer is the same either way, which the linear model
	// test covers across every shape. This is the pair that motivated it.
	spread.Set(netip.Prefix{}, dst, 999)
	if got, ok := spread.Lookup(addr("fd7f:ffff::1"), addr("fd00::1")); !ok || got != 999 {
		t.Errorf("the unindexed node answered %v, %v, want the match-all entry", got, ok)
	}
	node := nodeFor(&spread)
	for _, probe := range []netip.Addr{addr("fd00::1"), addr("fd00:400::1"), addr("fd7f::1")} {
		want, found := 0, false
		best := -1
		for _, entry := range node.srcs {
			if entry.src.IsValid() && entry.src.Contains(probe) && entry.src.Bits() > best {
				want, found, best = entry.value, true, entry.src.Bits()
			}
		}
		if !found {
			want, found = 999, true // the match-all entry
		}
		if got, ok := spread.Lookup(probe, addr("fd00::1")); !ok || got != want {
			t.Errorf("the unindexed node answered %v, %v for %v, want %v", got, ok, probe, want)
		}
	}
}
