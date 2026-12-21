// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestPairedSteeringMatchesBothSourceAndDestination(t *testing.T) {
	table, err := NewSteerTable([]Steer{
		steering("192.0.2.0/24", "198.51.100.0/24", "3fff:b:0:100::1", "3fff:b:0:206::1"),
	}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}

	if got := table.Lookup(addr("192.0.2.7"), addr("198.51.100.8")); got == nil || got.Source != addr("3fff:b:0:100::1") || !slices.Equal(got.Path, []netip.Addr{addr("3fff:b:0:206::1")}) {
		t.Errorf("the paired selector returned %v", got)
	}
	if got := table.Lookup(addr("203.0.113.7"), addr("198.51.100.8")); got != nil {
		t.Errorf("a source outside the paired selector was steered by %v", got)
	}
	if got := table.Lookup(addr("192.0.2.7"), addr("203.0.113.8")); got != nil {
		t.Errorf("a destination outside the paired selector was steered by %v", got)
	}
}

func TestSteeringOverheadKeepsLongestPathWithShorterDefault(t *testing.T) {
	const source = "3fff:b:0:100::1"
	table, err := NewSteerTable([]Steer{
		steering("3fff:a::1/128", "", source, "3fff:b:0:206::1"),
		steering("3fff:a::2/128", "", source, "3fff:b:0:206::1", "3fff:b:0:406::1"),
		steering("3fff:a::3/128", "", source, "3fff:b:0:306::1"),
	}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Overhead(); got != Overhead(2) {
		t.Errorf("the longest entry costs %d bytes, got %d", Overhead(2), got)
	}

	with, err := table.WithDefault(saddr(source).Addr, []netip.Addr{addr("3fff:b:0:506::1")})
	if err != nil {
		t.Fatal(err)
	}
	if got := with.Overhead(); got != Overhead(2) {
		t.Errorf("the shorter default changed overhead from %d to %d", Overhead(2), got)
	}
	if mtu, err := with.CheckMTU(1359); err == nil {
		t.Errorf("a device below the IPv6 minimum after encapsulation was accepted at MTU %d", mtu)
	}
	if mtu, err := with.CheckMTU(1360); err != nil || mtu != 1280 {
		t.Errorf("the minimum device returned MTU %d, %v", mtu, err)
	}
}

func TestDefaultReplacementForgetsTheLongerPath(t *testing.T) {
	var empty *SteerTable
	first := policy("3fff::2", "3fff:b:0:406::4", "3fff:b:0:306::3")
	first.name = "default via 3fff:b:0:406::4,3fff:b:0:306::3"
	next := policy("3fff:b:0:100::1", "3fff:b:0:506::1")
	next.name = "default via 3fff:b:0:506::1"
	path := slices.Clone(first.Path)
	two, err := empty.WithDefault(first.Source, path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(path, first.Path) {
		t.Fatalf("the first default changed the caller's path to %v", path)
	}

	path[0] = next.Path[0]
	one, err := two.WithDefault(next.Source, path[:1])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(path[:1], next.Path) {
		t.Errorf("the replacement changed the caller's path to %v", path[:1])
	}
	path[0] = addr("3fff:ffff::1")

	checkSteeringMTU(t, one, 64, 1344)
	checkSteeringPolicy(t, one.Default(), &next)
	checkSteeringMTU(t, two, 80, 1360)
	checkSteeringPolicy(t, two.Default(), &first)
	for _, table := range []*SteerTable{two, one} {
		if got := table.Lookup(addr("3fff:a::1"), addr("2001:db8::9")); got != nil {
			t.Errorf("a default alone claimed a lookup with %v", got)
		}
		if len(table.Entries()) != 0 || len(table.Policies()) != 0 {
			t.Error("a default alone produced explicit entries or policies")
		}
	}
}

func TestDefaultReplacementKeepsTheLongestExplicitPath(t *testing.T) {
	entries := []Steer{
		steering("", "198.51.100.0/24", "3fff:b:0:100::1", "3fff:b:0:206::1"),
		steering("3fff:a::1/128", "", "3fff::2", "3fff:b:0:206::1", "3fff:b:0:406::1"),
		steering("192.0.2.0/24", "198.51.100.0/24", "3fff:b:0:100::1", "3fff:b:0:306::1"),
	}
	base, err := NewSteerTable(entries, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	lines := base.Entries()
	if len(lines) != len(entries) {
		t.Fatalf("the original table lists %d of %d entries", len(lines), len(entries))
	}

	first := policy("3fff::2", "3fff:b:0:406::4", "3fff:b:0:406::1", "3fff:b:0:306::3")
	first.name = "default via 3fff:b:0:406::4,3fff:b:0:406::1,3fff:b:0:306::3"
	next := policy("3fff:b:0:100::1", "3fff:b:0:506::1")
	next.name = "default via 3fff:b:0:506::1"
	longPath, shortPath := slices.Clone(first.Path), slices.Clone(next.Path)
	long, err := base.WithDefault(first.Source, longPath)
	if err != nil {
		t.Fatal(err)
	}
	short, err := long.WithDefault(next.Source, shortPath)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(longPath, first.Path) || !slices.Equal(shortPath, next.Path) {
		t.Errorf("setting the defaults left the caller's paths %v and %v", longPath, shortPath)
	}
	longPath[0], shortPath[0] = addr("3fff:ffff::1"), addr("3fff:b:0:206::1")

	if invalid, err := long.WithDefault(next.Source, []netip.Addr{addr("192.0.2.1")}); err == nil || invalid != nil {
		t.Errorf("replacing a valid default with an IPv4 segment returned %v, %v", invalid, err)
	}
	copied := short.Policies()
	if len(copied) != len(entries) || len(copied[1].Path) != 2 {
		t.Fatalf("the replacement returned policies %v", copied)
	}
	copied[1].Path[0] = addr("3fff:ffff::1")

	checkSteeringMTU(t, base, 80, 1360)
	checkSteeringPolicy(t, base.Default(), nil)
	checkSteeringMTU(t, long, 96, 1376)
	checkSteeringPolicy(t, long.Default(), &first)
	checkSteeringMTU(t, short, 80, 1360)
	checkSteeringPolicy(t, short.Default(), &next)

	hits := []struct {
		from, to string
		want     Policy
	}{
		{"203.0.113.7", "198.51.100.8", policy("3fff:b:0:100::1", "3fff:b:0:206::1")},
		{"3fff:a::1", "2001:db8::9", policy("3fff::2", "3fff:b:0:206::1", "3fff:b:0:406::1")},
		{"192.0.2.7", "198.51.100.8", policy("3fff:b:0:100::1", "3fff:b:0:306::1")},
	}
	checkTrie := func(table *SteerTable) {
		t.Helper()
		if got := table.Entries(); !slices.Equal(got, lines) {
			t.Fatalf("the table lists %v, want the original entries %v", got, lines)
		}
		policies := table.Policies()
		if len(policies) != len(entries) {
			t.Fatalf("the table lists %d policies for %d entries", len(policies), len(entries))
		}
		for i, hit := range hits {
			p := policies[i]
			if p.From != entries[i].From.Prefix || p.To != entries[i].To.Prefix || p.String() != lines[i] ||
				p.Source != hit.want.Source || !slices.Equal(p.Path, hit.want.Path) {
				t.Errorf("policy %d reads back as %+v, want %s", i, p, lines[i])
			}
			got := table.Lookup(addr(hit.from), addr(hit.to))
			if got == nil {
				t.Errorf("lookup from %s to %s missed %s", hit.from, hit.to, lines[i])
			} else if got.From != p.From || got.To != p.To || got.Source != hit.want.Source || !slices.Equal(got.Path, hit.want.Path) {
				t.Errorf("lookup from %s to %s returned %+v, want %s", hit.from, hit.to, *got, lines[i])
			}
		}
		if got := table.Lookup(addr("192.0.2.7"), addr("203.0.113.8")); got != nil {
			t.Errorf("a destination outside both selectors was claimed by %v", got)
		}
	}
	checkTrie(base)
	checkTrie(long)
	checkTrie(short)
}

func checkSteeringMTU(t *testing.T, table *SteerTable, overhead, least int) {
	t.Helper()
	if got := table.Overhead(); got != overhead {
		t.Errorf("the table costs %d bytes, want %d", got, overhead)
	}
	if got := table.LeastMTU(); got != least {
		t.Errorf("the least MTU is %d, want %d", got, least)
	}
	if overhead == 0 {
		for _, device := range []int{least - 1, least, 1500} {
			if got, err := table.CheckMTU(device); got != 0 || err != nil {
				t.Errorf("CheckMTU(%d) returned %d, %v for no overhead", device, got, err)
			}
		}
		return
	}
	if mtu, err := table.CheckMTU(least - 1); err == nil || mtu != 0 {
		t.Errorf("a device of %d bytes returned MTU %d, %v, want zero and an error", least-1, mtu, err)
	}
	if mtu, err := table.CheckMTU(least); err != nil || mtu != least-overhead {
		t.Errorf("a device of %d bytes returned MTU %d, %v, want %d without error", least, mtu, err, least-overhead)
	}
}

func checkSteeringPolicy(t *testing.T, got, want *Policy) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("got policy %#v, want none", got)
		}
		return
	}
	if got == nil || !got.checked || got.From != want.From || got.To != want.To ||
		got.Source != want.Source || !slices.Equal(got.Path, want.Path) || got.String() != want.name {
		t.Errorf("got policy %#v, want checked %s from %s", got, want.name, want.Source)
	}
}
