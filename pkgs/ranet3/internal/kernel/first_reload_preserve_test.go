// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestFirstReloadPreservePath(t *testing.T) {
	firstReloadPreserveCheck(t, false, firstReloadPreserveTables)
}

func TestFirstReloadPreservePathToNone(t *testing.T) {
	firstReloadPreserveCheck(t, false, func() (Table, Table) {
		requested, final := firstReloadPreserveTables()
		final.mode = nil
		final.path = exitPath{}
		final.decline = true
		return requested, final
	})
}

func TestFirstReloadPreserveHeld(t *testing.T) {
	firstReloadPreserveCheck(t, false, func() (Table, Table) {
		requested, final := firstReloadPreserveTables()
		requested.path = exitPath{}
		requested.decline = true
		return requested, final
	})
}

func TestFirstReloadPreserveRemovalFromNone(t *testing.T) {
	firstReloadPreserveCheck(t, true, func() (Table, Table) {
		requested, final := firstReloadPreserveTables()
		requested.mode = nil
		requested.path = exitPath{}
		requested.decline = true
		final.mode = nil
		final.path = exitPath{}
		return requested, final
	})
}

func TestFirstReloadPreserveRemovalFromUplink(t *testing.T) {
	firstReloadPreserveCheck(t, true, func() (Table, Table) {
		requested, final := firstReloadPreserveTables()
		requested.mode = &ExitMode{Fallback: FallbackUplink}
		final.mode = nil
		final.path = exitPath{}
		return requested, final
	})
}

func firstReloadPreserveCheck(t *testing.T, removed bool, tables func() (Table, Table)) {
	t.Helper()
	requested, final := tables()
	old, next := tables()
	want := next
	want.mode = old.mode
	want.path = old.path
	want.decline = old.decline
	want.change = 0

	first, delayed := final.FirstForReload(requested, removed)
	if !delayed {
		t.Fatal("first table did not delay the exit change")
	}
	check := func(name string, got, want Table) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s mismatch\ngot  %+v mode=%+v sourced=%+v\nwant %+v mode=%+v sourced=%+v",
				name, got, got.mode, got.Sourced, want, want.mode, want.Sourced)
		}
	}
	check("requested", requested, old)
	check("final", final, next)
	check("first", first, want)
	normalized := want.Normalized()
	normalized.path = old.path
	check("normalized first", first.Normalized(), normalized)

	if first.mode != nil {
		first.mode.Fallback = ""
		slices.Reverse(first.mode.Forward)
		slices.Reverse(first.mode.Inbound)
		slices.Reverse(first.mode.LAN)
	}
	slices.Reverse(first.path.sids)
	check("requested after mutation", requested, old)
	check("final after mutation", final, next)
}

func firstReloadPreserveTables() (Table, Table) {
	const minute = 60e9
	addr := netip.MustParseAddr
	prefix := netip.MustParsePrefix
	requested := Table{
		ID:        100,
		Proto:     99,
		Reconcile: 2 * minute,
		Grace:     3 * minute,
		Sourced:   &Sourced{ID: 101},
		mode: &ExitMode{
			Fallback: FallbackNone,
			Forward:  []string{"lan2", "lan1"},
			Inbound:  []string{"8443/tcp", "443/tcp"},
		},
		path: exitPath{
			source: addr("2001:db8:1::1"),
			sids:   []netip.Addr{addr("2001:db8:3::3"), addr("2001:db8:3::1"), addr("2001:db8:3::2")},
		},
		change:       41,
		ownAnnounced: []netip.Prefix{prefix("2001:db8:11::/64")},
	}
	firstReloadPreservePrefixes(&requested.Addresses, "2001:db8:1::1/128")
	firstReloadPreservePrefixes(&requested.Sourced.To, "2001:db8:21::/64")
	firstReloadPreservePrefixes(&requested.mode.LAN, "198.51.100.0/24", "192.0.2.0/24")

	final := Table{
		ID:        requested.ID,
		Proto:     requested.Proto,
		Localize:  true,
		Reconcile: 4 * minute,
		Grace:     5 * minute,
		Sourced:   &Sourced{ID: 101},
		mode: &ExitMode{
			Fallback: FallbackUplink,
			Forward:  []string{"lan4", "lan3"},
		},
		path: exitPath{
			source: addr("2001:db8:2::1"),
			sids:   []netip.Addr{addr("2001:db8:4::2"), addr("2001:db8:4::1")},
		},
		change:       42,
		ownAnnounced: []netip.Prefix{prefix("2001:db8:12::/64"), prefix("2001:db8:13::/64")},
	}
	firstReloadPreservePrefixes(&final.Addresses, "2001:db8:2::2/128", "2001:db8:2::1/128")
	firstReloadPreservePrefixes(&final.Sourced.To, "2001:db8:22::/64")
	return requested, final
}

func firstReloadPreservePrefixes[P ~struct{ netip.Prefix }](dst *[]P, prefixes ...string) {
	for _, prefix := range prefixes {
		*dst = append(*dst, P{Prefix: netip.MustParsePrefix(prefix)})
	}
}
