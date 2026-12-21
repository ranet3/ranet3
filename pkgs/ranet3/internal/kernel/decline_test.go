// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

func checkDeclineRoutes(t testing.TB, got []Route, want ...Route) {
	t.Helper()
	left := make(map[Route]int, len(want))
	for _, route := range want {
		left[route]++
	}
	for _, route := range got {
		if left[route] == 0 {
			t.Errorf("unexpected route %+v", route)
			continue
		}
		left[route]--
	}
	for _, route := range want {
		if left[route] > 0 {
			t.Errorf("missing route %+v", route)
			left[route]--
		}
	}
}

type declineMatrixFixture struct {
	name           string
	overlay        []schema.Prefix
	snapshot       []sadr.Route[*netstack.Peer]
	keep, captures []Route
}

func declineMatrixFixtures() []declineMatrixFixture {
	v4 := func(bits int, octets ...byte) netip.Prefix {
		var a [4]byte
		copy(a[:], octets)
		return netip.PrefixFrom(netip.AddrFrom4(a), bits)
	}
	v6 := func(bits int, octets ...byte) netip.Prefix {
		var a [16]byte
		copy(a[:], octets)
		return netip.PrefixFrom(netip.AddrFrom16(a), bits)
	}
	peer := new(netstack.Peer)
	row := func(dst netip.Prefix, value *netstack.Peer) sadr.Route[*netstack.Peer] {
		return sadr.Route[*netstack.Peer]{Destination: dst, Value: value}
	}
	root4, root6 := v4(0), v6(0)
	wide4, wide6 := v4(7, 192), v6(15, 0x20)
	low4, high4 := v4(8, 192), v4(8, 193)
	low6, high6 := v6(16, 0x20), v6(16, 0x20, 1)
	site4, site6 := v4(24, 192, 0, 2), v6(64, 0x20, 1, 0x0d, 0xb8)
	host4 := v4(32, 192, 0, 2, 1)
	host6 := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 15: 1}), 128)
	held6 := v6(64, 0x20, 1, 0x0d, 0xb8, 0, 1)
	roots := []Route{{Destination: root4}, {Destination: root6, Metric: 1024}}
	wide := []Route{{Destination: wide4}, {Destination: wide6, Metric: 1024}}
	sites := []Route{{Destination: site4}, {Destination: site6, Metric: 1024}}
	union := []sadr.Route[*netstack.Peer]{
		row(root4, peer), row(root6, peer), row(wide4, peer), row(wide6, peer),
		row(site4, peer), row(site6, peer),
	}
	return []declineMatrixFixture{
		{
			name:     "root",
			snapshot: []sadr.Route[*netstack.Peer]{row(root4, peer), row(site4, peer)},
			keep:     []Route{{Destination: site4}},
			captures: []Route{{Destination: root4}},
		},
		{
			name: "prefixes",
			snapshot: []sadr.Route[*netstack.Peer]{
				row(v4(1), peer), row(v4(1, 128), peer),
				row(wide4, peer), row(low4, peer), row(site4, peer), row(host4, peer),
				row(v6(1), peer), row(v6(1, 128), peer),
				row(wide6, peer), row(low6, peer), row(site6, peer), row(host6, peer),
				row(v6(64), peer),
			},
			keep: slices.Concat(sites, []Route{
				{Destination: low4}, {Destination: host4},
				{Destination: low6, Metric: 1024}, {Destination: host6, Metric: 1024},
			}),
			captures: slices.Concat(wide, []Route{
				{Destination: v4(1)}, {Destination: v4(1, 128)},
				{Destination: v6(1), Metric: 1024}, {Destination: v6(1, 128), Metric: 1024},
				{Destination: v6(64), Metric: 1024},
			}),
		},
		{
			name:     "both-children",
			overlay:  prefixes(low4, high4, low6, high6),
			snapshot: union,
			keep:     slices.Concat(sites, wide),
			captures: roots,
		},
		{
			name:     "one-child",
			overlay:  prefixes(low4, low6),
			snapshot: union,
			keep:     sites,
			captures: slices.Concat(roots, wide),
		},
		{
			name: "excluded",
			snapshot: []sadr.Route[*netstack.Peer]{
				row(root4, peer), row(root6, peer), row(site4, peer), row(site6, peer),
				row(netip.Prefix{}, peer), row(v4(8), peer), row(v4(24), peer),
				row(v4(3, 224), peer), row(v4(8, 127), peer),
				row(v6(127), peer), row(v6(64, 0xfe, 0x80), peer),
			},
			keep:     sites,
			captures: roots,
		},
		{
			name:    "values",
			overlay: prefixes(site4, site6),
			snapshot: []sadr.Route[*netstack.Peer]{
				row(root4, peer), row(root6, peer),
				row(v4(1, 128), netstack.Assigned), row(v6(1, 128), netstack.Unreachable),
				row(wide4, netstack.Unreachable), row(wide6, netstack.Local),
				row(low4, peer), row(low6, peer),
				row(site4, netstack.Local), row(site6, netstack.Local),
				row(host4, netstack.Assigned), row(host6, netstack.Assigned),
				row(v4(24, 198, 51, 100), netstack.Local),
				row(held6, netstack.Unreachable),
			},
			keep: []Route{
				{Destination: low4}, {Destination: low6, Metric: 1024},
				{Destination: site4, Unreachable: true, Metric: ^uint32(0)},
				{Destination: site6, Unreachable: true, Metric: ^uint32(0)},
				{Destination: held6, Unreachable: true, Metric: ^uint32(0)},
			},
			captures: roots,
		},
	}
}

func declineMatrixCases(t *testing.T, run func(*testing.T, *Reconciler, Fallback, declineMatrixFixture)) {
	t.Helper()
	for _, mode := range []struct {
		name     string
		fallback Fallback
	}{
		{"off", ""},
		{"auto-none", FallbackNone},
		{"auto-uplink", FallbackUplink},
	} {
		for _, f := range declineMatrixFixtures() {
			t.Run(mode.name+"/"+f.name, func(t *testing.T) {
				r := &Reconciler{
					rt:      Runtime{Overlay: f.overlay, Sessions: func() int { return 1 }},
					capture: true,
				}
				if mode.fallback != "" {
					r.table = r.table.WithMode(&ExitMode{Fallback: mode.fallback})
				}
				run(t, r, mode.fallback, f)
			})
		}
	}
}

func declineMatrixCheckMode(t testing.TB, table Table, fallback Fallback) {
	t.Helper()
	mode := table.Mode()
	if fallback == "" {
		if mode != nil {
			t.Fatalf("mode = %+v, want nil", mode)
		}
	} else if mode == nil || mode.Fallback != fallback {
		t.Fatalf("mode = %+v, want fallback %q", mode, fallback)
	}
	if got, want := table.writesFallback(), fallback == FallbackNone; got != want {
		t.Errorf("writesFallback() = %t, want %t", got, want)
	}
}

func declineMatrixCheckSnapshot(t testing.TB, r *Reconciler, snapshot []sadr.Route[*netstack.Peer], want []Route) {
	t.Helper()
	before := slices.Clone(snapshot)
	got := r.desired(snapshot, passNetwork{})
	if !slices.Equal(snapshot, before) {
		t.Fatal("projection changed the input snapshot")
	}
	checkDeclineRoutes(t, got, want...)
}

func TestDeclineBaseline(t *testing.T) {
	declineMatrixCases(t, func(t *testing.T, r *Reconciler, fallback Fallback, f declineMatrixFixture) {
		r.table = r.table.Normalized()
		declineMatrixCheckMode(t, r.table, fallback)
		declineMatrixCheckSnapshot(t, r, f.snapshot, slices.Concat(f.keep, f.captures))
	})
}

func TestDeclineTransitions(t *testing.T) {
	declineMatrixCases(t, func(t *testing.T, r *Reconciler, fallback Fallback, f declineMatrixFixture) {
		state := "none"
		if fallback != "" {
			state = "held"
		}
		initial := r.table
		blocked := initial
		blocked.decline = true
		restored := blocked
		restored.decline = false
		all := slices.Concat(f.keep, f.captures)
		for _, step := range []struct {
			name    string
			table   Table
			decline bool
			want    []Route
		}{
			{"initial", initial, false, all},
			{state, blocked, true, f.keep},
			{"restored", restored, false, all},
		} {
			t.Run(step.name, func(t *testing.T) {
				next := step.table
				for i := 1; i <= 2; i++ {
					next = next.Normalized()
					if next.decline != step.decline {
						t.Fatalf("decline after normalization %d = %t, want %t", i, next.decline, step.decline)
					}
					declineMatrixCheckMode(t, next, fallback)
				}
				if setting := r.table.Unreloadable(next); setting != "" {
					t.Fatalf("reload refused for %q", setting)
				}
				r.table = next
				declineMatrixCheckSnapshot(t, r, f.snapshot, step.want)
			})
		}
		if initial.decline || !blocked.decline || restored.decline {
			t.Fatal("changing one table changed another copy")
		}
		declineMatrixCheckMode(t, initial, fallback)
	})
}
