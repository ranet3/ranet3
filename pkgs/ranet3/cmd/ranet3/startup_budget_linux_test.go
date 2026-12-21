// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDaemonOpensTUNForLongestActivePath(t *testing.T) {
	const sessionMTU = 1424
	host := netip.MustParseAddr("3fff:a::10")
	addr := func(id byte) netip.Addr {
		b := host.As16()
		b[14] ^= 1
		b[15] = id
		return netip.AddrFrom16(b)
	}
	local, source, override, dst := addr(1), addr(2), addr(3), addr(4)
	from, to := netip.PrefixFrom(host, 128), netip.PrefixFrom(dst, 128)
	unused := []netip.Addr{addr(30), addr(31), addr(32), addr(33), addr(34)}
	join := func(path []netip.Addr) string {
		sids := make([]string, len(path))
		for i, sid := range path {
			sids[i] = fmt.Sprintf("%q", sid)
		}
		return strings.Join(sids, ", ")
	}

	// 40 bytes for IPv6 and 8 plus 16 per segment for the routing header
	for _, tc := range []struct {
		name               string
		explicit, selected []netip.Addr
		overhead           int
	}{
		{
			name:     "explicit longer",
			explicit: []netip.Addr{addr(12), addr(10), addr(11)},
			selected: []netip.Addr{addr(21), addr(20)},
			overhead: 96,
		},
		{
			name:     "selected longer",
			explicit: []netip.Addr{addr(11), addr(10)},
			selected: []netip.Addr{addr(23), addr(21), addr(22), addr(20)},
			overhead: 112,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claimNamespace(t)
			caps := fmt.Sprintf(`
  segment:
    source: %q
    local:
      - sid: %q
        behavior: End
    steer:
      - from: %q
        to: %q
        source: %q
        via: [%s]
  exit:
    paths:
      unused: [%s]
      chosen: [%s]
    default: chosen
    fallback: none
`, source, local, from, to, override, join(tc.explicit), join(unused), join(tc.selected))
			f := writeDaemonFiles(t, caps)
			rewrite(t, f.opts.configPath, "\nlink:\n", fmt.Sprintf("\nlink:\n  mtu: %d\n", sessionMTU))

			defer leftNothing(t, f, before(t))
			d, err := assemble(f.opts, production, make(chan struct{}))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if d.close() {
					t.Error("daemon shutdown before Run failed")
				}
			}()

			mesh := d.node.Mesh
			if got, want := mesh.MTU(), sessionMTU-tc.overhead; got != want {
				t.Errorf("opened tun MTU = %d, want %d", got, want)
			}
			if !mesh.Segments().Holds(local) {
				t.Errorf("mesh lacks local End %s", local)
			}
			steering := mesh.Steering()
			if steering == nil {
				t.Fatal("mesh has no steering table")
			}
			if got := steering.Overhead(); got != tc.overhead {
				t.Errorf("installed steering overhead = %d, want %d", got, tc.overhead)
			}
			if steering.RefusesDefault() {
				t.Error("mesh refuses the chosen default")
			}
			if p := steering.Default(); p == nil {
				t.Error("mesh lacks the chosen default")
			} else {
				if p.Source != source {
					t.Errorf("default source = %s, want %s", p.Source, source)
				}
				if !slices.Equal(p.Path, tc.selected) {
					t.Errorf("default segments = %v, want %v", p.Path, tc.selected)
				}
			}
			if !mesh.SteeringEnabled() {
				t.Error("explicit steering is disabled at startup")
			}
			p := steering.Lookup(host, dst)
			if p == nil {
				t.Fatalf("no explicit steer from %s to %s", host, dst)
			}
			if p.From != from || p.To != to {
				t.Errorf("explicit selector = %s to %s, want %s to %s", p.From, p.To, from, to)
			}
			if p.Source != override {
				t.Errorf("explicit source = %s, want %s", p.Source, override)
			}
			if !slices.Equal(p.Path, tc.explicit) {
				t.Errorf("explicit segments = %v, want %v", p.Path, tc.explicit)
			}
		})
	}
}
