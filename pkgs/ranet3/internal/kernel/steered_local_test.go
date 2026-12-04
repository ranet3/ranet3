// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func TestSteeredDefaultsRequireExactLocalWaypoint(t *testing.T) {
	active := false
	reconciler, table, fake := harness(t, modeThree(waypointSID, ownSID, exitSID), Runtime{
		Overlay: steeredOverlay, Sessions: func() int { return 1 },
		LocalSID: func(sid netip.Addr) bool { return active && sid == ownSID },
	})
	for _, entry := range learnedDefaults() {
		table.Set(entry.source, entry.destination, entry.value)
	}
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	table.Set(netip.Prefix{}, prefix("3fff:9::/64"), netstack.Local)

	pass := func(step string, up bool) {
		t.Helper()
		if err := reconciler.reconcile(); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		var want []Route
		if up {
			want = steered()
		}
		if got := countedHeld(fake, steeredOverlay); !slices.Equal(got, want) {
			t.Errorf("%s: routes that count are %v, want %v", step, got, want)
		}
		path := reconciler.Stats().Path
		if path == nil {
			t.Fatalf("%s: no path status", step)
		}
		if up {
			if path.Down.IsValid() {
				t.Errorf("%s: path down at %v, %q", step, path.Down, path.Verdict)
			}
		} else if path.Down != ownSID || path.Verdict != "no local SID of its own" || len(path.Installed) != 0 {
			t.Errorf("%s: path down at %v, %q, with defaults %v", step, path.Down, path.Verdict, path.Installed)
		}
	}

	pass("covered by local /64", false)
	table.Set(netip.Prefix{}, netip.PrefixFrom(ownSID, 128), netstack.Assigned)
	pass("assigned /128 is no SID", false)
	table.Set(netip.Prefix{}, netip.PrefixFrom(ownSID, 128), netstack.Local)
	pass("plain local /128 has no SID behavior", false)
	active = true
	pass("local /128 with active SID", true)
	active = false
	pass("SID withdrawn, local /128 remains", false)
	active = true
	pass("SID restored", true)
	table.Remove(netip.Prefix{}, netip.PrefixFrom(ownSID, 128))
	pass("local /128 withdrawn", false)
}
