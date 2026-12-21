// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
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
		if _, err := reconciler.reconcileTurn(); err != nil {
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

// SegmentsChanged alone wakes the pass that reads a replaced local SID table, and that pass is named for the reload
// nothing else wakes the loop here: with no session source capture keeps no grace deadline, the sweep is an hour away, the
// fake kernel reports none of its own writes, and neither the mesh nor the host's network changes after the first pass
func TestSegmentsChangedRunsAReloadPass(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	bus := events.New()
	tbl := modeThree(waypointSID, ownSID, exitSID)
	tbl.Reconcile = schema.Duration(time.Hour)
	reconciler, table, fake := harness(t, tbl, Runtime{
		Overlay: steeredOverlay, Events: bus,
		LocalSID: func(sid netip.Addr) bool { return active.Load() && sid == ownSID },
	})
	for _, entry := range learnedDefaults() {
		table.Set(entry.source, entry.destination, entry.value)
	}
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	table.Set(netip.Prefix{}, netip.PrefixFrom(ownSID, 128), netstack.Local)
	passes := func() []map[string]string {
		var out []map[string]string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.pass" }, 0) {
			out = append(out, event.Attrs)
		}
		return out
	}
	up := func() bool { return slices.Equal(countedHeld(fake, steeredOverlay), steered()) }
	down := func() bool {
		path := reconciler.Stats().Path
		return path != nil && path.Down == ownSID && path.Verdict == "no local SID of its own" && len(countedHeld(fake, steeredOverlay)) == 0
	}
	last := runToRecord(t, reconciler, table, bus)
	awaitPass(t, last, "the first pass to install the steered defaults", "start", up)

	// the SID leaves the table with no wake, and no pass reads it
	recorded := len(passes())
	active.Store(false)
	time.Sleep(2 * settleDelay)
	if len(passes()) != recorded || !up() {
		t.Fatalf("a pass ran with no wake, so another wake competes with the reload: passes %v", passes()[recorded:])
	}

	// the wake alone runs one pass, recorded once it has written, which withdraws
	reconciler.SegmentsChanged()
	waitFor(t, func() bool { return len(passes()) > recorded })
	if got := passes()[recorded:]; len(got) != 1 || got[0]["trigger"] != "reload" || got[0]["removed"] == "0" || !down() {
		t.Fatalf("the reload ran passes %v, want one woken by the reload that withdraws", got)
	}

	// and once the SID is back the next wake runs one pass, which installs again
	recorded = len(passes())
	active.Store(true)
	reconciler.SegmentsChanged()
	waitFor(t, func() bool { return len(passes()) > recorded })
	if got := passes()[recorded:]; len(got) != 1 || got[0]["trigger"] != "reload" || got[0]["added"] == "0" || !up() {
		t.Fatalf("the reload ran passes %v, want one woken by the reload that installs", got)
	}
}
