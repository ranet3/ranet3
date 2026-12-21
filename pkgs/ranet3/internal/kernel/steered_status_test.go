// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func checkSteeredSnapshot(t *testing.T, step string, path *PathStatus, want PathStatus) {
	t.Helper()
	if path == nil {
		t.Fatalf("%s: no path reported", step)
	}
	if !slices.Equal(path.SIDs, want.SIDs) {
		t.Fatalf("%s: SIDs %v, want %v", step, path.SIDs, want.SIDs)
	}
	if path.Source != want.Source || path.Down != want.Down || path.Verdict != want.Verdict || !slices.Equal(path.Installed, want.Installed) {
		t.Fatalf("%s: path %+v, want %+v", step, *path, want)
	}
}

func TestPathPassCopiesTheSelectedSIDs(t *testing.T) {
	r, _, _ := harness(t, modeThree(waypointSID, exitSID), Runtime{Overlay: steeredOverlay, Events: events.New()})
	want := PathStatus{SIDs: []netip.Addr{waypointSID, exitSID}, Source: steeredSource}
	path := r.pathPass(nil)
	checkSteeredSnapshot(t, "first path pass", path, want)
	path.SIDs[1] = ownSID
	checkSteeredSnapshot(t, "second path pass", r.pathPass(nil), want)
}

func TestPathReportsItsStateAndEmitsOnEachChange(t *testing.T) {
	bus := events.New()
	live := 1
	reconciler, table, _ := harness(t, modeThree(waypointSID, exitSID), Runtime{Overlay: steeredOverlay, Sessions: func() int { return live }, Events: bus})
	reconciler.now = func() time.Time { return start }
	pass := func(step string, want PathStatus) *PathStatus {
		t.Helper()
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		path := reconciler.Stats().Path
		checkSteeredSnapshot(t, step, path, want)
		return path
	}
	sids := []netip.Addr{waypointSID, exitSID}
	missing := PathStatus{SIDs: sids, Source: steeredSource, Down: waypointSID, Verdict: "no route"}
	up := PathStatus{SIDs: sids, Source: steeredSource, Installed: []Family{FamilyIPv4, FamilyIPv6}}
	held := PathStatus{SIDs: sids, Source: steeredSource, Down: exitSID, Verdict: "held"}
	pass("no segment routed", missing)
	pass("no segment routed again", missing)
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	path := pass("both segments routed", up)
	path.SIDs[1] = ownSID
	fresh := reconciler.Stats().Path
	checkSteeredSnapshot(t, "after changing returned SIDs", fresh, up)
	fresh.Installed[0] = FamilyIPv6
	checkSteeredSnapshot(t, "after changing returned families", reconciler.Stats().Path, up)
	beforeLoss := pass("both segments routed again", up)
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), netstack.Unreachable)
	duringLoss := pass("the exit's segment held", held)
	checkSteeredSnapshot(t, "up snapshot during loss", beforeLoss, up)
	table.Set(netip.Prefix{}, prefix("::/0"), learned)
	table.Remove(netip.Prefix{}, netip.PrefixFrom(exitSID, 128))
	pass("the exit's segment under another exit's default alone", PathStatus{
		SIDs: sids, Source: steeredSource, Down: exitSID, Verdict: "only through a route that counts as a default",
	})
	table.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
	pass("the exit's segment back", up)
	checkSteeredSnapshot(t, "held snapshot after recovery", duringLoss, held)
	live = 0
	reconciler.now = func() time.Time { return start.Add(time.Hour) }
	idle := PathStatus{SIDs: sids, Source: steeredSource}
	pass("no live session", idle)

	pathEvents := func() []string {
		var got []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.path" }, 0) {
			got = append(got, event.Attrs["state"]+" "+event.Attrs["segment"]+" "+event.Attrs["verdict"]+" "+event.Attrs["installed"])
		}
		return got
	}
	got := pathEvents()
	want := []string{
		"down 3fff:7::1 no route none",
		"up   ipv4 ipv6",
		"down 3fff:8::46 held none",
		"down 3fff:8::46 only through a route that counts as a default none",
		"up   ipv4 ipv6",
		"up   none",
	}
	if !slices.Equal(got, want) {
		t.Errorf("kernel.path went out as %q, want %q", got, want)
	}

	adoptStatusTable(t, reconciler, Table{}.WithMode(&ExitMode{}))
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if path := reconciler.Stats().Path; path != nil {
		t.Errorf("mode 2 reports the path %+v", path)
	}
	if !slices.Equal(pathEvents(), got) {
		t.Error("switching to auto emitted kernel.path")
	}
	adoptStatusTable(t, reconciler, modeThree(waypointSID, exitSID))
	pass("same path after auto", idle)
	if !slices.Equal(pathEvents(), append(want, "up   none")) {
		t.Error("returning from auto did not report the same path exactly once")
	}
}

func adoptStatusTable(t *testing.T, r *Reconciler, next Table) {
	t.Helper()
	if err := r.setTable(next, steeredOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !r.adopt() {
		t.Fatal("the table was not adopted")
	}
}

func TestPathEventsFollowResolutionAcrossChanges(t *testing.T) {
	bus := events.New()
	r, table, _ := harness(t, Table{}.WithMode(&ExitMode{}), Runtime{Overlay: steeredOverlay, Sessions: func() int { return 1 }, Events: bus})
	other := steeredSource.Next()
	exit := netip.PrefixFrom(exitSID, 128)
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	table.Set(netip.PrefixFrom(steeredSource, 128), exit, learned)
	table.Set(netip.PrefixFrom(other, 128), exit, learned)

	seen := 0
	adopt := func(step string, want PathStatus, wantEvents ...string) *PathStatus {
		t.Helper()
		next := Table{}.WithExit(&ExitMode{}, want.Source, slices.Clone(want.SIDs), false, 0)
		adoptStatusTable(t, r, next)
		if _, err := r.reconcileTurn(); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		path := r.Stats().Path
		checkSteeredSnapshot(t, step, path, want)
		recorded := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.path" }, 0)
		var got []string
		for _, event := range recorded[seen:] {
			got = append(got, event.Attrs["state"]+" "+event.Attrs["segment"]+" "+event.Attrs["verdict"]+" "+event.Attrs["installed"])
		}
		seen = len(recorded)
		if !slices.Equal(got, wantEvents) {
			t.Fatalf("%s: kernel.path went out as %q, want %q", step, got, wantEvents)
		}
		return path
	}

	sids := []netip.Addr{waypointSID, exitSID}
	up := PathStatus{SIDs: sids, Source: steeredSource, Installed: []Family{FamilyIPv4, FamilyIPv6}}
	first := adopt("selected source", up, "up   ipv4 ipv6")
	second := up
	second.Source = other
	adopt("another matching source", second)
	checkSteeredSnapshot(t, "original source after replacement", first, up)
	missing := PathStatus{SIDs: sids, Source: other.Next(), Down: exitSID, Verdict: "no route"}
	down := adopt("unmatched source", missing, "down "+exitSID.String()+" no route none")
	adopt("original source restored", up, "up   ipv4 ipv6")
	checkSteeredSnapshot(t, "unmatched source after recovery", down, missing)

	short := up
	short.SIDs = []netip.Addr{exitSID}
	adopt("same state on a shorter path", short)
	checkSteeredSnapshot(t, "original path after shortening", first, up)
	table.Remove(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128))
	ordered := PathStatus{SIDs: []netip.Addr{waypointSID, ownSID, exitSID}, Source: steeredSource, Down: waypointSID, Verdict: "no route"}
	previous := adopt("two missing waypoints", ordered, "down "+waypointSID.String()+" no route none")
	swapped := PathStatus{SIDs: []netip.Addr{ownSID, waypointSID, exitSID}, Source: steeredSource, Down: ownSID, Verdict: "no route"}
	adopt("different first failure", swapped, "down "+ownSID.String()+" no route none")
	checkSteeredSnapshot(t, "original waypoint order", previous, ordered)
}

func TestExitEventsFollowThePassesRouteWrites(t *testing.T) {
	bus := events.New()
	network := &hostNetwork{state: exitPassHost()}
	mode := &ExitMode{Forward: []string{"eth*"}}
	selected := Table{}.WithExit(mode, steeredSource, []netip.Addr{waypointSID}, false, 0)
	reconciler, _, _ := harness(t, selected, Runtime{Overlay: steeredOverlay, Network: network.read, Events: bus})
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool {
		return kind == "kernel.path" || kind == "kernel.forward" || kind == "kernel.exit"
	}, 0) {
		got = append(got, event.Kind)
	}
	if want := []string{"kernel.path", "kernel.forward", "kernel.exit", "kernel.exit"}; !slices.Equal(got, want) {
		t.Errorf("the pass recorded %v, want %v", got, want)
	}
}

func TestUnresolvedPathPublishesAfterRouteDeletesBeforeExitEvents(t *testing.T) {
	bus := events.New()
	network := &hostNetwork{state: exitPassHost()}
	network.state.IPv4.Default = DefaultRoute{}
	network.state.IPv6.Default = DefaultRoute{}
	mode := &ExitMode{Forward: []string{"eth*"}}
	selected := Table{}.WithExit(mode, steeredSource, []netip.Addr{waypointSID}, false, 0)
	table := netstack.NewRouteTable()
	table.Set(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128), learned)
	k := newRecording(t)
	r := newReconciler(selected.Normalized(),
		Runtime{Interface: "ranet0", Overlay: steeredOverlay, Network: network.read, Events: bus}, nil, table, k)
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if got := countedHeld(k.fakeKernel, steeredOverlay); !sameRules(got, steered()) {
		t.Fatalf("the resolved path holds %v, want the steered defaults", got)
	}

	var timeline []string
	seen := len(k.taken())
	watch := false
	_, sub := bus.Subscribe(func(kind, _ string, _ []slog.Attr) bool {
		if !watch || kind != "kernel.path" && kind != "kernel.forward" && kind != "kernel.exit" {
			return false
		}
		writes := k.taken()
		for _, write := range writes[seen:] {
			if write.op == "delete route" {
				timeline = append(timeline, write.op+" "+write.route.Destination.String())
			}
		}
		seen = len(writes)
		timeline = append(timeline, kind)
		return false
	}, 0)
	defer sub.Close()
	watch = true
	table.Remove(netip.Prefix{}, netip.PrefixFrom(waypointSID, 128))
	network.set(exitPassHost())
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	want := []string{"delete route 0.0.0.0/0", "delete route ::/0", "delete route " + netip.PrefixFrom(waypointSID, 128).String(), "kernel.path", "kernel.forward"}
	if !slices.Equal(timeline, want) {
		t.Errorf("the unresolved pass wrote and reported %v, want %v", timeline, want)
	}
}
