// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestAdoptPublishesEachExitChange(t *testing.T) {
	written := Table{ID: 100}
	r, _, _ := harness(t, written, Runtime{Overlay: steeredOverlay, Sessions: func() int { return 1 }})
	want := written.Normalized()
	check := func(when string) {
		t.Helper()
		got := r.Table()
		if got.change != want.change {
			t.Fatalf("%s got change %d, want %d", when, got.change, want.change)
		}
		if !reflect.DeepEqual(got.path, want.path) {
			t.Fatalf("%s got path %v from %v, want %v from %v", when, got.path.sids, got.path.source, want.path.sids, want.path.source)
		}
		if !reflect.DeepEqual(got.Mode(), want.Mode()) || got.decline != want.decline {
			t.Fatalf("%s got mode %+v and decline %t, want %+v and %t", when, got.Mode(), got.decline, want.Mode(), want.decline)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s got table %+v, want %+v", when, got, want)
		}
	}
	adopt := func(change uint64, mode *ExitMode, source netip.Addr, sids []netip.Addr, decline bool) {
		t.Helper()
		next := written.WithExit(mode, source, sids, decline, change)
		if err := r.setTable(next, steeredOverlay, nil); err != nil {
			t.Fatalf("SetTable rejected change %d with %v", change, err)
		}
		check("before adoption")
		if !r.adopt() {
			t.Fatalf("change %d was not adopted", change)
		}
		want.mode, want.decline, want.change = mode, decline, change
		want.path = exitPath{source: source, sids: sids}
		check("after adoption")
	}

	mode := &ExitMode{Fallback: FallbackUplink}
	sids := []netip.Addr{waypointSID, exitSID}
	adopt(1, mode, steeredSource, sids, false)
	adopt(2, mode, steeredSource, sids, false)
	adopt(3, mode, steeredSource.Next(), sids, false)

	rejected := written.WithExit(nil, netip.Addr{}, nil, true, 4)
	rejected.ID++
	const restart = "kernel: cap.table id changed, restart to apply"
	if err := r.setTable(rejected, steeredOverlay, nil); err == nil || err.Error() != restart {
		t.Fatalf("changing the table ID returned %v, want %q", err, restart)
	}
	check("after rejection")
	if r.adopt() {
		t.Fatal("the rejected table was adopted")
	}
	check("after attempting to adopt the rejected table")

	adopt(4, nil, netip.Addr{}, nil, true)
	adopt(5, nil, netip.Addr{}, nil, false)
}
