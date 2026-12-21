// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestFirstReloadDecision(t *testing.T) {
	var base Table
	var noSource netip.Addr
	source := netip.MustParseAddr("2001:db8::1")
	sids := []netip.Addr{netip.MustParseAddr("2001:db8::2")}
	otherSIDs := []netip.Addr{netip.MustParseAddr("2001:db8::3")}
	refuse := &ExitMode{Fallback: FallbackNone}
	uplink := &ExitMode{Fallback: FallbackUplink}
	forward := &ExitMode{Fallback: FallbackNone, Forward: []string{"br-*"}}

	off := base.WithExit(nil, noSource, nil, false, 1)
	none := base.WithExit(nil, noSource, nil, true, 1)
	held := base.WithExit(refuse, noSource, nil, true, 1)
	heldUplink := base.WithExit(uplink, noSource, nil, true, 1)
	auto := base.WithExit(refuse, noSource, nil, false, 1)
	autoUplink := base.WithExit(uplink, noSource, nil, false, 1)
	autoDefault := base.WithExit(&ExitMode{}, noSource, nil, false, 1)
	path := base.WithExit(refuse, source, sids, false, 1)
	pathUplink := base.WithExit(uplink, source, sids, false, 1)
	otherPath := base.WithExit(refuse, source, otherSIDs, false, 1)
	otherPolicy := base.WithExit(forward, source, sids, false, 1)

	for _, tt := range []struct {
		name                string
		requested, proposed Table
		removed, delayed    bool
	}{
		{"off stays off", off, off, false, false},
		{"add block with none", off, none, false, false},
		{"add block with auto", off, auto, false, false},
		{"none stays none", none, none, false, false},
		{"remove none", none, off, true, true},
		{"remove held", held, off, true, true},
		{"remove held uplink", heldUplink, off, true, true},
		{"remove path", path, off, true, true},
		{"remove path uplink", pathUplink, off, true, true},

		{"held to none", held, none, false, true},
		{"held uplink to none", heldUplink, none, false, false},
		{"held to held uplink", held, heldUplink, false, true},
		{"held uplink to held", heldUplink, held, false, false},
		{"held to path", held, path, false, false},
		{"path to held", path, held, false, false},
		{"path to none", path, none, false, true},
		{"path uplink to none", pathUplink, none, false, false},
		{"path to path uplink", path, pathUplink, false, true},
		{"path uplink to path", pathUplink, path, false, false},
		{"change path", path, otherPath, false, false},
		{"change policy", path, otherPolicy, false, false},

		{"none to auto", none, auto, false, false},
		{"auto to none", auto, none, false, true},
		{"auto to auto uplink", auto, autoUplink, false, true},
		{"default fallback to uplink", autoDefault, autoUplink, false, true},
		{"refuse to default fallback", auto, autoDefault, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proposed := tt.proposed
			proposed.Localize = true
			proposed.change = 2
			first, delayed := proposed.FirstForReload(tt.requested, tt.removed)
			if delayed != tt.delayed {
				t.Fatalf("delayed = %t, want %t", delayed, tt.delayed)
			}
			if !delayed && !reflect.DeepEqual(first, proposed) {
				t.Errorf("first = %+v, want %+v", first, proposed)
			}
		})
	}
}
