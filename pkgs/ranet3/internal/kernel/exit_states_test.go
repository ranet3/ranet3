// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestTableReplacesExit(t *testing.T) {
	source := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	other := source.Next()
	end := other.Next()
	first := end.Next()
	second := first.Next()
	own := netip.PrefixFrom(source, 128)
	written := Table{ID: 100, Proto: 99, Localize: true, ownAnnounced: []netip.Prefix{own}}

	type state struct {
		mode    *ExitMode
		path    exitPath
		decline bool
		change  uint64
		steers  bool
		writes  bool
	}
	check := func(name string, before, after Table, want state) {
		t.Run(name, func(t *testing.T) {
			got := after
			for n := 0; n <= 2; n++ {
				if n != 0 {
					got = got.Normalized()
				}
				if mode := got.Mode(); !reflect.DeepEqual(mode, want.mode) {
					t.Errorf("after %d normalizations mode is %+v, want %+v", n, mode, want.mode)
				}
				if got.path.source != want.path.source {
					t.Errorf("after %d normalizations source is %v, want %v", n, got.path.source, want.path.source)
				}
				if !slices.Equal(got.path.sids, want.path.sids) {
					t.Errorf("after %d normalizations SIDs are %v, want %v", n, got.path.sids, want.path.sids)
				}
				if n != 0 && want.path.sids == nil && got.path.sids != nil {
					t.Errorf("after %d normalizations SIDs are %v, want nil", n, got.path.sids)
				}
				if got.decline != want.decline {
					t.Errorf("after %d normalizations decline is %t, want %t", n, got.decline, want.decline)
				}
				if got.change != want.change {
					t.Errorf("after %d normalizations change is %d, want %d", n, got.change, want.change)
				}
				if steers := got.steers(); steers != want.steers {
					t.Errorf("after %d normalizations steers is %t, want %t", n, steers, want.steers)
				}
				if writes := got.writesFallback(); writes != want.writes {
					t.Errorf("after %d normalizations writesFallback is %t, want %t", n, writes, want.writes)
				}
				if got.ID != written.ID || got.Proto != written.Proto || !got.Localize || !slices.Equal(got.ownAnnounced, []netip.Prefix{own}) {
					t.Errorf("after %d normalizations the exit changed table settings to id %d, proto %d, localize %t, announcements %v", n, got.ID, got.Proto, got.Localize, got.ownAnnounced)
				}
			}
			if field := before.Unreloadable(after); field != "" {
				t.Errorf("replacing the exit requires a restart for %q", field)
			}
			if field := after.Unreloadable(before); field != "" {
				t.Errorf("restoring the exit requires a restart for %q", field)
			}
		})
	}

	var absent netip.Addr
	path := written.WithExit(&ExitMode{}, source, []netip.Addr{first, second, end}, false, 1)
	full := exitPath{source: source, sids: []netip.Addr{first, second, end}}
	check("initial", written, path, state{mode: &ExitMode{}, path: full, change: 1, steers: true, writes: true})
	off := path.WithExit(nil, absent, nil, false, 2)
	check("off", path, off, state{change: 2})
	none := path.WithExit(nil, absent, nil, true, 3)
	check("none", path, none, state{decline: true, change: 3})
	check("clear_again", none, none.WithExit(nil, absent, nil, true, 1<<32+3), state{decline: true, change: 1<<32 + 3})
	check("unstamped", none, none.WithExit(nil, absent, nil, false, 0), state{})

	held := path.WithExit(&ExitMode{Fallback: FallbackNone, Forward: []string{"br-*"}, Inbound: []string{"443/tcp"}}, absent, nil, true, 4)
	check("held_policy", path, held, state{
		mode:    &ExitMode{Fallback: FallbackNone, Forward: []string{"br-*"}, Inbound: []string{"443/tcp"}},
		decline: true, change: 4, writes: true,
	})
	for _, tc := range []struct {
		name     string
		fallback Fallback
		writes   bool
	}{
		{"omitted", "", true},
		{"none", FallbackNone, true},
		{"uplink", FallbackUplink, false},
	} {
		mode := &ExitMode{Fallback: tc.fallback}
		want := &ExitMode{Fallback: tc.fallback}
		check("auto/"+tc.name, path, path.WithExit(mode, absent, nil, false, 5),
			state{mode: want, change: 5, writes: tc.writes})
		check("held/"+tc.name, path, path.WithExit(mode, absent, nil, true, 6),
			state{mode: want, decline: true, change: 6, writes: tc.writes})
		check("path/"+tc.name, held, held.WithExit(mode, source, []netip.Addr{first, second, end}, false, 7),
			state{mode: want, path: full, change: 7, steers: true, writes: tc.writes})
		check("list/"+tc.name, path, path.WithExit(mode, source, []netip.Addr{second, end}, false, 8),
			state{mode: want, path: exitPath{source: source, sids: []netip.Addr{second, end}}, change: 8, steers: true, writes: tc.writes})
	}

	check("source_only", path, path.WithExit(&ExitMode{}, other, []netip.Addr{first, second, end}, false, 1),
		state{mode: &ExitMode{}, path: exitPath{source: other, sids: []netip.Addr{first, second, end}}, change: 1, steers: true, writes: true})
	check("identity_only", path, path.WithExit(&ExitMode{}, source, []netip.Addr{first, second, end}, false, 9),
		state{mode: &ExitMode{}, path: full, change: 9, steers: true, writes: true})
	check("empty", path, path.WithExit(&ExitMode{}, absent, []netip.Addr{}, false, 10),
		state{mode: &ExitMode{}, change: 10, writes: true})
	check("path_to_off", path, path.WithMode(nil), state{})
	check("path_to_auto", path, path.WithMode(&ExitMode{Fallback: FallbackUplink}), state{mode: &ExitMode{Fallback: FallbackUplink}})
	check("held_to_off", held, held.WithMode(nil), state{})
	check("held_to_auto", held, held.WithMode(&ExitMode{}), state{mode: &ExitMode{}, writes: true})

	changed := off
	changed.ID = 101
	if field := path.Unreloadable(changed); field != "id" {
		t.Errorf("changing the table id with the exit requires a restart for %q, want id", field)
	}
	changed = off
	changed.Proto = 100
	if field := path.Unreloadable(changed); field != "proto" {
		t.Errorf("changing the protocol with the exit requires a restart for %q, want proto", field)
	}
}
