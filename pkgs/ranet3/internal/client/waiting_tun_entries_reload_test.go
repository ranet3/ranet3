// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func waitingTUNEntriesPolicy(t *testing.T, name string, got *srv6.Policy, source netip.Addr, path ...netip.Addr) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: missing policy", name)
	}
	if got.Source != source || !slices.Equal(got.Path, path) {
		t.Fatalf("%s = %v via %v, want %v via %v", name, got.Source, got.Path, source, path)
	}
}

func TestWaitingTUNEntriesReplace(t *testing.T) {
	addr := prepareExitMatrixAddr
	host := func(ip netip.Addr) schema.Prefix {
		return schema.Prefix{Prefix: netip.PrefixFrom(ip, 128)}
	}
	a, b, c := addr(2), addr(3), addr(4)
	oldSource, newSource := addr(5), addr(6)
	from, removed, changed, added := addr(10), addr(11), addr(12), addr(13)
	old, err := srv6.NewSteerTable([]srv6.Steer{
		{To: host(removed), Via: []schema.Addr{{Addr: c}}},
		{To: host(changed), Via: []schema.Addr{{Addr: b}, {Addr: c}}},
	}, schema.Addr{Addr: oldSource})
	if err != nil {
		t.Fatal(err)
	}
	current, err := old.WithDefault(addr(1), []netip.Addr{a, b})
	if err != nil {
		t.Fatal(err)
	}

	cfg := prepareExitMatrixConfig(&exitchoice.File{})
	cfg.Cap.Segment = &srv6.Segments{
		Local: []srv6.Segment{{SID: schema.Addr{Addr: addr(8)}, Behavior: srv6.BehaviorEnd}},
		Steer: []srv6.Steer{
			{To: host(changed), Source: schema.Addr{Addr: newSource}, Via: []schema.Addr{{Addr: a}}},
			{
				From:   host(from),
				To:     host(added),
				Source: schema.Addr{Addr: addr(7)},
				Via:    []schema.Addr{{Addr: c}, {Addr: b}, {Addr: a}},
			},
		},
	}
	local, err := srv6.NewLocalTable(cfg.Cap.Segment.Local, cfg.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	saved := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{b, a}}
	next, err := prepareExit(cfg, saved, nil, 1)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		applied *srv6.SteerTable
		refuse  bool
	}{
		{"path", current, false},
		{"refusal", old.WithRefusal(), true},
		{"entries only", old, false},
		{"empty", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			largest := cfg.Link.SessionMTU()
			waiting, mtu, final, err := next.waitingTUN(tc.applied, largest)
			if err != nil {
				t.Fatal(err)
			}
			want := largest - srv6.Overhead(3)
			if mtu != want || final != want {
				t.Errorf("waiting and final MTU = %d and %d, want both %d", mtu, final, want)
			}
			check := func(name string, table *srv6.SteerTable) {
				t.Helper()
				if p := table.Lookup(from, removed); p != nil {
					t.Errorf("%s kept removed rule %v", name, p)
				}
				waitingTUNEntriesPolicy(t, name+" changed", table.Lookup(from, changed), newSource, a)
				waitingTUNEntriesPolicy(t, name+" added", table.Lookup(from, added), addr(7), c, b, a)
				if p := table.Lookup(addr(14), added); p != nil {
					t.Errorf("%s matched another source with %v", name, p)
				}
			}
			check("waiting", waiting)
			check("entries", next.entries)
			check("final", next.steering)
			if next.entries.Default() != nil || next.entries.RefusesDefault() {
				t.Error("explicit entries acquired a default or refusal")
			}
			if next.local == nil || !reflect.DeepEqual(next.local, local) {
				t.Error("local segments changed")
			}
			waitingTUNEntriesPolicy(t, "final default", next.steering.Default(), addr(9), b, a)
			if got := waiting.RefusesDefault(); got != tc.refuse {
				t.Errorf("waiting refusal = %t, want %t", got, tc.refuse)
			}
			if tc.applied.RefusesDefault() != tc.refuse || next.steering.RefusesDefault() {
				t.Error("refusal changed on an input table")
			}
			if tc.applied != nil {
				waitingTUNEntriesPolicy(t, "applied removed", tc.applied.Lookup(from, removed), oldSource, c)
				waitingTUNEntriesPolicy(t, "applied changed", tc.applied.Lookup(from, changed), oldSource, b, c)
				if p := tc.applied.Lookup(from, added); p != nil {
					t.Errorf("applied table acquired %v", p)
				}
			}
			if tc.applied == current {
				waitingTUNEntriesPolicy(t, "applied default", current.Default(), addr(1), a, b)
				waitingTUNEntriesPolicy(t, "waiting default", waiting.Default(), addr(1), a, b)
				if &current.Default().Path[0] == &waiting.Default().Path[0] {
					t.Error("waiting default shares the applied path")
				}
			} else if tc.applied.Default() != nil || waiting.Default() != nil {
				t.Error("unexpected path before publication")
			}
		})
	}

	t.Run("remove all entries", func(t *testing.T) {
		cfg := prepareExitMatrixConfig(nil)
		cleared, err := prepareExit(cfg, nil, nil, 2)
		if err != nil {
			t.Fatal(err)
		}
		largest := cfg.Link.SessionMTU()
		waiting, mtu, final, err := cleared.waitingTUN(next.steering, largest)
		if err != nil {
			t.Fatal(err)
		}
		for _, dst := range []netip.Addr{changed, added} {
			if waiting.Lookup(from, dst) != nil || cleared.steering.Lookup(from, dst) != nil {
				t.Errorf("kept explicit rule for %v", dst)
			}
		}
		waitingTUNEntriesPolicy(t, "waiting default", waiting.Default(), addr(9), b, a)
		if want := largest - srv6.Overhead(2); mtu != want || final != largest {
			t.Errorf("waiting and final MTU = %d and %d, want %d and %d", mtu, final, want, largest)
		}
	})
}

func TestWaitingTUNEntriesLimits(t *testing.T) {
	addr := prepareExitMatrixAddr
	a, b, c := addr(2), addr(3), addr(4)
	from, to := addr(10), addr(11)
	prepare := func(file *exitchoice.File, saved *exitchoice.Choice, largest int) exitSelection {
		t.Helper()
		cfg := prepareExitMatrixConfig(file)
		cfg.Link.MTU = uint16(largest)
		cfg.Cap.Segment = &srv6.Segments{
			Source: schema.Addr{Addr: addr(5)},
			Steer: []srv6.Steer{{
				To:  schema.Prefix{Prefix: netip.PrefixFrom(to, 128)},
				Via: []schema.Addr{{Addr: b}, {Addr: a}},
			}},
		}
		next, err := prepareExit(cfg, saved, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}

	var empty *srv6.SteerTable
	current, err := empty.WithDefault(addr(1), []netip.Addr{a, b, c})
	if err != nil {
		t.Fatal(err)
	}
	limit := srv6.MinimumIPv6MTU + srv6.Overhead(3)
	for _, largest := range []int{limit, limit - 1} {
		next := prepare(&exitchoice.File{}, &exitchoice.Choice{Kind: "path", Name: "removed"}, largest)
		waiting, mtu, final, err := next.waitingTUN(current, largest)
		if err != nil {
			t.Fatal(err)
		}
		waitingTUNEntriesPolicy(t, "waiting entry", waiting.Lookup(from, to), addr(5), b, a)
		waitingTUNEntriesPolicy(t, "explicit entry", next.entries.Lookup(from, to), addr(5), b, a)
		waitingTUNEntriesPolicy(t, "final entry", next.steering.Lookup(from, to), addr(5), b, a)
		if next.entries.Default() != nil || next.entries.RefusesDefault() {
			t.Error("explicit entries acquired a default or refusal")
		}
		if next.steering.Default() != nil || !next.steering.RefusesDefault() {
			t.Error("final steering lost its refusal")
		}
		wantFinal := largest - srv6.Overhead(2)
		wantMTU := wantFinal
		if largest == limit {
			waitingTUNEntriesPolicy(t, "waiting default", waiting.Default(), addr(1), a, b, c)
			if waiting.RefusesDefault() {
				t.Error("refused a default that fits")
			}
			wantMTU = largest - srv6.Overhead(3)
		} else if waiting.Default() != nil || !waiting.RefusesDefault() {
			t.Error("missing refusal for oversized applied default")
		}
		if mtu != wantMTU || final != wantFinal {
			t.Errorf("at %d, waiting and final MTU = %d and %d, want %d and %d", largest, mtu, final, wantMTU, wantFinal)
		}
		waitingTUNEntriesPolicy(t, "applied default", current.Default(), addr(1), a, b, c)
	}

	tooSmall := srv6.MinimumIPv6MTU + srv6.Overhead(2) - 1
	next := prepare(nil, nil, tooSmall)
	waiting, mtu, final, err := next.waitingTUN(nil, tooSmall)
	if err == nil || waiting != nil || mtu != 0 || final != 0 {
		t.Errorf("oversized entry returned %v, %d, %d, %v, want nil, 0, 0 and an error", waiting, mtu, final, err)
	}
	waitingTUNEntriesPolicy(t, "explicit entry", next.entries.Lookup(from, to), addr(5), b, a)
	waitingTUNEntriesPolicy(t, "final entry", next.steering.Lookup(from, to), addr(5), b, a)
}
