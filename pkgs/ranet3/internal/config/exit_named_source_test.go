// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestNamedExitPathSourceSurvivesClear(t *testing.T) {
	path := []string{"3fff:b:0:306::3", "3fff:b:0:206::1"}
	main := exitchoice.Resolution{
		State: "path",
		Name:  "Main",
		SIDs:  []netip.Addr{netip.MustParseAddr(path[0]), netip.MustParseAddr(path[1])},
	}
	tableSource := netip.MustParseAddr("3fff::2")
	segmentSource := netip.MustParseAddr("3fff:b:0:100::1")
	extra := netip.PrefixFrom(segmentSource, segmentSource.BitLen()).String()
	last := namedPathFixture(path...)
	last.addresses = append(last.addresses, extra)
	first := namedPathFixture(path...)
	first.addresses = append([]string{extra}, first.addresses...)
	withSegmentSource := namedPathFixture(path...)
	withSegmentSource.source = "3fff:b:0:100::1"
	for _, c := range []struct {
		name   string
		node   namedPathNode
		source netip.Addr
	}{
		{"table default", namedPathFixture(path...), tableSource},
		{"extra address last", last, tableSource},
		{"extra address first", first, segmentSource},
		{"segment override", withSegmentSource, segmentSource},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := loadNode(t, c.node, "json")
			if err != nil {
				t.Fatal(err)
			}
			check := func(saved *exitchoice.Choice, want exitchoice.Resolution) {
				t.Helper()
				got, err := cfg.ResolveExit(cfg.Cap.Exit, saved, nil)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("saved %+v resolved to %+v (%v), want %+v", saved, got, err, want)
				}
				if source := cfg.ExitSource(); source != c.source {
					t.Errorf("exit source with %s is %s, want %s", got.State, source, c.source)
				}
				if table := cfg.WrittenTable(); table == nil || table == cfg.Cap.Table || !reflect.DeepEqual(table, cfg.Cap.Table) {
					t.Errorf("written table with %s is not a copy of cap.table", got.State)
				}
			}
			check(nil, main)
			clear := exitchoice.Choice{Kind: "clear"}
			if err := cfg.CheckExitRequest(cfg.Cap.Exit, clear, false); err != nil {
				t.Fatal(err)
			}
			check(&clear, exitchoice.Resolution{State: "none"})
			if err := cfg.CheckExitRequest(cfg.Cap.Exit, exitchoice.Choice{}, true); err != nil {
				t.Fatal(err)
			}
			check(nil, main)
		})
	}
}

func TestSavedExitListLosesAndRegainsItsSource(t *testing.T) {
	base, err := loadNode(t, namedPathFixture("3fff:b:0:306::3"), "json")
	if err != nil {
		t.Fatal(err)
	}
	sid := netip.MustParseAddr("3fff:b:0:306::3")
	saved := exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{sid}}
	list := exitchoice.Resolution{State: "list", SIDs: []netip.Addr{sid}}
	check := func(table *kernel.Table, source netip.Addr, refusal string, want exitchoice.Resolution) {
		t.Helper()
		cfg := *base
		cfg.Cap.Table = table
		cfg.Cap.Exit = &exitchoice.File{}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if got := cfg.ExitSource(); got != source {
			t.Errorf("exit source is %s, want %s", got, source)
		}
		err := cfg.CheckExitRequest(cfg.Cap.Exit, saved, false)
		if refusal == "" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || err.Error() != refusal {
			t.Errorf("list request returned %v, want %q", err, refusal)
		}
		got, err := cfg.ResolveExit(cfg.Cap.Exit, &saved, nil)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("saved list resolved to %+v (%v), want %+v", got, err, want)
		}
	}
	source := netip.MustParseAddr("3fff::2")
	check(base.Cap.Table, source, "", list)
	check(&kernel.Table{}, netip.Addr{}, "exit path needs cap.segment source or an IPv6 cap.table address inside overlay",
		exitchoice.Resolution{State: "held", Reason: "path no longer valid"})
	check(base.Cap.Table, source, "", list)
}
