// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestDevicePlanLocalTables(t *testing.T) {
	addr := prepareExitMatrixAddr
	source, dst := addr(9), addr(8)
	east, west := addr(2), addr(3)
	first, replacement := addr(4), addr(5)
	makeConfig := func(change func(*config.Config)) *config.Config {
		name := "east"
		cfg := prepareExitMatrixConfig(&exitchoice.File{
			Paths:   map[string][]schema.Addr{"east": {{Addr: east}}},
			Default: &name,
		})
		cfg.Overlay = append(cfg.Overlay, schema.Prefix{Prefix: netip.MustParsePrefix("2001:db8:1::/64")})
		cfg.Cap.Segment = &srv6.Segments{
			Source: schema.Addr{Addr: source},
			Local:  []srv6.Segment{{SID: schema.Addr{Addr: addr(6)}, Behavior: srv6.BehaviorEnd}},
			Steer: []srv6.Steer{{
				To:  schema.Prefix{Prefix: netip.PrefixFrom(dst, 128)},
				Via: []schema.Addr{{Addr: first}},
			}},
		}
		if change != nil {
			change(cfg)
		}
		return cfg
	}
	replace := func(cfg *config.Config) {
		cfg.Cap.Segment.Steer[0].Via[0].Addr = replacement
	}

	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		wait   bool
		tables bool
	}{
		{name: "unchanged"},
		{name: "explicit path", change: replace, tables: true},
		{name: "pending default", wait: true},
		{name: "explicit path with pending default", change: replace, wait: true, tables: true},
		{name: "local SID", tables: true, change: func(cfg *config.Config) {
			cfg.Cap.Segment.Local[0].SID.Addr = addr(7)
		}},
		{name: "last local SID removed", tables: true, change: func(cfg *config.Config) {
			cfg.Cap.Segment.Local = nil
		}},
		{name: "overlay prefix", tables: true, change: func(cfg *config.Config) {
			cfg.Overlay[1].Prefix = netip.MustParsePrefix("2001:db8:2::/64")
		}},
		{name: "overlay order", change: func(cfg *config.Config) {
			slices.Reverse(cfg.Overlay)
		}},
		{name: "inherited source repeated", change: func(cfg *config.Config) {
			cfg.Cap.Segment.Steer[0].Source = cfg.Cap.Segment.Source
		}},
		{name: "unused exit path", change: func(cfg *config.Config) {
			cfg.Cap.Exit.Paths["west"] = []schema.Addr{{Addr: west}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := makeConfig(nil), makeConfig(tc.change)
			wantVia := next.Cap.Segment.Steer[0].Via[0].Addr
			wantDefault := east
			var saved *exitchoice.Choice
			if tc.wait {
				saved = &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{west}}
				wantDefault = west
			}
			current, err := prepareExit(old, saved, nil, 1)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := prepareExit(next, nil, nil, 2)
			if err != nil {
				t.Fatal(err)
			}
			if (selected.local == nil) != (len(next.Cap.Segment.Local) == 0) {
				t.Fatal("prepared local table disagrees with configured segments")
			}
			mtu := old.Link.SessionMTU() - srv6.Overhead(1)
			p, err := planTUN(old, next, selected, current.steering, mtu, tc.wait, func() error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			if p.from != mtu || p.to != mtu || p.final != mtu {
				t.Errorf("MTUs = %d, %d, %d, want all %d", p.from, p.to, p.final, mtu)
			}
			if p.tables != tc.tables {
				t.Errorf("tables = %t, want %t", p.tables, tc.tables)
			}
			if tc.tables && p.segments != selected.local {
				t.Error("rebuild did not use the prepared local table")
			}
			if !tc.tables && p.segments != nil {
				t.Error("unexpected local table without a rebuild")
			}
			check := func(label string, policy *srv6.Policy, hop netip.Addr) {
				t.Helper()
				if policy == nil {
					t.Errorf("missing %s", label)
				} else if policy.Source != source || !slices.Equal(policy.Path, []netip.Addr{hop}) {
					t.Errorf("%s = %v via %v, want %v via %v", label, policy.Source, policy.Path, source, hop)
				}
			}
			check("first default", p.steering.Default(), wantDefault)
			check("first entry", p.steering.Lookup(source, dst), wantVia)
			check("installed default", current.steering.Default(), wantDefault)
			check("installed entry", current.steering.Lookup(source, dst), first)
			check("proposed default", selected.steering.Default(), east)
			check("proposed entry", selected.steering.Lookup(source, dst), wantVia)
			if !reflect.DeepEqual(old, makeConfig(nil)) || !reflect.DeepEqual(next, makeConfig(tc.change)) {
				t.Error("reload changed its input configuration")
			}
		})
	}
}

func TestDevicePlanLocalNilTables(t *testing.T) {
	old, next := prepareExitMatrixConfig(nil), prepareExitMatrixConfig(nil)
	selected, err := prepareExit(next, nil, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	mtu := old.Link.SessionMTU()
	p, err := planTUN(old, next, selected, nil, mtu, false, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if p.tables || p.segments != nil || p.steering != nil {
		t.Error("unchanged empty configuration produced tables")
	}
	if p.from != mtu || p.to != mtu || p.final != mtu {
		t.Errorf("MTUs = %d, %d, %d, want all %d", p.from, p.to, p.final, mtu)
	}
}
