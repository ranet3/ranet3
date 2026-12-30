// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestCompareExitPath(t *testing.T) {
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	east := "east"
	file := &exitchoice.File{
		Default: &east,
		Paths: map[string][]schema.Addr{
			"east": {{Addr: b}, {Addr: a}, {Addr: c}},
			"west": {{Addr: b}, {Addr: a}, {Addr: c}},
		},
	}
	prepare := func(cfg *config.Config, saved *exitchoice.Choice, state, name string) *srv6.SteerTable {
		t.Helper()
		s, err := prepareExit(cfg, saved, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		if s.resolution.State != state || s.resolution.Name != name {
			t.Fatalf("got %q %q, want %q %q", s.resolution.State, s.resolution.Name, state, name)
		}
		return s.steering
	}

	cfg := prepareExitMatrixConfig(file)
	named := prepare(cfg, nil, "path", east)
	alias := prepare(cfg, &exitchoice.Choice{Kind: "path", Name: "west"}, "path", "west")
	list := prepare(cfg, &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{b, a, c}}, "list", "")
	cleared := prepare(cfg, &exitchoice.Choice{Kind: "clear"}, "none", "")
	refused := prepare(cfg, &exitchoice.Choice{Kind: "path", Name: "lost"}, "held", "")
	held := prepare(cfg, &exitchoice.Choice{Kind: "path", Name: "gone"}, "held", "")

	moved := prepareExitMatrixConfig(file)
	slices.Reverse(moved.Cap.Table.Addresses)
	other := prepare(moved, nil, "path", east)
	first, second := named.Default(), other.Default()
	if first == nil || second == nil || first.Source == second.Source || !slices.Equal(first.Path, second.Path) {
		t.Fatal("expected only the outer source to change")
	}

	path := func(sids ...netip.Addr) *srv6.SteerTable {
		t.Helper()
		return compareExitPathDefault(t, nil, cfg.ExitSource(), sids)
	}
	short := path(b, a)
	repeated := path(b, a, a)

	for _, tc := range []struct {
		name              string
		left, right       *srv6.SteerTable
		samePath, sameTUN bool
	}{
		{"nil", nil, nil, true, true},
		{"no exit chosen", nil, cleared, true, true},
		{"refusal", nil, refused, true, false},
		{"both refuse", refused, held, true, true},
		{"added path", nil, named, false, false},
		{"replaced refusal", refused, named, false, false},
		{"alias", named, alias, true, true},
		{"saved list", named, list, true, true},
		{"outer source", named, other, false, false},
		{"SID order", named, path(a, b, c), false, false},
		{"middle SID", named, path(b, prepareExitMatrixAddr(5), c), false, false},
		{"prefix", named, short, false, false},
		{"repeated SID", short, repeated, false, false},
		{"multiplicity", repeated, path(b, b, a), false, false},
		{"equal repeats", repeated, path(b, a, a), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compareExitPathPair(t, tc.left, tc.right, tc.samePath, tc.sameTUN)
		})
	}
}

func compareExitPathDefault(t *testing.T, base *srv6.SteerTable, source netip.Addr, path []netip.Addr) *srv6.SteerTable {
	t.Helper()
	s, err := base.WithDefault(source, path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func compareExitPathPair(t *testing.T, a, b *srv6.SteerTable, wantPath, wantTUN bool) {
	t.Helper()
	snapshot := func(s *srv6.SteerTable) []netip.Addr {
		if p := s.Default(); p != nil {
			return append([]netip.Addr{p.Source}, p.Path...)
		}
		return nil
	}
	left, right := snapshot(a), snapshot(b)
	refuseA, refuseB := a.RefusesDefault(), b.RefusesDefault()
	check := func(name string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %t, want %t", name, got, want)
		}
		if !slices.Equal(snapshot(a), left) || !slices.Equal(snapshot(b), right) ||
			a.RefusesDefault() != refuseA || b.RefusesDefault() != refuseB {
			t.Fatalf("%s changed its inputs", name)
		}
	}
	check("sameExitPath", sameExitPath(a, b), wantPath)
	check("sameExitPath reversed", sameExitPath(b, a), wantPath)
	check("sameSteeringDefault", sameSteeringDefault(a, b), wantTUN)
	check("sameSteeringDefault reversed", sameSteeringDefault(b, a), wantTUN)
}

func TestCompareExitPathExplicit(t *testing.T) {
	cfg := prepareExitMatrixConfig(nil)
	source := cfg.ExitSource()
	segments := srv6.Segments{
		Source: schema.Addr{Addr: source},
		Steer: []srv6.Steer{{
			To:  schema.Prefix{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(8), 128)},
			Via: []schema.Addr{{Addr: prepareExitMatrixAddr(6)}, {Addr: prepareExitMatrixAddr(7)}},
		}},
	}

	_, explicit, err := segments.Tables(cfg.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	if explicit == nil || explicit.Default() != nil || explicit.RefusesDefault() {
		t.Fatal("expected explicit steering without a default")
	}
	mtu := cfg.Link.SessionMTU()
	if got, err := steeredMTU(mtu, explicit); err != nil || got >= mtu {
		t.Fatalf("expected an explicit steering entry, got MTU %d from %d, err %v", got, mtu, err)
	}

	sid := prepareExitMatrixAddr(2)
	plain := compareExitPathDefault(t, nil, source, []netip.Addr{sid})
	combined := compareExitPathDefault(t, explicit, source, []netip.Addr{sid})
	compareExitPathPair(t, nil, explicit, true, true)
	compareExitPathPair(t, plain, combined, true, true)
	compareExitPathPair(t, explicit, combined, false, false)
	compareExitPathPair(t, explicit, combined.WithRefusal(), true, false)
}
