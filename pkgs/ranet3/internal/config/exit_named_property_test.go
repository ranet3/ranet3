// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package config

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// An empty draw writes no path. A source can still be available.
func namedPathTaken(path []netip.Addr, own netip.Addr, local bool, overlay, addresses []netip.Prefix, source netip.Addr) (bool, netip.Addr) {
	inside := func(address netip.Addr) bool {
		for _, prefix := range overlay {
			if prefix.Contains(address) {
				return true
			}
		}
		return false
	}
	v6 := false
	for _, prefix := range overlay {
		v6 = v6 || prefix.Addr().Is6()
	}
	if !source.IsValid() {
		first := slices.IndexFunc(addresses, func(address netip.Prefix) bool {
			return address.Addr().Is6() && inside(address.Addr())
		})
		if first >= 0 {
			source = addresses[first].Addr()
		}
	}
	if len(path) == 0 {
		return !local || v6, source
	}
	if !v6 || !source.IsValid() || !inside(source) {
		return false, source
	}
	seen := make(map[netip.Addr]bool)
	for i, sid := range path {
		if seen[sid] || local && sid == own && (i == 0 || i == len(path)-1) {
			return false, source
		}
		seen[sid] = true
	}
	return true, source
}

func TestNamedExitPathResolvesInOrderFromTheModelsSource(t *testing.T) {
	overlays := [][]string{{"192.0.2.0/24", "3fff::/20"}, {"192.0.2.0/24"}, {"3fff::/20"}}
	addressPool := []string{"192.0.2.2/24", "2001:db8::2/64", "3fff::2/20", "3fff::7/20", "3fff:0:0:1::5/64"}
	sources := []string{"", "3fff:b:0:100::1", "2001:db8::2"}
	own := netip.MustParseAddr("3fff:b:0:106::1")
	sids := []netip.Addr{netip.MustParseAddr("3fff:b:0:206::1"), netip.MustParseAddr("3fff:b:0:306::3"), netip.MustParseAddr("3fff:b:0:406::4"), own}
	pbt.Check(t, func(ht *hegel.T) {
		var overlay []netip.Prefix
		var border []schema.Prefix
		for _, prefix := range overlays[hegel.Draw(ht, pbt.Spanning(0, len(overlays)-1))] {
			overlay = append(overlay, netip.MustParsePrefix(prefix))
			border = append(border, schema.MustPrefix(prefix))
		}
		var addresses []netip.Prefix
		var written []schema.Prefix
		for _, address := range pbt.Subset(ht, addressPool, 0, len(addressPool)) {
			addresses = append(addresses, netip.MustParsePrefix(address))
			written = append(written, schema.MustPrefix(address))
		}
		var path []netip.Addr
		var segments []schema.Addr
		for range hegel.Draw(ht, pbt.Spanning(0, 4)) {
			sid := hegel.Draw(ht, hegel.SampledFrom(sids))
			path = append(path, sid)
			segments = append(segments, schema.AddrFrom(sid))
		}
		local := hegel.Draw(ht, hegel.Booleans())
		source := sources[hegel.Draw(ht, pbt.Spanning(0, len(sources)-1))]

		cfg := Config{
			Node:    identity.MustParse("example/laptop"),
			Auth:    Auth{Keys: []string{"key.pem"}, Trust: "trust.json"},
			Link:    Link{Port: 13000, Endpoints: []Endpoint{{Serial: "0", Family: "ip4"}}},
			Dial:    Dial{To: []identity.Identity{identity.MustParse("example/gateway")}},
			Overlay: border,
			Cap: Caps{
				Table: &kernel.Table{Addresses: written},
				Exit:  &exitchoice.File{},
			},
		}
		if len(segments) != 0 {
			name := "Main"
			cfg.Cap.Exit.Paths = map[string][]schema.Addr{name: segments}
			cfg.Cap.Exit.Default = &name
		}
		var written6 netip.Addr
		if source != "" || local {
			cfg.Cap.Segment = &srv6.Segments{}
			if source != "" {
				written6 = netip.MustParseAddr(source)
				cfg.Cap.Segment.Source = schema.AddrFrom(written6)
			}
			if local {
				cfg.Cap.Segment.Local = []srv6.Segment{{SID: schema.AddrFrom(own), Behavior: srv6.BehaviorEnd}}
			}
		}
		taken, wantSource := namedPathTaken(path, own, local, overlay, addresses, written6)
		wantTable := &kernel.Table{Addresses: slices.Clone(written)}
		err := cfg.Validate()
		if (err == nil) != taken {
			ht.Fatalf("overlay %v, addresses %v, source %q, local %t, path %v: validation returned %v, model accepts %t", overlay, addresses, source, local, path, err, taken)
		}
		if !taken {
			return
		}
		available := cfg.ExitSource()
		if available != wantSource {
			ht.Fatalf("overlay %v, addresses %v, source %q, path %v: exit source is %s, want %s", overlay, addresses, source, path, available, wantSource)
		}
		want := exitchoice.Resolution{State: "none"}
		if len(path) != 0 {
			want = exitchoice.Resolution{State: "path", Name: "Main", SIDs: path}
		}
		resolved, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil)
		if err != nil || !reflect.DeepEqual(resolved, want) {
			ht.Fatalf("exit resolved to %+v (%v), want %+v", resolved, err, want)
		}
		if table := cfg.WrittenTable(); table == cfg.Cap.Table || !reflect.DeepEqual(table, wantTable) || !reflect.DeepEqual(cfg.Cap.Table, wantTable) {
			ht.Fatalf("written table %+v, cap.table %+v, want separate copies of %+v", table, cfg.Cap.Table, wantTable)
		}
		_, steering, err := cfg.Segments().Tables(cfg.Overlay)
		if err != nil {
			ht.Fatal(err)
		}
		if steering.Default() != nil || steering.RefusesDefault() || steering.Overhead() != 0 {
			ht.Fatalf("explicit steering has default %+v, refusal %t and overhead %d", steering.Default(), steering.RefusesDefault(), steering.Overhead())
		}
		if len(resolved.SIDs) == 0 {
			return
		}
		selected, err := steering.WithDefault(available, resolved.SIDs)
		if err != nil {
			ht.Fatal(err)
		}
		if policy := selected.Default(); policy == nil || policy.Source != wantSource || !slices.Equal(policy.Path, path) {
			ht.Fatalf("default policy is %+v, want %v from %s", policy, path, wantSource)
		}
		if overhead := 40 + 8 + 16*len(path); selected.Overhead() != overhead {
			ht.Fatalf("a path of %d segments costs the device %d bytes, want %d", len(path), selected.Overhead(), overhead)
		}
	})
}
