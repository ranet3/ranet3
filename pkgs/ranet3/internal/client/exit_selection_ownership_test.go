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
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func exitOwnershipAddr(network, host byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 7: network, 15: host})
}

func exitOwnershipPrefix(network byte) schema.Prefix {
	return schema.Prefix{Prefix: netip.PrefixFrom(exitOwnershipAddr(network, 0), 64)}
}

type exitOwnershipInputs struct {
	base, moved, uplink, off          config.Config
	short, list, clear, auto, missing exitchoice.Choice
}

func exitOwnershipFixture() exitOwnershipInputs {
	addr := exitOwnershipAddr
	prefix := exitOwnershipPrefix
	first := schema.Prefix{Prefix: netip.PrefixFrom(addr(1, 1), 128)}
	segments := &srv6.Segments{
		Source: schema.Addr{Addr: addr(1, 2)},
		Steer: []srv6.Steer{{
			From:   first,
			To:     prefix(2),
			Source: schema.Addr{Addr: addr(1, 4)},
			Via:    []schema.Addr{{Addr: addr(1, 9)}, {Addr: addr(1, 6)}},
		}},
	}
	segments.Local = slices.Grow(segments.Local, 1)[:1]
	segments.Local[0].SID.Addr = addr(1, 5)
	segments.Local[0].Behavior = srv6.BehaviorEnd

	name := "long"
	file := &exitchoice.File{
		Default: &name,
		Paths: map[string][]schema.Addr{
			"long":   {{Addr: addr(1, 13)}, {Addr: addr(1, 11)}, {Addr: addr(1, 12)}},
			"short":  {{Addr: addr(1, 14)}},
			"unused": {{Addr: addr(1, 18)}, {Addr: addr(1, 17)}, {Addr: addr(1, 16)}, {Addr: addr(1, 15)}},
		},
		Forward: []string{"lan9", "lan2"},
		Inbound: []string{"8443/tcp", "443/tcp"},
		LAN:     []schema.Prefix{prefix(4), prefix(3)},
	}
	base := config.Config{
		Link:    config.Link{MTU: 1500},
		Overlay: []schema.Prefix{prefix(1)},
		Cap: config.Caps{
			Table:   &kernel.Table{Addresses: []schema.Prefix{first}},
			Segment: segments,
			Exit:    file,
		},
	}
	moved, other := base, *segments
	other.Source.Addr = addr(1, 3)
	moved.Cap.Segment = &other

	uplink, policy := base, *file
	fallback := "uplink"
	policy.Fallback = &fallback
	policy.Inbound, policy.LAN = nil, nil
	uplink.Cap.Exit = &policy
	off := base
	off.Cap.Exit = nil

	return exitOwnershipInputs{
		base:    base,
		moved:   moved,
		uplink:  uplink,
		off:     off,
		short:   exitchoice.Choice{Kind: "path", Name: "short"},
		list:    exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{addr(1, 22), addr(1, 21)}},
		clear:   exitchoice.Choice{Kind: "clear"},
		auto:    exitchoice.Choice{Kind: "auto"},
		missing: exitchoice.Choice{Kind: "path", Name: "gone"},
	}
}

type exitOwnershipSnapshot struct {
	label      string
	change     uint64
	resolution exitchoice.Resolution
	mode       *kernel.ExitMode
	source     netip.Addr
	refuse     bool
	overhead   int
	got        exitSelection
}

func (s exitOwnershipSnapshot) checkEffective(t *testing.T, written kernel.Table, local *srv6.LocalTable) {
	t.Helper()
	got := s.got
	if got.table == nil {
		t.Fatalf("%s lost the table", s.label)
	}
	if mode := got.table.Mode(); !reflect.DeepEqual(mode, s.mode) {
		t.Fatalf("%s mode = %+v, want %+v", s.label, mode, s.mode)
	}
	path := s.resolution.SIDs
	want := written.WithExit(s.mode, s.source, path, s.refuse, s.change)
	if !reflect.DeepEqual(*got.table, want) {
		t.Fatalf("%s table = %+v, want %+v", s.label, *got.table, want)
	}
	if !reflect.DeepEqual(got.local, local) {
		t.Fatalf("%s changed the local segments", s.label)
	}

	s.checkSteering(t, got.steering)
}

func (s exitOwnershipSnapshot) checkSteering(t *testing.T, steering *srv6.SteerTable) {
	t.Helper()
	path := s.resolution.SIDs
	if refuse := steering.RefusesDefault(); refuse != s.refuse {
		t.Fatalf("%s refusal = %t, want %t", s.label, refuse, s.refuse)
	}
	def := steering.Default()
	if path == nil {
		if def != nil {
			t.Fatalf("%s has unexpected default %v", s.label, def)
		}
	} else {
		if def == nil {
			t.Fatalf("%s lost the default", s.label)
		}
		if def.Source != s.source || !slices.Equal(def.Path, path) {
			t.Fatalf("%s default from %v via %v, want %v via %v", s.label, def.Source, def.Path, s.source, path)
		}
		if cost := def.Overhead(); cost != srv6.Overhead(len(path)) {
			t.Fatalf("%s default overhead = %d, want %d", s.label, cost, srv6.Overhead(len(path)))
		}
	}

	addr := exitOwnershipAddr
	from, to := addr(1, 1), addr(2, 7)
	entry := steering.Lookup(from, to)
	if entry == nil {
		t.Fatalf("%s lost the explicit steer", s.label)
	}
	if entry.From != netip.PrefixFrom(from, 128) || entry.To != netip.PrefixFrom(addr(2, 0), 64) ||
		steering.Lookup(addr(1, 8), to) != nil || steering.Lookup(from, addr(5, 7)) != nil {
		t.Fatalf("%s changed the explicit selector", s.label)
	}
	via := []netip.Addr{addr(1, 9), addr(1, 6)}
	if entry.Source != addr(1, 4) || !slices.Equal(entry.Path, via) {
		t.Fatalf("%s explicit steer from %v via %v, want %v via %v", s.label, entry.Source, entry.Path, addr(1, 4), via)
	}
	if cost := entry.Overhead(); cost != srv6.Overhead(2) {
		t.Fatalf("%s explicit overhead = %d, want %d", s.label, cost, srv6.Overhead(2))
	}
	if cost := steering.Overhead(); cost != s.overhead {
		t.Fatalf("%s steering overhead = %d, want %d", s.label, cost, s.overhead)
	}
}

func TestExitOwnership(t *testing.T) {
	in, before := exitOwnershipFixture(), exitOwnershipFixture()
	written := in.base.WrittenTable()
	local, err := srv6.NewLocalTable(before.base.Cap.Segment.Local, before.base.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	if local == nil {
		t.Fatal("missing local segment in fixture")
	}

	var snapshots []exitOwnershipSnapshot
	recheck := func() {
		t.Helper()
		for _, s := range snapshots {
			if !reflect.DeepEqual(s.got.resolution, s.resolution) {
				t.Fatalf("%s resolution = %+v, want %+v", s.label, s.got.resolution, s.resolution)
			}
			s.checkEffective(t, *written, local)
		}
	}
	prepare := func(cfg *config.Config, saved *exitchoice.Choice, s exitOwnershipSnapshot) exitSelection {
		t.Helper()
		got, err := prepareExit(cfg, saved, nil, s.change)
		if err != nil {
			t.Fatalf("%s preparation failed with %v", s.label, err)
		}
		if !reflect.DeepEqual(in, before) {
			t.Fatalf("%s modified a config or saved choice", s.label)
		}
		if !reflect.DeepEqual(written, before.base.Cap.Table) || !reflect.DeepEqual(cfg.WrittenTable(), written) {
			t.Fatalf("%s changed the written table", s.label)
		}
		s.got = got
		snapshots = append(snapshots, s)
		recheck()
		return got
	}

	addr := exitOwnershipAddr
	mode := &kernel.ExitMode{
		Fallback: kernel.FallbackNone,
		Forward:  []string{"lan9", "lan2"},
		Inbound:  []string{"8443/tcp", "443/tcp"},
		LAN:      []schema.Prefix{exitOwnershipPrefix(4), exitOwnershipPrefix(3)},
	}
	const change uint64 = 1<<40 + 7
	long := exitOwnershipSnapshot{
		label: "file path", change: change,
		resolution: exitchoice.Resolution{
			State: "path", Name: "long", SIDs: []netip.Addr{addr(1, 13), addr(1, 11), addr(1, 12)},
		},
		mode: mode, source: addr(1, 2), overhead: 96,
	}
	prepare(&in.base, nil, long)
	short := exitOwnershipSnapshot{
		label: "shorter path", change: change + 1,
		resolution: exitchoice.Resolution{State: "path", Name: "short", SIDs: []netip.Addr{addr(1, 14)}},
		mode:       mode, source: addr(1, 2), overhead: 80,
	}
	first := prepare(&in.base, &in.short, short)
	prepare(&in.base, &in.clear, exitOwnershipSnapshot{
		label: "clear", change: change + 2,
		resolution: exitchoice.Resolution{State: "none"}, refuse: true, overhead: 80,
	})
	short.label = "new change"
	short.change |= 1 << 56
	again := prepare(&in.base, &in.short, short)
	if reflect.DeepEqual(first.table, again.table) {
		t.Fatal("changing only bit 56 left the effective table equal")
	}
	short.label = "new source"
	short.source = addr(1, 3)
	moved := prepare(&in.moved, &in.short, short)
	if reflect.DeepEqual(again.table, moved.table) {
		t.Fatal("changing only the source left the effective table equal")
	}

	prepare(&in.base, &in.list, exitOwnershipSnapshot{
		label: "saved list", change: change + 3,
		resolution: exitchoice.Resolution{State: "list", SIDs: []netip.Addr{addr(1, 22), addr(1, 21)}},
		mode:       mode, source: addr(1, 2), overhead: 80,
	})
	uplink := &kernel.ExitMode{Fallback: kernel.FallbackUplink, Forward: []string{"lan9", "lan2"}}
	held := prepare(&in.uplink, &in.missing, exitOwnershipSnapshot{
		label: "held", change: change + 4,
		resolution: exitchoice.Resolution{State: "held", Reason: "path no longer defined"},
		mode:       uplink, refuse: true, overhead: 80,
	})
	prepare(&in.uplink, &in.auto, exitOwnershipSnapshot{
		label: "auto", change: change + 5,
		resolution: exitchoice.Resolution{State: "auto"}, mode: uplink, overhead: 80,
	})
	prepare(&in.off, nil, exitOwnershipSnapshot{
		label: "off", change: change + 6,
		resolution: exitchoice.Resolution{State: "off"}, overhead: 80,
	})

	path := slices.Clone(long.resolution.SIDs)
	replaced, err := held.steering.WithDefault(long.source, path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(path, long.resolution.SIDs) {
		t.Fatal("WithDefault changed its input path")
	}
	path[0] = addr(1, 30)
	long.label = "default over refusal"
	long.checkSteering(t, replaced)
	recheck()

	file := in.base.Cap.Exit
	file.Paths["long"][0].Addr = addr(1, 31)
	file.Paths["short"][0].Addr = addr(1, 32)
	in.list.SIDs[0] = addr(1, 33)
	file.Forward[0] = "lan3"
	file.Inbound[0] = "9443/tcp"
	file.LAN[0] = exitOwnershipPrefix(6)
	in.base.Cap.Segment.Steer[0].Via[0].Addr = addr(1, 34)
	recheck()

	for i, s := range snapshots {
		if len(s.resolution.SIDs) == 0 {
			continue
		}
		s.got.resolution.SIDs[0] = addr(1, 35)
		for j, other := range snapshots {
			if i != j && !reflect.DeepEqual(other.got.resolution, other.resolution) {
				t.Fatalf("%s shares resolution SIDs with %s", s.label, other.label)
			}
			other.checkEffective(t, *written, local)
		}
		s.got.resolution.SIDs[0] = s.resolution.SIDs[0]
	}
	recheck()
}
