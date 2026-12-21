// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestTableOwnsExitInputs(t *testing.T) {
	source := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	exit := source.Next()
	waypoint := exit.Next()
	other := waypoint.Next()
	low := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 0}), 25)
	high := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 128}), 25)
	written := func() ExitMode {
		return ExitMode{
			Forward:  []string{"eth1", "docker*", "eth1"},
			Fallback: FallbackNone,
			Inbound:  []string{"53/udp", "444/tcp", "443/tcp"},
			LAN:      prefixes(high, low),
		}
	}
	normal := ExitMode{
		Forward:  []string{"docker*", "eth1"},
		Fallback: FallbackNone,
		Inbound:  []string{"443-444/tcp", "53/udp"},
		LAN:      prefixes(low, high),
	}
	checkMode := func(stage string, got *ExitMode, want ExitMode) {
		t.Helper()
		if !reflect.DeepEqual(got, &want) {
			t.Fatalf("%s has mode %+v, want %+v", stage, got, want)
		}
	}
	checkExit := func(stage string, got Table, want ExitMode, last netip.Addr, change uint64) {
		t.Helper()
		checkMode(stage, got.Mode(), want)
		if got.path.source != source || got.change != change {
			t.Fatalf("%s has source %v and change %d, want %v and %d", stage, got.path.source, got.change, source, change)
		}
		if order := []netip.Addr{waypoint, last}; !slices.Equal(got.path.sids, order) {
			t.Fatalf("%s has SIDs %v, want %v", stage, got.path.sids, order)
		}
	}

	mode := written()
	sids := []netip.Addr{waypoint, exit}
	table := Table{}.WithExit(&mode, source, sids, false, 1)
	plain := Table{}.WithMode(&mode)
	checkMode("caller after construction", &mode, written())
	if !slices.Equal(sids, []netip.Addr{waypoint, exit}) {
		t.Fatalf("WithExit changed the caller's SIDs to %v", sids)
	}

	mode.Fallback = ""
	mode.Forward[0] = "wlan0"
	mode.Inbound[0] = "123/udp"
	mode.LAN[0], mode.LAN[1] = mode.LAN[1], mode.LAN[0]
	sids[1] = other
	changed := ExitMode{
		Forward: []string{"wlan0", "docker*", "eth1"},
		Inbound: []string{"123/udp", "444/tcp", "443/tcp"},
		LAN:     prefixes(low, high),
	}
	checkExit("WithExit", table, written(), exit, 1)
	checkMode("WithMode", plain.Mode(), written())
	if err := table.Validate(); err != nil {
		t.Fatal(err)
	}
	once := table.Normalized()
	checkExit("first normalization", once, normal, exit, 1)
	twice := once.Normalized()
	checkExit("second normalization", twice, normal, exit, 1)
	checkMode("normalized WithMode", plain.Normalized().Mode(), normal)

	next := twice.WithExit(&mode, source, sids, false, 2)
	checkExit("replacement", next, changed, other, 2)
	checkMode("caller after replacement", &mode, changed)
	if !slices.Equal(sids, []netip.Addr{waypoint, other}) {
		t.Fatalf("replacement changed the caller's SIDs to %v", sids)
	}
	checkMode("original WithMode", plain.Mode(), written())
	checkExit("original WithExit", table, written(), exit, 1)
	checkExit("first table after replacement", once, normal, exit, 1)
	checkExit("second table after replacement", twice, normal, exit, 1)
}

func TestTableValidatesExitPolicyAsWritten(t *testing.T) {
	mode := ExitMode{Fallback: FallbackNone, Inbound: []string{"443/tcp", "443-443/tcp"}}
	const want = "kernel: cap.exit inbound \"443/tcp\" is written twice, the second time as \"443-443/tcp\""
	check := func(name string, table Table) {
		t.Helper()
		if err := table.Validate(); err == nil {
			t.Errorf("%s accepted a duplicate inbound service", name)
		} else if err.Error() != want {
			t.Errorf("%s validation returned %v, want %q", name, err, want)
		}
	}
	check("WithExit", Table{}.WithExit(&mode, netip.Addr{}, nil, false, 1))
	check("WithMode", Table{}.WithMode(&mode))
}
