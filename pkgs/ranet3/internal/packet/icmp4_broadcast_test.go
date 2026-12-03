// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package packet

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestTimeExceededRefusesDirectedBroadcastOfMatchedRoute(t *testing.T) {
	sender := netip.MustParseAddr("192.0.2.1")
	destination := netip.MustParseAddr("198.51.100.255")
	packet := make([]byte, 28)
	packet[0], packet[8], packet[9] = 0x45, 1, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:16], sender.AsSlice())
	copy(packet[16:20], destination.AsSlice())
	putHeaderChecksum(packet[:20])
	if !HeaderValid(packet) {
		t.Fatal("offending datagram has no valid IPv4 header")
	}
	from := netip.MustParseAddr("192.0.2.2")
	allow := func() bool { return true }
	for _, tc := range []struct {
		name  string
		route netip.Prefix
		want  bool
	}{
		{"matched /24 broadcast", netip.MustParsePrefix("198.51.100.0/24"), false},
		{"matched /25 broadcast", netip.MustParsePrefix("198.51.100.128/25"), false},
		{"matched /23 host", netip.MustParsePrefix("198.51.100.0/23"), true},
		{"matched /31 host", netip.MustParsePrefix("198.51.100.254/31"), true},
		{"matched /32 host", netip.MustParsePrefix("198.51.100.255/32"), true},
		{"no matched route", netip.Prefix{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			answer := TimeExceeded(packet, from, 64, func() bool { called = true; return allow() }, tc.route)
			if (answer != nil) != tc.want || called != tc.want {
				t.Errorf("answer emitted %t, limit called %t, want both %t", answer != nil, called, tc.want)
			}
		})
	}
}

func TestIPv4ErrorsDoNotAnswerDirectedBroadcast(t *testing.T) {
	raw := make([]byte, 28)
	raw[0], raw[8], raw[9] = 0x45, 1, 17
	binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)))
	copy(raw[12:16], netip.MustParseAddr("192.0.2.1").AsSlice())
	copy(raw[16:20], netip.MustParseAddr("198.51.100.255").AsSlice())
	putHeaderChecksum(raw[:20])
	from := netip.MustParseAddr("192.0.2.2")
	route := netip.MustParsePrefix("198.51.100.0/24")
	called := 0
	allow := func() bool { called++; return true }
	for _, build := range []struct {
		name string
		run  func() []byte
	}{
		{"time exceeded", func() []byte { return TimeExceeded(raw, from, 64, allow, route) }},
		{"network unreachable", func() []byte { return NetUnreachable(raw, from, 64, allow, route) }},
		{"host unreachable", func() []byte { return HostUnreachable(raw, from, 64, allow, route) }},
		{"prohibited", func() []byte { return Prohibited(raw, from, 64, allow, route) }},
		{"unreachable", func() []byte { return Unreachable(raw, from, 64, 3, allow, route) }},
		{"fragmentation needed", func() []byte { return FragmentationNeeded(raw, from, 64, 1280, allow, route) }},
		{"parameter problem", func() []byte { return ParameterProblem(raw, from, 64, 8, allow, route) }},
		{"relayed", func() []byte { return Relayed(raw, from, 64, 3, 3, 0, route) }},
	} {
		if got := build.run(); got != nil {
			t.Errorf("%s emitted an error for a directed broadcast", build.name)
		}
	}
	if called != 0 {
		t.Errorf("error builders drew %d ICMP tokens for a directed broadcast", called)
	}
}
