// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"net/netip"
	"strings"
	"testing"
)

func dnsFixtures() map[string]DNSDebug {
	held := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.3")}
	return map[string]DNSDebug{
		"dns": {
			Zone: "mesh.example.org", Snapshot: true, Serial: 1800000000,
			Listeners: []DNSListener{
				{Address: netip.MustParseAddr("127.0.0.153"), Bound: true},
				{Address: netip.IPv6Loopback(), Error: "listen udp [::1]:53: bind: address already in use"},
			},
			Members: []DNSMember{
				{Label: "db", Identity: "example/db", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}},
				{Label: "web", Identity: "example/Web", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::11")}},
			},
			Withheld: []DNSWithheld{
				{Identities: []string{"example/ns"}, Reason: "reserved_label"},
				{Label: "gw", Identities: []string{"example/gw", "example/GW"}, Reason: "duplicate_label"},
			},
			Mismatch: []string{"ipv4"},
			Held:     held,
			Drops:    DNSDrops{OffHost: 3, Unreported: 1},
		},
		"dns-unheld": {Zone: "mesh.example.org", Listeners: []DNSListener{{Address: netip.MustParseAddr("127.0.0.153"), Bound: true}}},
		"dns-off":    {Mismatch: []string{"ipv4", "ipv6"}, Held: held},
	}
}

func TestDNSDebugRendering(t *testing.T) {
	for name, info := range dnsFixtures() {
		var out strings.Builder
		RenderDNSDebug(&out, info)
		golden(t, name+".txt", []byte(out.String()))
		goldenJSON(t, name+".json", info)
	}
}
