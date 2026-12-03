// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/packet"
)

func TestExpiredDirectedBroadcastOnRemoteRouteGetsNoError(t *testing.T) {
	n := newTransitNode(t, DefaultMTU)
	n.m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("198.51.100.0/24"), n.outPeer)
	for _, tc := range []struct {
		name string
		to   netip.Addr
		want bool
	}{
		{"directed broadcast", netip.MustParseAddr("198.51.100.255"), false},
		{"unicast neighbor", netip.MustParseAddr("198.51.100.254"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := withTTL(udpPacket(transitSender[4], tc.to, 100, false), 1)
			if !packet.HeaderValid(raw) {
				t.Fatal("offending datagram has no valid IPv4 header")
			}
			tun, out, back := n.deliver(t, raw)
			want := 0
			if tc.want {
				want = 1
			}
			if len(tun) != 0 || len(out) != 0 || len(back) != want {
				t.Fatalf("tun %d, forwarded %d, errors %d, want one error %t", len(tun), len(out), len(back), tc.want)
			}
			if tc.want {
				answer := readAnswer(t, back[0])
				if answer.kind != 11 || answer.code != 0 {
					t.Errorf("ICMP type %d code %d, want time exceeded", answer.kind, answer.code)
				}
			}
		})
	}
}
