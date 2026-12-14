// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"net/netip"
	"testing"
)

// A leaf whose one IPv6 default is ::/0 from a source hands the exit a read off the tun from an address the source
// holds, and answers one from a host outside it into the tun as unrouted, ICMPv6 no route to destination from the
// destination, handing it to no peer, however the kernel routed it into the tun
func TestLeafHandsExitOnlyReadsItsDefaultsSourceHolds(t *testing.T) {
	source := segPrefix("3fff::/48")
	for _, test := range []struct {
		name   string
		from   netip.Addr
		toExit bool
		want   TransitCounters
	}{
		{"overlay address inside the source", transitOwn[6], true, TransitCounters{}},
		{"LAN host outside the source", edgeLAN[6], false, TransitCounters{NoRoute: 1, Answered: 1}},
		{"uplink neighbor outside the source", edgeNeighbor[6], false, TransitCounters{NoRoute: 1, Answered: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, dev := recordingMesh(t)
			m.SetOverlay(transitOverlay)
			ownHosts(m, transitOwn)
			exit := (&recordingPeer{}).peer(t, "exit")
			m.Routes.Set(source, segPrefix("::/0"), exit)
			raw := udpPacket(test.from, edgeInternet[6], 100, false)
			b, written := classifyOne(m, dev, raw)
			if (b.peers[0] == exit) != test.toExit || !test.toExit && b.peers[0] != nil {
				t.Errorf("a read from %s to %s went to %v, want the exit %v", test.from, edgeInternet[6], b.peers[0], test.toExit)
			}
			switch {
			case test.toExit && len(written) != 0:
				t.Errorf("a read handed to the exit wrote %d packets into the tun", len(written))
			case !test.toExit && len(written) != 1:
				t.Fatalf("a read from %s wrote %d packets into the tun, want its answer", test.from, len(written))
			case !test.toExit:
				checkICMPv6(t, written[0], raw, edgeInternet[6], 1, 0, 0)
			}
			if got := m.TransitCounters(); got != test.want {
				t.Errorf("a read from %s counted %+v, want %+v", test.from, got, test.want)
			}
		})
	}
}
