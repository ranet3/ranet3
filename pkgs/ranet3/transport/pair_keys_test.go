// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"net"
	"testing"
)

// a session this node dialed leaves its source address to the route, and one its peer opened names the address the peer reached, so the two are two pairs between the same two addresses
// each gets a socket while both are busy, and neither connect fails
func TestTwoPairsToOnePeerEachGetASocket(t *testing.T) {
	for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(family.network, func(t *testing.T) {
			hub, peer, dialed := pairHub(t, family.network, family.loopback)
			unclaimed, to := hub.Listen(), hubAddr(peer, hub)
			if _, err := peer.WriteToUDP(ikeRequest(), net.UDPAddrFromAddrPort(to)); err != nil {
				t.Fatal(err)
			}
			opened, err := hub.NewMuxTo(firstUnclaimed(t, unclaimed, to).Endpoint)
			if err != nil {
				t.Fatal(err)
			}
			first, second := openNow(dialed), openNow(opened)
			if first.key == second.key || first.key.remote != second.key.remote {
				t.Fatalf("the sessions send on the pairs %+v and %+v, want two to one peer", first.key, second.key)
			}
			if first.socket.Load() == nil || second.socket.Load() == nil {
				t.Errorf("the session this node dialed has a socket %v, the one its peer opened %v, and %d connects failed", first.socket.Load() != nil, second.socket.Load() != nil, hub.PairConnectsFailed())
			}
		})
	}
}
