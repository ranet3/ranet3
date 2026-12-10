// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"testing"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
)

// ESP proves the peer alive to its session only while the Child SA's replay window refuses a copy of a packet
// RFC 7296 section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
// with cap.crypto.replay at 0 a copy passes as often as it comes, so no ESP is fresh, and the session reads only IKE, whose Message IDs refuse a copy, as proof
func TestESPProvesThePeerOnlyUnderAReplayWindow(t *testing.T) {
	for _, test := range []struct {
		window uint32
		proofs int
	}{
		{esp.DefaultReplayWindow, 2},
		{0, 0},
	} {
		t.Run(fmt.Sprint(test.window), bubble.Run(func(t *testing.T) {
			c := ecnNode(t)
			const path = "example/gateway:0@0"
			peer := netstack.NewPeer(path, func(int) (netstack.BatchSealer, error) { return nil, errors.New("this peer sends nothing") },
				func([][]byte) error { return nil }, nil)
			t.Cleanup(peer.Close)
			proofs := 0
			child := tunnelChild(1)
			session := &ecnSession{emit: c.inboundEmit(path, func() { proofs++ }, test.window, peer), tunnel: &tunnel{replayWindow: test.window}, remote: remoteSA(t, child)}
			if err := session.tunnel.install(child); err != nil {
				t.Fatal(err)
			}
			for i, left := range session.receive(t, [][]byte{ecnPacket(4, packet.ECT0, 1), ecnPacket(6, packet.ECT0, 2)}, nil) {
				if left == nil {
					t.Fatalf("packet %d did not come through", i)
				}
			}
			if proofs != test.proofs {
				t.Errorf("2 packets under a replay window of %d proved the peer %d times, want %d", test.window, proofs, test.proofs)
			}
		}))
	}
}
