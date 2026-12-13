// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
)

// discardTun takes every packet and keeps none
type discardTun struct{ routeTun }

func (d *discardTun) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

// what the emit costs for one delivery of sealed packets under the replay window, from the window's commit to the tun, with an established session's own record of the proof
// the window takes a datagram once, so deliveries are sealed and opened ahead with the timer stopped, and each is emitted once
func BenchmarkInboundEmit(b *testing.B) {
	// ahead is how many packets one stop of the timer prepares
	const ahead = 4096
	for _, size := range []int{1, 8, 64, 128} {
		b.Run(fmt.Sprintf("batch=%d", size), func(b *testing.B) {
			c := testClient(b)
			c.Mesh = netstack.NewOnDevice(&discardTun{})
			b.Cleanup(c.Mesh.Close)
			c.Mesh.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("198.51.100.1/32"), netstack.Local)
			peer := sinkPeer(b, "example/gateway:0@0")
			child := tunnelChild(1)
			session := &ecnSession{tunnel: &tunnel{replayWindow: esp.DefaultReplayWindow}, remote: remoteSA(b, child)}
			if err := session.tunnel.install(child); err != nil {
				b.Fatal(err)
			}
			emit := c.inboundEmit(peer.ID, quietSession(b).NoteTraffic, session.tunnel, peer)
			inner := make([][]byte, size)
			for i := range inner {
				inner[i] = ecnPacket(4, packet.ECT0, uint16(i))
			}
			var deliveries [][]inboundDecrypted
			delivered := 0
			b.ReportAllocs()
			for b.Loop() {
				if len(deliveries) == 0 {
					b.StopTimer()
					for range max(1, ahead/size) {
						deliveries = append(deliveries, session.tunnel.decryptBatch(session.seal(b, inner), nil))
					}
					b.StartTimer()
				}
				emit(deliveries[0], nil, nil)
				deliveries = deliveries[1:]
				delivered += size
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(delivered), "ns/packet")
			if got := c.Status().ESP; got.InboundPackets != uint64(delivered) || got.InboundDropped != 0 {
				b.Fatalf("%d packets were delivered and %d dropped of %d emitted", got.InboundPackets, got.InboundDropped, delivered)
			}
		})
	}
}
