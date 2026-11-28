// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"net/netip"
	"testing"
)

// BenchmarkTUNLoopRead times the reader, classifier, handoff, and sender
// against an in-memory TUN. The stand-in sealer makes the byte rate a loop
// cost, not end-to-end throughput through ESP, sockets, or a kernel TUN.
func BenchmarkTUNLoopRead(b *testing.B) {
	packet := udpPacket(transitSender[6], transitFar[6], 100, false)
	dev := &scriptedDevice{reads: make(chan scriptedRead), closed: make(chan struct{})}
	ack := make(chan struct{})
	var sent int
	peer := NewPeer("bench", func(int) (BatchSealer, error) {
		return benchSealer, nil
	}, func(sealed [][]byte) error {
		for range sealed {
			sent++
			ack <- struct{}{}
		}
		return nil
	}, nil)
	m := &Mesh{Name: "bench0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	ownSources(m, packet)
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[6]), peer)
	m.startOutboundPipeline()
	b.Cleanup(func() { m.Close(); peer.Close() })
	read := scriptedRead{packets: [][]byte{packet}}
	dev.reads <- read
	<-ack
	sent = 0
	b.SetBytes(int64(len(packet)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		dev.reads <- read
		<-ack
	}
	b.StopTimer()
	if sent != b.N {
		b.Fatalf("sender saw %d packets, want %d", sent, b.N)
	}
}
