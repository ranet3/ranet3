// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"fmt"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/wireguard/tun"
)

type countedTUNWrite struct {
	discardDevice
	packets atomic.Int64
	bytes   atomic.Int64
}

func (d *countedTUNWrite) Write(bufs [][]byte, offset int) (int, error) {
	var bytes int64
	for _, buf := range bufs {
		bytes += int64(len(buf) - offset)
	}
	d.bytes.Add(bytes)
	d.packets.Add(int64(len(bufs)))
	return len(bufs), nil
}

// BenchmarkWriteHost writes one or 128 frames to one, four, or 16 in-memory
// TUN lanes. The discard writer makes the byte rate a loop cost, not
// end-to-end throughput through a kernel TUN.
func BenchmarkWriteHost(b *testing.B) {
	const flows, packetsPerFlow = 32, 4
	packets := make([][]byte, 0, flows*packetsPerFlow)
	for sequence := range packetsPerFlow {
		for flow := range flows {
			packets = append(packets, ipv6TCPPacket(uint16(40000+flow), 5201, byte(sequence)))
		}
	}
	for _, lanes := range []int{1, 4, 16} {
		b.Run(fmt.Sprintf("lanes=%d", lanes), func(b *testing.B) {
			devices := make([]tun.Device, lanes)
			writers := make([]*countedTUNWrite, lanes)
			for i := range devices {
				writers[i] = &countedTUNWrite{}
				devices[i] = writers[i]
			}
			m := ownEverything(&Mesh{closed: make(chan struct{})})
			m.setDevice(lanesOf(devices...))
			m.startInboundWriters()
			b.Cleanup(m.Close)
			count := func() (packets, bytes int64) {
				for _, writer := range writers {
					packets += writer.packets.Load()
					bytes += writer.bytes.Load()
				}
				return packets, bytes
			}
			for _, delivery := range [][][]byte{framed(packets[0]), framed(packets...)} {
				b.Run(fmt.Sprintf("frames=%d", len(delivery)), func(b *testing.B) {
					beforePackets, beforeBytes := count()
					packetBytes := int64(len(delivery) * len(packets[0]))
					b.SetBytes(packetBytes)
					b.ReportAllocs()
					for b.Loop() {
						m.WriteHost(delivery, nil)
					}
					b.StopTimer()
					wantPackets := beforePackets + int64(b.N*len(delivery))
					wantBytes := beforeBytes + int64(b.N)*packetBytes
					waitUntil(b, "tun writes", func() bool {
						gotPackets, gotBytes := count()
						return gotPackets >= wantPackets && gotBytes >= wantBytes
					})
					if gotPackets, gotBytes := count(); gotPackets != wantPackets || gotBytes != wantBytes {
						b.Fatalf("device wrote %d packets and %d bytes, want %d packets and %d bytes", gotPackets, gotBytes, wantPackets, wantBytes)
					}
					b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(delivery)), "ns/packet")
				})
			}
		})
	}
}
