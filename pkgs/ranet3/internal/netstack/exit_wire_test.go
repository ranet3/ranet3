// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitDeclinedUDPReply(t *testing.T) {
	for _, family := range []int{4, 6} {
		for _, counted := range []bool{false, true} {
			for _, traced := range []bool{false, true} {
				name := fmt.Sprintf("IPv%d/counted=%t/traced=%t", family, counted, traced)
				t.Run(name+"/short", func(t *testing.T) {
					declineWireRead(t, family, counted, traced, 101, 37)
				})
				t.Run(name+"/long", func(t *testing.T) {
					declineWireRead(t, family, counted, traced, 1301, 173)
				})
			}
		}
	}
}

func declineWireRead(t *testing.T, family int, counted, traced bool, size int, ttl byte) {
	m, dev := heldMesh(t, 1, nil)
	m.SetAnswerSources(AnswerSources{})
	m.SetAnswerTTL(ttl)
	m.SetSteering(m.Steering().WithRefusal())
	recorder := &recordingPeer{}
	peer := recorder.peer(t, "exit")
	peer.SetMTU(1500)
	src, dst := ownSource[family], transitNowhere[family]
	all := netip.PrefixFrom(dst, 0).Masked()
	if counted {
		m.Routes.Set(netip.Prefix{}, all, peer)
		if p, verdict, match := m.Routes.Resolve(src, dst); p != peer || verdict != RoutePeer || !match.Counted {
			t.Fatalf("the read resolved to %v %+v, want the counted peer", verdict, match)
		}
	} else {
		// Only the reverse direction has a route, so sending the answer through the mesh would reach the peer.
		src = uplinkSource[family]
		m.Routes.Set(hostPrefix(dst), all, peer)
		if _, verdict, _ := m.Routes.Resolve(src, dst); verdict != RouteNone {
			t.Fatalf("the read resolved to %v, want no route", verdict)
		}
		if p, verdict, match := m.Routes.Resolve(dst, src); p != peer || verdict != RoutePeer || !match.Counted {
			t.Fatalf("the reply resolved to %v %+v, want the counted peer", verdict, match)
		}
	}

	var feed *TraceFeed
	if traced {
		feed = openTrace(t, m, TraceFilter{}, 0, control.TraceRateMax)
	}
	raw := declineWireUDP(src, dst, size)
	b, written := classifyOne(m, dev, bytes.Clone(raw))
	r := b.reads[0]
	if !bytes.Equal(b.slab[r.Offset:r.Offset+r.Size], raw) {
		t.Error("the declined read changed in the batch")
	}
	if b.peers[0] != nil || len(b.packets[0]) != 0 || b.headers[0] != 0 || len(b.shares) != 0 {
		t.Fatal("the declined read left a packet, peer, header or share in the outbound batch")
	}
	m.outboundJobs, m.outboundFree = make(chan *outboundBatch, 1), make(chan *outboundBatch, 1)
	m.dispatchOutbound(b)
	close(m.outboundJobs)
	m.outboundWorkerWG.Add(1)
	m.outboundWorker()
	if sent := recorder.packets(t); len(sent) != 0 {
		t.Errorf("the peer received %d packets, want none", len(sent))
	}
	if got := m.TransitCounters(); got != (TransitCounters{ExitDeclined: 1, Answered: 1}) {
		t.Errorf("the read counted %+v, want one exit decline and one answer only", got)
	}
	if feed != nil {
		records := queued(feed)
		if len(records) != 1 {
			t.Fatalf("the feed took %d records, want one", len(records))
		}
		record := records[0]
		if record.Arrival != TraceArrivedTUN || record.Decision != TraceAnswer || record.Reason != "exit_declined" ||
			record.Answer != "prohibited" || record.Outcome != TraceSent || record.From != "" || record.Next != "" ||
			record.Segment.IsValid() || record.Fragments != 0 || record.Source != src || record.Destination != dst ||
			record.Protocol != 17 || record.HopLimit != 29 || record.Length != len(raw) {
			t.Errorf("the record is %+v, want the declined UDP read answered locally with prohibited", record)
		}
	}
	if len(written) != 1 || len(dev.writes) != 0 {
		t.Fatalf("the tun took %d packets in the first write with %d more writes, want one packet once", len(written), len(dev.writes))
	}
	reply := written[0]
	if len(reply) < 20+8 {
		t.Fatalf("the tun reply is only %d bytes", len(reply))
	}
	if family == 4 {
		checkICMPv4(t, reply, raw, dst, 3, 13, 0)
		if reply[0] != 0x45 || reply[1] != 0xca || binary.BigEndian.Uint16(reply[4:6]) != 0 ||
			binary.BigEndian.Uint16(reply[6:8]) != 0x4000 || reply[8] != ttl {
			t.Errorf("IPv4 header %x, want TOS 0xca, zero ID, DF alone and TTL %d", reply[:20], ttl)
		}
	} else {
		checkICMPv6(t, reply, raw, dst, 1, 1, 0)
		if binary.BigEndian.Uint32(reply[:4]) != 0x60000000 || reply[7] != srv6.DefaultHopLimit {
			t.Errorf("IPv6 header %x, want zero traffic class and flow label and hop limit %d", reply[:40], srv6.DefaultHopLimit)
		}
	}
}

func declineWireUDP(src, dst netip.Addr, size int) []byte {
	raw := udpPacket(src, dst, size, false)
	offset := 20
	if src.Is4() {
		raw[1] = 0x2b
		binary.BigEndian.PutUint16(raw[4:6], 0x1234)
	} else {
		offset = 40
		binary.BigEndian.PutUint32(raw[:4], 0x6ab12345)
	}
	// A quote padded with zeros must differ even if it lost only its last byte.
	udp := raw[offset:]
	for i := 8; i < len(udp); i++ {
		udp[i] = byte(i%255 + 1)
	}
	udp[6], udp[7] = 0, 0
	sum := packet.Sum(packet.Sum(0, src.AsSlice()), dst.AsSlice())
	checksum := ^uint16(packet.Sum(sum+17+uint32(len(udp)), udp))
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	return withTTL(raw, 29)
}
