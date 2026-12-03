// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestLaneMTUBudgetsSteeredIPv6ReplyForFirstSession(t *testing.T) {
	n := newLaneNode(t)
	n.fromPeer.SetMTU(1400)
	n.outPeer.SetMTU(1280)
	leaf, source := transitSender[6], transitNowhere[6]
	waypoint := transitFar[6]
	lane := n.m.OpenLane()
	defer lane.Close()
	reply := udpPacket(source, leaf, 1380, false)
	if len(reply) != 1380 {
		t.Fatalf("reply is %d bytes, want 1380", len(reply))
	}
	if got := lane.MTU(source, leaf); got != 1400 {
		t.Fatalf("direct reply budget is %d, want 1400", got)
	}
	steering, err := srv6.NewSteerTable([]srv6.Steer{{To: schema.PrefixFrom(hostPrefix(leaf)), Via: []schema.Addr{schema.AddrFrom(waypoint)}}}, schema.MustAddr("3fff:b:0:100::1"))
	if err != nil {
		t.Fatal(err)
	}
	n.m.SetSteering(steering)
	budget := 1280 - steering.Lookup(source, leaf).Overhead()
	if got := lane.MTU(source, leaf); got != budget {
		t.Fatalf("steered reply budget is %d, want %d on the first session", got, budget)
	}
	fragments, ok := packet.AppendFragments6(nil, reply, budget, 7)
	if !ok {
		t.Fatal("reply could not be fragmented for its steered session")
	}
	count := 0
	for len(fragments) != 0 {
		size := 40 + int(binary.BigEndian.Uint16(fragments[4:6]))
		if !lane.Fill(laid(fragments[:size])) {
			t.Fatal("lane refused a fragment")
		}
		fragments = fragments[size:]
		count++
	}
	if count < 2 {
		t.Fatalf("reply produced %d fragments, want at least two", count)
	}
	if sent := n.out.packets(t); len(sent) != count {
		t.Fatalf("first session sent %d fragments, want %d", len(sent), count)
	} else {
		for _, outer := range sent {
			if len(outer) > 1280 {
				t.Errorf("steered fragment of %d bytes exceeds first session MTU", len(outer))
			}
		}
	}
	if sent := n.from.packets(t); len(sent) != 0 {
		t.Errorf("direct session sent %d packets, want none", len(sent))
	}
	if got := lane.MTU(source, netip.MustParseAddr("2001:db8:ffff::1")); got != 0 {
		t.Errorf("unrouted destination budget is %d, want zero", got)
	}
}
