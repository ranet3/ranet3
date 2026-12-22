// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// joins has from route each of addresses over a session to to, and returns the peer that session has at to
func joins(t *testing.T, from, to *transitNode, addresses ...netip.Addr) *Peer {
	t.Helper()
	arrival := (&recordingPeer{}).peer(t, "arrival")
	next := NewPeer("next", func(int) (BatchSealer, error) { return cloning, nil }, func(sealed [][]byte) error {
		to.m.DeliverInboundBatch(framed(sealed...), DefaultMTU, arrival, nil)
		return nil
	}, nil)
	t.Cleanup(next.Close)
	for _, address := range addresses {
		from.m.Routes.Set(netip.Prefix{}, hostPrefix(address), next)
	}
	return arrival
}

// the peer of a direct session brings what is for this node alone, whatever cap.transit says, and hears nothing of the rest
// while a configured session's packet goes on over a direct session too
func TestDecisionRelaysNothingFromADirectSession(t *testing.T) {
	table, err := srv6.NewLocalTable([]srv6.Segment{{SID: schema.AddrFrom(transitSID), Behavior: srv6.BehaviorEndDT46}}, everySource)
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []int{4, 6} {
		own := udpPacket(transitSender[family], transitOwn[family], 200, true)
		other := udpPacket(transitSender[family], transitFar[family], 200, true)
		unrouted := udpPacket(transitSender[family], transitUnrouted[family], 200, true)
		released := udpPacket(transitSender[family], transitFar[family], 300, true)
		batch := [][]byte{other, own, unrouted, steered(t, released, transitSender[6], transitSID), other}
		for name, test := range map[string]struct {
			direct, transit bool
			out             [][]byte
			back            int
			counts          TransitCounters
		}{
			"direct":              {true, true, [][]byte{released}, 1, TransitCounters{Forwarded: 1, Delivered: 1, NoRoute: 1, Refused: 2, Answered: 1}},
			"direct, transit off": {true, false, [][]byte{released}, 1, TransitCounters{Forwarded: 1, Delivered: 1, NoRoute: 1, Refused: 2, Answered: 1}},
			"configured":          {false, true, [][]byte{other, released, other}, 1, TransitCounters{Forwarded: 3, Delivered: 1, NoRoute: 1, Answered: 1}},
		} {
			t.Run(fmt.Sprintf("IPv%d %s", family, name), func(t *testing.T) {
				n := newTransitNode(t, DefaultMTU)
				n.m.SetSegments(table)
				n.m.SetTransit(test.transit)
				if test.direct {
					n.fromPeer.SetDirect()
				} else {
					n.outPeer.SetDirect()
				}
				tun, out, back := n.deliver(t, batch...)
				if len(tun) != 1 || !bytes.Equal(tun[0], own) {
					t.Errorf("the tun took %x, want the packet for this node alone", tun)
				}
				if len(out) != len(test.out) {
					t.Fatalf("%d packets went on, want %d", len(out), len(test.out))
				}
				for i, want := range test.out {
					if !bytes.Equal(out[i], forwardedAs(want)) {
						t.Errorf("packet %d went on as %x, want %x", i, out[i], forwardedAs(want))
					}
				}
				// the one with no route is answered as any other session's
				if len(back) != test.back {
					t.Errorf("the sender was sent %d answers, want %d", len(back), test.back)
				}
				if got := n.m.TransitCounters(); got != test.counts {
					t.Errorf("the batch counted %+v, want %+v", got, test.counts)
				}
			})
		}
	}
}

// an address that moved from old to a node behind near leads near to old, over a direct session until its route goes, old to between and between to near
// a packet near relays there ends at old, and over a session that relays comes back until its hop limit runs out
func TestNoPacketCirclesOverADirectSession(t *testing.T) {
	for _, family := range []int{4, 6} {
		for name, test := range map[string]struct {
			direct bool
			counts TransitCounters
		}{
			"direct":     {true, TransitCounters{Forwarded: 1, Refused: 1}},
			"configured": {false, TransitCounters{Forwarded: 63, Expired: 1}},
		} {
			t.Run(fmt.Sprintf("IPv%d %s", family, name), func(t *testing.T) {
				near, old, between := newTransitNode(t, DefaultMTU), newTransitNode(t, DefaultMTU), newTransitNode(t, DefaultMTU)
				moved := transitFar[family]
				over := joins(t, near, old, moved)
				joins(t, old, between, moved)
				joins(t, between, near, moved)
				if test.direct {
					over.SetDirect()
				}
				near.m.DeliverInboundBatch(framed(withTTL(udpPacket(transitSender[family], moved, 200, true), 64)), DefaultMTU, near.fromPeer, nil)
				waitUntil(t, fmt.Sprintf("the nodes to count %+v", test.counts), func() bool {
					var sum TransitCounters
					for _, n := range []*transitNode{near, old, between} {
						counted := n.m.TransitCounters()
						sum.Forwarded += counted.Forwarded
						sum.Refused += counted.Refused
						sum.Expired += counted.Expired
					}
					return sum == test.counts
				})
			})
		}
	}
}

// a list of segments back and forth over a direct session goes on for as long as it names one more, and the packet it carried then once more
func TestSegmentsOverADirectSessionEndWithTheirList(t *testing.T) {
	nearSID, farSID, exit := segAddr("3fff:6::1"), segAddr("3fff:7::1"), segAddr("3fff:7::2")
	for _, family := range []int{4, 6} {
		t.Run(fmt.Sprintf("IPv%d", family), func(t *testing.T) {
			near, far := newTransitNode(t, DefaultMTU), newTransitNode(t, DefaultMTU)
			for n, segments := range map[*transitNode][]srv6.Segment{
				near: {{SID: schema.AddrFrom(nearSID), Behavior: srv6.BehaviorEnd}},
				far:  {{SID: schema.AddrFrom(farSID), Behavior: srv6.BehaviorEnd}, {SID: schema.AddrFrom(exit), Behavior: srv6.BehaviorEndDT46}},
			} {
				table, err := srv6.NewLocalTable(segments, everySource)
				if err != nil {
					t.Fatal(err)
				}
				n.m.SetSegments(table)
			}
			// each has the address the packet is for at the other
			joins(t, near, far, farSID, exit, transitFar[family]).SetDirect()
			joins(t, far, near, nearSID, transitFar[family]).SetDirect()
			inner := udpPacket(transitSender[family], transitFar[family], 200, true)
			near.m.DeliverInboundBatch(framed(steered(t, inner, transitSender[6], nearSID, farSID, nearSID, farSID, nearSID, exit)), DefaultMTU, near.fromPeer, nil)
			// near acts on 3 segments, and far on 3, the last of which releases the packet to near, which relays it no further
			wantNear, wantFar := SegmentCounters{Forwarded: 3}, SegmentCounters{Forwarded: 2, Delivered: 1}
			waitUntil(t, "the packet to end at the first node after its last segment", func() bool {
				return near.m.SegmentCounters() == wantNear && far.m.SegmentCounters() == wantFar &&
					near.m.TransitCounters() == TransitCounters{Refused: 1} && far.m.TransitCounters() == TransitCounters{Forwarded: 1}
			})
		})
	}
}
