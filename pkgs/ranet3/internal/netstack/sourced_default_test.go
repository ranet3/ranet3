// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"fmt"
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

func TestReadRefusalFollowsSourceSpecificRoutes(t *testing.T) {
	type outcome struct {
		peer, answer string
		counted      TransitCounters
	}
	exit := outcome{peer: "exit"}
	direct := outcome{peer: "direct"}
	unrouted := outcome{answer: "no_route", counted: TransitCounters{NoRoute: 1, Answered: 1}}
	declined := outcome{answer: "prohibited", counted: TransitCounters{ExitDeclined: 1, Answered: 1}}

	for _, family := range []int{4, 6} {
		first, other, dst := transitOwn[family], ownSource[family], edgeInternet[family]
		all := netip.PrefixFrom(dst, 0).Masked()
		for _, test := range []struct {
			name           string
			hostRoute      bool
			src            netip.Addr
			verdict        Verdict
			match          Match
			plain, refusal outcome
		}{
			{"sourced default", false, first, RoutePeer, Match{Counted: true}, exit, declined},
			{"sourced default miss", false, other, RouteNone, Match{}, unrouted, declined},
			{"sourced host route", true, first, RoutePeer, Match{Bits: dst.BitLen()}, direct, direct},
			{"fallback to default", true, other, RoutePeer, Match{Counted: true}, exit, declined},
		} {
			check := func(t *testing.T, refuse bool, want outcome) {
				build := func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
					m, dev := heldMesh(tb, 1, nil)
					ownHosts(m, transitOwn)
					m.SetAnswerTTL(64)
					exitPeer := peers.peer(tb, "exit")
					if test.hostRoute {
						m.Routes.Set(netip.Prefix{}, all, exitPeer)
						m.Routes.Set(hostPrefix(first), hostPrefix(dst), peers.peer(tb, "direct"))
					} else {
						m.Routes.Set(hostPrefix(first), all, exitPeer)
					}
					if refuse {
						m.SetSteering(m.Steering().WithRefusal())
					}
					peer, verdict, match := m.Routes.Resolve(test.src, dst)
					var id string
					if peer != nil {
						id = peer.ID
					}
					if id != test.plain.peer || verdict != test.verdict || match != test.match {
						tb.Fatalf("route from %s to %s is %q %v %+v, want %q %v %+v", test.src, dst, id, verdict, match, test.plain.peer, test.verdict, test.match)
					}
					return m, dev
				}
				raw := udpPacket(test.src, dst, 100, false)
				got := readOn(t, build, bytes.Clone(raw), false)
				if e := got.explained; e.Match != test.match || e.Next != want.peer || e.Answer != want.answer || e.Policy != nil || e.Path {
					t.Errorf("ExplainRead gave %+v, want match %+v, peer %q and answer %q without steering", e, test.match, want.peer, want.answer)
				}
				if got.toward != want.peer || got.to != want.peer {
					t.Errorf("session toward %q, sent to %q, want %q", got.toward, got.to, want.peer)
				}
				if got.counted != want.counted {
					t.Errorf("counted %+v, want %+v", got.counted, want.counted)
				}
				if want.peer != "" {
					if len(got.sent) != 1 || !bytes.Equal(got.sent[0], raw) || len(got.written) != 0 {
						t.Errorf("peer got %x and tun got %d packets, want only %x on the peer", got.sent, len(got.written), raw)
					}
					return
				}
				if len(got.sent) != 0 || len(got.written) != 1 {
					t.Fatalf("peers got %d packets and tun got %d, want only one tun answer", len(got.sent), len(got.written))
				}
				var code4, code6 byte
				if want.answer == "prohibited" {
					code4, code6 = 13, 1
				}
				if family == 4 {
					checkICMPv4(t, got.written[0], raw, dst, 3, code4, 0)
				} else {
					checkICMPv6(t, got.written[0], raw, dst, 1, code6, 0)
				}
			}
			name := fmt.Sprintf("IPv%d/%s", family, test.name)
			t.Run(name+"/no default", func(t *testing.T) { check(t, false, test.plain) })
			t.Run(name+"/refusal", func(t *testing.T) { check(t, true, test.refusal) })
		}
	}
}

func TestReadBatchFollowsSourceSpecificRoutes(t *testing.T) {
	for _, family := range []int{4, 6} {
		first, other, dst := transitOwn[family], ownSource[family], edgeInternet[family]
		check := func(t *testing.T, refuse bool) {
			m, dev := heldMesh(t, 1, nil)
			ownHosts(m, transitOwn)
			m.SetAnswerTTL(64)
			peers := namedPeers{}
			direct, exit := peers.peer(t, "direct"), peers.peer(t, "exit")
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(dst, 0).Masked(), exit)
			m.Routes.Set(hostPrefix(first), hostPrefix(dst), direct)
			if peer, verdict, match := m.Routes.Resolve(first, dst); peer != direct || verdict != RoutePeer || match != (Match{Bits: dst.BitLen()}) {
				t.Fatalf("first source resolved to %s %v %+v, want the direct host route", peerID(peer), verdict, match)
			}
			if peer, verdict, match := m.Routes.Resolve(other, dst); peer != exit || verdict != RoutePeer || match != (Match{Counted: true}) {
				t.Fatalf("other source resolved to %s %v %+v, want the counted default via the exit", peerID(peer), verdict, match)
			}

			reads := [][]byte{
				udpPacket(first, dst, 100, false),
				udpPacket(other, dst, 100, false),
				udpPacket(first, dst, 120, false),
			}
			want := []*Peer{direct, exit, direct}
			var counts TransitCounters
			if refuse {
				m.SetSteering(m.Steering().WithRefusal())
				want[1] = nil
				counts = TransitCounters{ExitDeclined: 1, Answered: 1}
			}
			dev.writes = make(chan recordedWrite, 2*len(reads))
			b := classifiedBatch(m, reads...)
			for i, peer := range want {
				if got := b.peers[i]; got != peer {
					t.Fatalf("read %d went to %s, want %s", i+1, peerID(got), peerID(peer))
				}
				r := b.reads[i]
				if !bytes.Equal(b.slab[r.Offset:r.Offset+r.Size], reads[i]) {
					t.Errorf("read %d changed during classification", i+1)
				}
			}
			if _, queued := b.shares[exit]; refuse && queued {
				t.Error("the declined read queued a share for the exit")
			}
			m.outboundJobs, m.outboundFree = make(chan *outboundBatch, 1), make(chan *outboundBatch, 1)
			m.dispatchOutbound(b)
			close(m.outboundJobs)
			m.outboundWorkerWG.Add(1)
			m.outboundWorker()

			if got := m.TransitCounters(); got != counts {
				t.Errorf("mixed sources counted %+v, want %+v", got, counts)
			}
			if seg, path := m.SegmentCounters(), m.PathCounters(); seg.Steered != 0 || seg.Unrouted != 0 || path != (PathCounters{}) {
				t.Errorf("unsteered reads counted segments %+v and paths %+v", seg, path)
			}
			if got := peers["direct"].packets(t); len(got) != 2 || !bytes.Equal(got[0], reads[0]) || !bytes.Equal(got[1], reads[2]) {
				t.Errorf("direct peer received %x, want %x followed by %x", got, reads[0], reads[2])
			}
			sent := peers["exit"].packets(t)
			var written [][]byte
			for len(dev.writes) != 0 {
				written = append(written, (<-dev.writes).packets...)
			}
			if !refuse {
				if len(sent) != 1 || !bytes.Equal(sent[0], reads[1]) || len(written) != 0 {
					t.Errorf("exit received %x and tun received %d packets, want only %x at the exit", sent, len(written), reads[1])
				}
				return
			}
			if len(sent) != 0 {
				t.Errorf("exit received %x despite refusal", sent)
			}
			if len(written) != 1 {
				t.Fatalf("tun received %d packets, want one prohibited answer to read 2", len(written))
			}
			if family == 4 {
				checkICMPv4(t, written[0], reads[1], dst, 3, 13, 0)
			} else {
				checkICMPv6(t, written[0], reads[1], dst, 1, 1, 0)
			}
		}
		t.Run(fmt.Sprintf("IPv%d/refusal", family), func(t *testing.T) { check(t, true) })
		t.Run(fmt.Sprintf("IPv%d/no default", family), func(t *testing.T) { check(t, false) })
	}
}
