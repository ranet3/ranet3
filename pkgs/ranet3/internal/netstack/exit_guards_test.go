// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"net"
	"net/netip"
	"testing"
)

type declineGuardsFate struct {
	decision TraceDecision
	reason   string
	answer   string
	counts   TransitCounters
}

func TestTUNReadChecksPrecedeExitRefusal(t *testing.T) {
	multicast := declineGuardsFate{TraceDrop, "multicast", "", TransitCounters{Multicast: 1}}
	martian := declineGuardsFate{TraceDrop, "martian", "", TransitCounters{Martian: 1}}
	forged := declineGuardsFate{TraceDrop, "forged", "", TransitCounters{Forged: 1}}
	routing := declineGuardsFate{TraceDrop, "routing_header", "", TransitCounters{RoutingHeader: 1}}
	sid := declineGuardsFate{TraceDrop, "sid", "", TransitCounters{SID: 1}}
	invalid := declineGuardsFate{TraceDrop, "invalid", "", TransitCounters{Invalid: 1}}
	unowned := declineGuardsFate{TraceDrop, "unowned_source", "", TransitCounters{UnownedSource: 1}}
	nested := declineGuardsFate{TraceDrop, "nested", "", TransitCounters{Nested: 1}}
	scope := declineGuardsFate{TraceAnswer, "martian", "beyond_scope", TransitCounters{Martian: 1, Answered: 1}}
	declined := declineGuardsFate{TraceAnswer, "exit_declined", "prohibited", TransitCounters{ExitDeclined: 1, Answered: 1}}

	leaf, _ := carriedLeaf(t)
	check := func(name string, raw []byte, want declineGuardsFate) {
		for _, mode := range []struct {
			name            string
			counted, traced bool
		}{
			{"unmatched", false, false},
			{"unmatched/traced", false, true},
			{"counted", true, false},
			{"counted/traced", true, true},
		} {
			t.Run(name+"/"+mode.name, func(t *testing.T) {
				declineGuardsRead(t, leaf, raw, mode.counted, mode.traced, want)
			})
		}
	}

	udp := func(src, dst netip.Addr) []byte { return udpPacket(src, dst, 100, false) }
	outer := func(inner []byte) []byte { return encapsulated(transitOwn[6], edgeInternet[6], inner) }
	plain := udp(transitOwn[6], edgeInternet[6])
	link4 := transitOwn[4].As4()
	link4[0], link4[1] = 169, 254
	link6 := [16]byte{0xfe, 0x80}
	copy(link6[8:], transitOwn[6].AsSlice()[8:])
	link := netip.AddrFrom16(link6)
	for _, family := range []struct {
		name             string
		version          int
		group, linkLocal netip.Addr
	}{
		{"ipv4/", 4, netip.AddrFrom4([4]byte(net.IPv4allsys.To4())), netip.AddrFrom4(link4)},
		{"ipv6/", 6, netip.IPv6LinkLocalAllNodes(), link},
	} {
		f, name := family.version, family.name
		own, other, dst := transitOwn[f], transitSender[f], edgeInternet[f]
		check(name+"ordinary", udp(own, dst), declined)
		check(name+"multicast", udp(own, family.group), multicast)
		check(name+"multicast before forged", udp(other, family.group), multicast)
		check(name+"link-local destination", udp(own, family.linkLocal), martian)
		check(name+"forged", udp(other, dst), forged)
		check(name+"forged before martian", udp(other, family.linkLocal), forged)
		check(name+"carried owned", outer(udp(own, dst)), declined)
		check(name+"carried forged", outer(udp(other, dst)), forged)
		check(name+"carried unowned", outer(udp(edgeLAN[f], dst)), unowned)
		check(name+"carried uncounted", outer(udp(edgeLAN[f], transitFar[f])), declined)
		check(name+"nested", outer(encapsulated(own, transitFar[f], plain)), nested)
		check(name+"carried forged before nested", outer(encapsulated(other, transitFar[f], plain)), forged)
	}

	broadcast := netip.AddrFrom4([4]byte(net.IPv4bcast.To4()))
	check("limited broadcast", udp(transitOwn[4], broadcast), multicast)
	check("limited broadcast before forged", udp(transitSender[4], broadcast), multicast)
	check("ipv4/link-local source", udp(netip.AddrFrom4(link4), edgeInternet[4]), martian)
	check("ipv6/loopback source", udp(netip.IPv6Loopback(), edgeInternet[6]), martian)
	check("ipv6/beyond scope", udp(link, edgeInternet[6]), scope)
	check("ipv6/link-local destination before scope", udp(link, link), martian)
	check("ipv6/routing header", withRouting(plain, 4), routing)
	cut := withRouting(plain, 2)
	cut[41] = 255
	check("ipv6/truncated routing header", cut, invalid)
	check("ipv6/own SID", udp(transitOwn[6], edgeOwnSID), sid)
	check("ipv6/routing header before SID", withRouting(udp(transitOwn[6], edgeOwnSID), 4), routing)
	check("ipv6/SID before forged", udp(transitSender[6], edgeOwnSID), sid)
	check("ipv6/carried routing header", outer(withRouting(plain, 4)), routing)
	check("ipv6/carried truncated routing header", outer(cut), invalid)
	check("ipv6/carried own SID", outer(udp(transitOwn[6], edgeOwnSID)), sid)
	check("ipv6/carried wrong family", carrying(transitOwn[6], edgeInternet[6], udp(transitOwn[4], edgeInternet[4])), invalid)
	check("ipv6/carried unowned before scope", encapsulated(link, edgeInternet[6], udp(edgeLAN[4], edgeInternet[4])), unowned)
}

func declineGuardsRead(t *testing.T, leaf *Mesh, raw []byte, counted, traced bool, want declineGuardsFate) {
	t.Helper()
	src, dst, _, ok := addrsOf(raw)
	if !ok {
		t.Fatal("the outer packet has no readable addresses")
	}
	m, dev := recordingMesh(t)
	dev.writes = make(chan recordedWrite, 2)
	m.SetAnswerTTL(64)
	// Keep the leaf's local SID but leave it outside the read's overlay so refusal would take it.
	overlay := transitOverlay
	if dst == edgeOwnSID {
		overlay = overlay[:1]
	}
	m.SetOverlay(overlay)
	m.SetSegments(leaf.segmentTable.Load())
	m.SetSteering(m.Steering().WithRefusal())
	ownHosts(m, transitOwn)
	build := func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
		peer, exit := peers.peer(tb, "peer"), peers.peer(tb, "exit")
		for _, f := range []int{4, 6} {
			m.Routes.Set(netip.Prefix{}, hostPrefix(transitSender[f]), peer)
			m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[f]), peer)
			all := netip.PrefixFrom(edgeInternet[f], 0).Masked()
			// A carried LAN packet can leave through an exit even when the outer lookup misses.
			m.Routes.Set(hostPrefix(edgeLAN[f]), all, exit)
			if counted {
				m.Routes.Set(netip.Prefix{}, all, exit)
			}
		}
		verdict := RouteNone
		if counted {
			verdict = RoutePeer
		}
		if _, v, match := m.Routes.Resolve(src, dst); v != verdict || match != (Match{Counted: counted}) || m.inOverlay(dst) {
			tb.Fatalf("the outer route from %s to %s gave %v %+v, want %v outside the overlay with counted %t", src, dst, v, match, verdict, counted)
		}
		return m, dev
	}
	got := readOn(t, build, raw, traced)
	if got.to != "" || len(got.sent) != 0 {
		t.Errorf("sent %d packets to %q, want none", len(got.sent), got.to)
	}
	if got.counted != want.counts {
		t.Errorf("the read counted %+v, want %+v", got.counted, want.counts)
	}
	if s, p := m.SegmentCounters(), m.PathCounters(); s.Steered != 0 || s.Unrouted != 0 || p != (PathCounters{}) {
		t.Errorf("the read counted %+v for segments and %+v for the path", s, p)
	}
	// Group reads stop before route lookup.
	explanation := Explanation{
		Decision: want.decision,
		Reason:   want.reason,
		Answer:   want.answer,
		Match:    Match{Counted: counted && want.reason != "multicast"},
	}
	if got.explained != explanation {
		t.Errorf("ExplainRead gave %+v, want %+v", got.explained, explanation)
	}
	outcome := TraceNoAnswer
	if want.decision == TraceAnswer {
		outcome = TraceSent
		if len(got.written) != 1 {
			t.Fatalf("the tun took %d packets, want one %s answer", len(got.written), want.answer)
		}
		switch {
		case want.answer == "beyond_scope":
			checkICMPv6(t, got.written[0], raw, dst, 1, 2, 0)
		case dst.Is6():
			checkICMPv6(t, got.written[0], raw, dst, 1, 1, 0)
		default:
			checkICMPv4(t, got.written[0], raw, dst, 3, 13, 0)
		}
	} else if len(got.written) != 0 {
		t.Errorf("the tun took %d packets on a %s drop", len(got.written), want.reason)
	}
	if !traced {
		return
	}
	if len(got.records) != 1 {
		t.Fatalf("the read produced %d trace records, want one", len(got.records))
	}
	r := got.records[0]
	if r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst || r.Length != len(raw) ||
		r.From != "" || r.Next != "" || r.Segment.IsValid() || r.Fragments != 0 ||
		r.Decision != want.decision || r.Reason != want.reason || r.Answer != want.answer || r.Outcome != outcome {
		t.Errorf("the tun record was %+v, want %s from %s to %s with reason %q, answer %q and outcome %v", r, want.decision, src, dst, want.reason, want.answer, outcome)
	}
}
