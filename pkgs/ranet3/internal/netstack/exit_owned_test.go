// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"fmt"
	"net/netip"
	"testing"
)

type declineOwnedFate struct {
	transit        TransitCounters
	path           PathCounters
	peer           string
	decision       TraceDecision
	reason, answer string
	outcome        TraceOutcome
}

func TestExitDeclinedSourceOwnership(t *testing.T) {
	unowned := declineOwnedFate{
		transit:  TransitCounters{UnownedSource: 1},
		decision: TraceDrop,
		reason:   "unowned_source",
	}
	declined := declineOwnedFate{
		transit:  TransitCounters{ExitDeclined: 1, Answered: 1},
		decision: TraceAnswer,
		reason:   "exit_declined",
		answer:   "prohibited",
		outcome:  TraceSent,
	}
	steered := declineOwnedFate{
		path:     PathCounters{Steered: 1},
		peer:     "waypoint",
		decision: TraceForward,
	}
	for _, row := range []struct {
		name   string
		route  Verdict
		refuse bool
		// LAN and neighbor with ownedOnly off and on, then either owned source in both modes.
		open, strict, owned declineOwnedFate
	}{
		{"refusal/miss", RouteNone, true, declined, unowned, declined},
		{"refusal/peer", RoutePeer, true, unowned, unowned, declined},
		{"refusal/local", RouteLocal, true, unowned, unowned, declined},
		{"refusal/held", RouteHeld, true, unowned, unowned, declined},
		{"path/miss", RouteNone, false, unowned, unowned, steered},
		{"path/peer", RoutePeer, false, unowned, unowned, steered},
		{"path/local", RouteLocal, false, unowned, unowned, steered},
		{"path/held", RouteHeld, false, unowned, unowned, steered},
	} {
		for _, family := range []int{4, 6} {
			for _, ownedOnly := range []bool{false, true} {
				other := row.open
				if ownedOnly {
					other = row.strict
				}
				for _, source := range []struct {
					name string
					addr netip.Addr
					want declineOwnedFate
				}{
					{"LAN", edgeLAN[family], other},
					{"neighbor", edgeNeighbor[family], other},
					{"host", transitOwn[family], row.owned},
					{"assigned", edgeAssigned[family], row.owned},
				} {
					name := fmt.Sprintf("IPv%d/%s/ownedOnly=%t/%s", family, row.name, ownedOnly, source.name)
					t.Run(name, func(t *testing.T) {
						declineOwnedRead(t, source.addr, edgeInternet[family], netip.Prefix{}, row.route, row.refuse, ownedOnly, source.want)
					})
				}
			}
		}
	}

	for _, family := range []int{4, 6} {
		lan, neighbor := edgeLAN[family], edgeNeighbor[family]
		from := hostPrefix(lan)
		for _, ownedOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("IPv%d/refusal/forwardCounted/ownedOnly=%t", family, ownedOnly), func(t *testing.T) {
				declineOwnedRead(t, lan, neighbor, from, RoutePeer, true, ownedOnly, unowned)
			})
			t.Run(fmt.Sprintf("IPv%d/refusal/replyCounted/ownedOnly=%t", family, ownedOnly), func(t *testing.T) {
				want := declined
				if ownedOnly {
					want = unowned
				}
				declineOwnedRead(t, neighbor, lan, from, RouteNone, true, ownedOnly, want)
			})
		}
	}
}

func declineOwnedRead(t *testing.T, src, dst netip.Addr, from netip.Prefix, route Verdict, refuse, ownedOnly bool, want declineOwnedFate) {
	t.Helper()
	family := familyOf(src)
	m, dev := recordingMesh(t)
	dev.writes = make(chan recordedWrite, 2)
	m.SetOverlay(transitOverlay)
	m.SetAnswerTTL(64)
	m.ownedOnly = ownedOnly
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitOwn[family]), Local)
	m.Routes.Set(netip.Prefix{}, hostPrefix(edgeAssigned[family]), Assigned)
	table := pathSteering(t)
	if refuse {
		table = table.WithRefusal()
	}
	m.SetSteering(table)

	match := Match{Counted: route != RouteNone}
	raw := udpPacket(src, dst, 100, false)
	got := readOn(t, func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
		m.Routes.Set(netip.Prefix{}, hostPrefix(pathVia[0]), peers.peer(tb, "waypoint"))
		prefix := netip.PrefixFrom(dst, 0).Masked()
		reverse, reply := RouteLocal, Match{Bits: src.BitLen()}
		if from.IsValid() {
			if m.inOverlay(src) || m.inOverlay(dst) {
				tb.Fatal("the crossed read needs both endpoints outside the overlay")
			}
			m.Routes.Set(from, prefix, peers.peer(tb, "exit"))
			reverse, reply = RouteNone, Match{}
			if route == RouteNone {
				reverse, reply = RoutePeer, Match{Counted: true}
			}
		} else {
			switch route {
			case RoutePeer:
				m.Routes.Set(netip.Prefix{}, prefix, peers.peer(tb, "exit"))
			case RouteLocal:
				m.Routes.Set(netip.Prefix{}, prefix, Local)
			case RouteHeld:
				m.Routes.Set(netip.Prefix{}, prefix, Unreachable)
			}
			// The same default covers replies to the LAN and neighbor without making either source owned.
			if src == edgeLAN[family] || src == edgeNeighbor[family] {
				reverse, reply = route, match
			}
		}
		if _, v, entry := m.Routes.Resolve(src, dst); v != route || entry != match {
			tb.Fatalf("the read resolved to %v through %+v, want %v through %+v", v, entry, route, match)
		}
		if _, v, entry := m.Routes.Resolve(dst, src); v != reverse || entry != reply {
			tb.Fatalf("the reply resolved to %v through %+v, want %v through %+v", v, entry, reverse, reply)
		}
		return m, dev
	}, raw, true)

	if got.counted != want.transit {
		t.Errorf("the read counted %+v, want %+v", got.counted, want.transit)
	}
	if path := m.PathCounters(); path != want.path {
		t.Errorf("the path counted %+v, want %+v", path, want.path)
	}
	if total := m.SegmentCounters(); total.Steered != want.path.Steered || total.Unrouted != 0 {
		t.Errorf("the read counted %+v, want %d steered and none unrouted", total, want.path.Steered)
	}
	if e := got.explained; e.Match != match || e.Next != want.peer || e.Answer != want.answer ||
		e.Path != (want.peer != "") || (e.Policy != nil) != e.Path {
		t.Errorf("ExplainRead gave %+v, want match %+v, peer %q and answer %q", e, match, want.peer, want.answer)
	}
	if len(got.records) != 1 {
		t.Fatalf("the read produced %d trace records, want one", len(got.records))
	}
	r := got.records[0]
	if r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst || r.From != "" ||
		r.Fragments != 0 || want.peer == "" && r.Segment.IsValid() {
		t.Errorf("the trace recorded %+v for a tun read from %s to %s", r, src, dst)
	}
	if r.Decision != want.decision || r.Reason != want.reason || r.Answer != want.answer || r.Outcome != want.outcome || r.Next != want.peer {
		t.Errorf("the trace recorded %+v, want %v with reason %q, answer %q, outcome %v and peer %q",
			r, want.decision, want.reason, want.answer, want.outcome, want.peer)
	}
	if got.to != want.peer || len(got.sent) != int(want.path.Steered) {
		t.Fatalf("the read sent %d packets to %q, want %d to %q", len(got.sent), got.to, want.path.Steered, want.peer)
	}
	if want.peer != "" {
		checkAlongPath(t, got.sent[0], raw)
	}
	if len(got.written) != int(want.transit.Answered) {
		t.Fatalf("the read wrote %d packets into the tun, want %d", len(got.written), want.transit.Answered)
	}
	if want.transit.Answered != 0 {
		if family == 4 {
			checkICMPv4(t, got.written[0], raw, dst, 3, 13, 0)
		} else {
			checkICMPv6(t, got.written[0], raw, dst, 1, 1, 0)
		}
	}
}
