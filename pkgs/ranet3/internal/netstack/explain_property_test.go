// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package netstack

import (
	"bytes"
	"log/slog"
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// the addresses the drift property draws packets between, by family
// the overlay's hosts, the internet, a network behind a peer, a LAN, the addresses no router forwards, and SIDs
var explainAddresses = map[int][]netip.Addr{
	4: {
		transitSender[4], transitOwn[4], transitFar[4], transitHeldHost[4], transitUnrouted[4], edgeAssigned[4],
		transitNowhere[4], transitStranger[4], edgeSubnetHost[4], edgeLAN[4],
		segAddr("169.254.0.9"), segAddr("224.0.0.1"), segAddr("255.255.255.255"), segAddr("127.0.0.1"), segAddr("0.0.0.0"),
	},
	6: {
		transitSender[6], transitOwn[6], transitFar[6], transitHeldHost[6], transitUnrouted[6], edgeAssigned[6],
		transitNowhere[6], transitStranger[6], edgeSubnetHost[6], edgeLAN[6],
		segAddr("fe80::9"), segAddr("ff02::1"), segAddr("::1"), segAddr("::"), segAddr("::ffff:192.0.2.3"),
		edgeOwnSID, edgeOtherSID, explainSegment,
	},
}

// the destination prefixes the drift property draws entries of, counting as a default and not, by family
var explainPrefixes = map[int][]netip.Prefix{
	4: {
		segPrefix("0.0.0.0/0"), segPrefix("0.0.0.0/1"), segPrefix("128.0.0.0/1"), segPrefix("192.0.0.0/2"),
		segPrefix("192.0.2.0/24"), segPrefix("203.0.113.0/24"), edgeSubnet[4], segPrefix("198.51.100.0/24"),
		hostPrefix(transitSender[4]), hostPrefix(transitOwn[4]), hostPrefix(transitFar[4]), hostPrefix(transitHeldHost[4]), hostPrefix(edgeAssigned[4]),
	},
	6: {
		segPrefix("::/0"), segPrefix("::/1"), segPrefix("2000::/3"), segPrefix("3fff::/20"),
		segPrefix("2001:db8::/32"), edgeSubnet[6], segPrefix("2001:db8:100::/64"), segPrefix("3fff:1::/64"), segPrefix("3fff:7::/64"),
		hostPrefix(transitSender[6]), hostPrefix(transitOwn[6]), hostPrefix(transitFar[6]), hostPrefix(transitHeldHost[6]), hostPrefix(edgeAssigned[6]),
	},
}

// the source prefixes an entry of the drift property may carry, RFC 9079's source-specific routes
var explainSources = map[int][]netip.Prefix{
	4: {segPrefix("192.0.2.0/24"), segPrefix("198.51.100.0/24")},
	6: {segPrefix("3fff::/20"), segPrefix("2001:db8:100::/64")},
}

// the steering entries the drift property draws, each through explainSegment and on to another node's SID where it draws two
var explainSteers = []srv6.Steer{
	{From: schema.PrefixFrom(hostPrefix(transitOwn[6]))},
	{From: schema.PrefixFrom(hostPrefix(transitOwn[4]))},
	{To: schema.PrefixFrom(segPrefix("2001:db8::/32"))},
	{To: schema.PrefixFrom(segPrefix("203.0.113.0/24"))},
}

// explainMesh is a transit node's mesh, its tun recording, with a feed of every record, this node's SID, and the table, settings, ownedOnly among them, the addresses its tun holds and steering hegel draws
// from is the peer of the session its packets arrive through, which the table may route to as to any other
func explainMesh(ht *propertyCase) (*Mesh, *Peer, *TraceFeed) {
	m, _ := startTransitMesh(nil)
	ht.Cleanup(m.Close)
	m.SetExit(&recordingExit{})
	mtu := hegel.Draw(ht, pbt.Spanning(1280, 1500))
	from, peer := (&recordingPeer{}).peer(ht, "from"), (&recordingPeer{}).peer(ht, "peer")
	from.SetMTU(mtu)
	peer.SetMTU(mtu)
	if !hegel.Draw(ht, hegel.Booleans()) {
		m.SetOverlay(nil)
	}
	m.SetTransit(hegel.Draw(ht, hegel.Booleans()))
	m.ownedOnly = hegel.Draw(ht, hegel.Booleans())
	m.SetAdvertisedReady(hegel.Draw(ht, hegel.Booleans()), hegel.Draw(ht, hegel.Booleans()))
	values := []*Peer{from, peer, Local, Assigned, Unreachable}
	var advertised []netip.Prefix
	for _, family := range []int{4, 6} {
		// the sender routed back, far routed on, this node's own address, and the family's way out drawn outright: this node's own default cap.egress advertises, another node's, a hold or none
		m.Routes.Set(netip.Prefix{}, hostPrefix(transitSender[family]), from)
		m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[family]), peer)
		m.Routes.Set(netip.Prefix{}, hostPrefix(transitOwn[family]), Local)
		switch out := exitShapes[0].prefixes[family][0]; hegel.Draw(ht, pbt.Spanning(0, 3)) {
		case 0:
			m.Routes.Set(netip.Prefix{}, out, Local)
			advertised = append(advertised, out)
		case 1:
			m.Routes.Set(netip.Prefix{}, out, peer)
		case 2:
			m.Routes.Set(netip.Prefix{}, out, Unreachable)
		}
		for _, destination := range pbt.Subset(ht, explainPrefixes[family], 0, len(explainPrefixes[family])) {
			var source netip.Prefix
			if hegel.Draw(ht, pbt.Spanning(0, 3)) == 0 {
				source = explainSources[family][hegel.Draw(ht, pbt.Spanning(0, len(explainSources[family])-1))]
			}
			value := values[hegel.Draw(ht, pbt.Spanning(0, len(values)-1))]
			m.Routes.Set(source, destination, value)
			if value == Local && !source.IsValid() && hegel.Draw(ht, hegel.Booleans()) {
				advertised = append(advertised, destination)
			}
		}
	}
	m.SetEgressPrefixes(advertised)
	// the addresses the tun holds, among this node's own, an address cap.table assigns it and another node's
	m.SetTunAddresses(pbt.Subset(ht, []netip.Addr{transitOwn[4], transitOwn[6], edgeAssigned[4], edgeAssigned[6], transitFar[4], transitFar[6]}, 0, 6))
	segments, err := srv6.NewLocalTable([]srv6.Segment{{SID: schema.AddrFrom(edgeOwnSID), Behavior: srv6.BehaviorEndDT46}}, transitOverlay)
	if err != nil {
		ht.Fatal(err)
	}
	m.SetSegments(segments)
	if steers := pbt.Subset(ht, explainSteers, 0, len(explainSteers)); len(steers) != 0 {
		via := []schema.Addr{schema.AddrFrom(explainSegment)}
		if hegel.Draw(ht, hegel.Booleans()) {
			via = append(via, schema.AddrFrom(edgeOtherSID))
		}
		for i := range steers {
			steers[i].Via = via
		}
		steering, err := srv6.NewSteerTable(steers, schema.MustAddr("3fff:b:0:100::1"))
		if err != nil {
			ht.Fatal(err)
		}
		m.SetSteering(steering)
		m.SetSteeringEnabled(hegel.Draw(ht, hegel.Booleans()))
	}
	switch hegel.Draw(ht, pbt.Spanning(0, 2)) {
	case 1:
		m.SetSteering(m.Steering().WithRefusal())
	case 2:
		steering, err := m.Steering().WithDefault(transitOwn[6], []netip.Addr{explainSegment})
		if err != nil {
			ht.Fatal(err)
		}
		m.SetSteering(steering)
	}
	// the steering's segment's /128 routed to a peer, the segment covered by another exit's ::/0 alone or by its /64 alone, neither of which the path reaches it through,
	// or left to the drawn table
	// where it is covered alone the entries stop and the internet's covers go, so the default decides explainOwnRead if one is set
	if m.Steering() != nil {
		switch kind := hegel.Draw(ht, pbt.Spanning(0, 3)); kind {
		case 0:
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(explainSegment, 128), peer)
		case 1, 2:
			for _, source := range append([]netip.Prefix{{}}, explainSources[6]...) {
				for _, cover := range []string{"3fff:1::/64", "3fff::/20", "2001:db8::/32"} {
					m.Routes.Remove(source, segPrefix(cover))
				}
			}
			for _, source := range append([]netip.Prefix{{}}, explainSources[4]...) {
				m.Routes.Remove(source, segPrefix("203.0.113.0/24"))
			}
			cover := "::/0"
			if kind == 2 {
				cover = "3fff:1::/64"
			}
			m.Routes.Set(netip.Prefix{}, segPrefix(cover), peer)
			m.SetSteeringEnabled(false)
		}
	}
	return m, from, openTrace(ht, m, TraceFilter{}, 0, control.TraceRateMax)
}

// explainOwnRead draws a packet from this node's own address to the internet, a read the path takes where it is drawn and the internet's covers are gone
func explainOwnRead(ht *propertyCase) []byte {
	family := []int{4, 6}[hegel.Draw(ht, pbt.Spanning(0, 1))]
	return udpPacket(transitOwn[family], transitNowhere[family], 100, false)
}

// explainAddress draws an address of family, either end of ends outright or any of explainAddresses admits takes
func explainAddress(ht *propertyCase, family int, ends [2]map[int]netip.Addr, admits func(netip.Addr) bool) netip.Addr {
	switch hegel.Draw(ht, pbt.Spanning(0, 2)) {
	case 0:
		return ends[0][family]
	case 2:
		return ends[1][family]
	}
	var allowed []netip.Addr
	for _, address := range explainAddresses[family] {
		if admits(address) {
			allowed = append(allowed, address)
		}
	}
	return allowed[hegel.Draw(ht, pbt.Spanning(0, len(allowed)-1))]
}

// explainPacket draws a packet from an address of sources to one of destinations admits takes, as explainAddress draws them, a hop limit around expiry
// of a size at or beside one of limits, well under them or well past the first
// and, where its family carries them, IPv4 options, a header failing its checksum, an IPv6 extension header or a packet it carries
// it is cut short one time in sixteen
func explainPacket(ht *propertyCase, limits []int, sources, destinations [2]map[int]netip.Addr, admits func(netip.Addr) bool) []byte {
	family := []int{4, 6}[hegel.Draw(ht, pbt.Spanning(0, 1))]
	source := explainAddress(ht, family, sources, func(netip.Addr) bool { return true })
	destination := explainAddress(ht, family, destinations, admits)
	sizes := []int{100}
	for _, limit := range limits {
		sizes = append(sizes, limit-1, limit, limit+1)
	}
	sizes = append(sizes, limits[0]+100)
	size := sizes[hegel.Draw(ht, pbt.Spanning(0, len(sizes)-1))]
	raw := withTTL(udpPacket(source, destination, size, hegel.Draw(ht, hegel.Booleans())), []byte{1, 2, 64}[hegel.Draw(ht, pbt.Spanning(0, 2))])
	// an option list that does not describe itself and a carried packet at an end of the span, the two kinds the fewest draws reach
	switch kind := hegel.Draw(ht, pbt.Spanning(0, 4)); {
	case kind == 1 && family == 4:
		raw = withOptions(raw, []byte{7, 7, 4, 0, 0, 0, 0, 0})
	case kind == 2 && family == 4:
		raw = withOptions(raw, []byte{131, 7, 4, 192, 0, 2, 3, 0})
	case kind == 4 && family == 4:
		raw = withOptions(raw, []byte{7, 9, 4, 0})
	case kind == 3 && family == 4:
		raw[10] ^= 0xff
	case kind == 1 && family == 6:
		raw = withRouting(raw, []byte{2, 4}[hegel.Draw(ht, pbt.Spanning(0, 1))])
	case kind == 2 && family == 6:
		raw = withDestinationOptions(raw)
	case kind == 4 && family == 6:
		inner := []int{4, 6}[hegel.Draw(ht, pbt.Spanning(0, 1))]
		raw = encapsulated(source, destination, udpPacket(transitOwn[inner], transitFar[inner], 100, false))
	}
	if hegel.Draw(ht, pbt.Spanning(0, 15)) == 0 {
		raw = raw[:len(raw)-10]
	}
	return raw
}

// named is the part of a record naming its packet's decision: its decision, reason and answer, the segment it was steered to or refused at
// and the next peer only for a forward, whose record alone names one
type named struct {
	Decision             TraceDecision
	Reason, Answer, Next string
	Segment              netip.Addr
}

// recorded is the part of r naming its packet's decision
func recorded(r TraceRecord) named {
	n := named{Decision: r.Decision, Reason: r.Reason, Answer: r.Answer, Segment: r.Segment}
	if r.Decision == TraceForward {
		n.Next = r.Next
	}
	return n
}

// walked is the part of a record e names, a steered read's segment the first of its policy's path
func walked(e Explanation) named {
	n := named{Decision: e.Decision, Reason: e.Reason, Answer: e.Answer}
	if e.Policy != nil {
		n.Segment = e.Policy.Path[0]
	}
	if e.Decision == TraceForward {
		n.Next = e.Next
	}
	return n
}

// decisionRecord is the one record of a packet's decision among records, the budget's refusal of a forward left out
func decisionRecord(ht *propertyCase, records []TraceRecord) TraceRecord {
	var decided []TraceRecord
	for _, r := range records {
		if r.Reason != "budget" {
			decided = append(decided, r)
		}
	}
	if len(decided) != 1 {
		ht.Fatalf("one packet drew %d records of its decision: %+v", len(decided), records)
	}
	return decided[0]
}

// over drawn tables, settings and steering, and drawn packets a session delivers that no segment of this node takes
// Explain names the decision, reason, answer and next peer of the record the tracer takes when decide runs the same packet
func TestExplainNamesWhatTheDecisionRecords(t *testing.T) {
	checkCases(t, func(ht *propertyCase) {
		m, from, feed := explainMesh(ht)
		// a sender the mesh routes back and a stranger, the internet and an overlay address no node announces, drawn outright
		for range hegel.Draw(ht, pbt.Spanning(1, 16)) {
			raw := explainPacket(ht, []int{from.MTU()}, [2]map[int]netip.Addr{transitSender, transitStranger}, [2]map[int]netip.Addr{transitNowhere, transitUnrouted}, func(a netip.Addr) bool { return !m.Segments().Holds(a) })
			explained := m.Explain(raw)
			m.DeliverInboundBatch(framed(bytes.Clone(raw)), from.MTU(), from, nil)
			if got, want := walked(explained), recorded(decisionRecord(ht, queued(feed))); got != want {
				ht.Fatalf("Explain of %x is %+v, the record %+v", raw, got, want)
			}
		}
		m.SetOverlay(transitOverlay)
		m.SetTransit(true)
		for _, family := range []int{4, 6} {
			source, destination := transitOwn[family], transitFar[family]
			m.Routes.Set(hostPrefix(destination), hostPrefix(source), Local)
			m.Routes.Set(hostPrefix(source), hostPrefix(destination), from)
			raw := udpPacket(source, destination, 100, false)
			explained := m.Explain(raw)
			m.DeliverInboundBatch(framed(bytes.Clone(raw)), from.MTU(), from, nil)
			if got, want := walked(explained), recorded(decisionRecord(ht, queued(feed))); got != want || got.Decision != TraceDrop {
				ht.Fatalf("Explain of own source is %+v, the record %+v", got, want)
			}
		}
	})
}

// for each segment and each kind of outer source, ExplainSegment names the drop the tracer records when the segment acts on a packet of that source
// and for a source it admits the segment records no drop of its own
// each packet carries one from transitSender to transitNowhere, which each segment passes on, so the outer source alone decides a refusal
func TestExplainSegmentNamesWhatTheSegmentRecords(t *testing.T) {
	for _, sid := range []netip.Addr{explainEnd, explainDT46, explainEgress} {
		for _, source := range []netip.Addr{transitSender[6], transitFar[6], transitStranger[6]} {
			n, feed := explainSegments(t, explainAllow, transitOverlay)
			path := []netip.Addr{sid}
			if sid == explainEnd {
				path = append(path, transitFar[6])
			}
			outer, err := srv6.Encapsulate(udpPacket(transitSender[6], transitNowhere[6], 100, false), source, path)
			if err != nil {
				t.Fatal(err)
			}
			_, explained, _ := n.m.ExplainSegment(source, sid)
			records := deliverTraced(n, feed, outer)
			if len(records) != 1 {
				t.Fatalf("a packet from %s to %s drew %d records: %+v", source, sid, len(records), records)
			}
			refusal := walked(explained)
			refusal.Segment = sid
			switch r := records[0]; {
			case explained.Decision == TraceDrop && recorded(r) != refusal:
				t.Errorf("ExplainSegment of %s at %s is %+v, the record %+v", source, sid, explained, r)
			case explained.Decision != TraceDrop && r.Decision == TraceDrop && r.Segment == sid:
				t.Errorf("ExplainSegment admits %s at %s, which the segment dropped as %+v", source, sid, r)
			}
		}
	}
}

// over the same, and drawn packets read off the tun
// ExplainRead names the decision, reason, answer, segment and next peer of the record the tracer takes when classify reads the same packet
func TestExplainReadNamesWhatTheChecksRecord(t *testing.T) {
	checkCases(t, func(ht *propertyCase) {
		m, from, feed := explainMesh(ht)
		// a read from this node's own address to the internet first, then this node's own address and a LAN host, the internet and an overlay host, drawn outright,
		// of sizes beside the session's MTU and beside it less the steering's overhead
		for i := range hegel.Draw(ht, pbt.Spanning(1, 16)) {
			var raw []byte
			if i == 0 {
				raw = explainOwnRead(ht)
			} else {
				raw = explainPacket(ht, []int{from.MTU(), from.MTU() - m.Steering().Overhead()}, [2]map[int]netip.Addr{transitOwn, edgeLAN}, [2]map[int]netip.Addr{transitNowhere, transitFar}, func(netip.Addr) bool { return true })
			}
			explained := m.ExplainRead(raw)
			if records := queued(feed); len(records) != 0 {
				ht.Fatalf("ExplainRead of %x recorded %+v", raw, records)
			}
			classifiedTo(m, bytes.Clone(raw))
			if got, want := walked(explained), recorded(decisionRecord(ht, queued(feed))); got != want {
				ht.Fatalf("ExplainRead of %x is %+v, the record %+v", raw, got, want)
			}
		}
	})
}

func TestExplainReadDeclinedExit(t *testing.T) {
	// The second quarter of each family has a unicast base outside the overlay.
	quarters := countedShapes[2].prefixes
	for _, prefix := range []string{quarters[1], quarters[5]} {
		cover := segPrefix(prefix)
		base := cover.Addr()
		host := base.Next()
		counted := Match{Bits: 2, Counted: true}
		local := Match{Bits: 2, Counted: true, Egress: true}
		for _, tc := range []struct {
			name    string
			dst     netip.Addr
			verdict Verdict
			match   Match
			outcome TraceOutcome
		}{
			{"miss", host, RouteNone, Match{}, TraceSent},
			{"peer", host, RoutePeer, counted, TraceSent},
			{"held", host, RouteHeld, counted, TraceSent},
			{"local", host, RouteLocal, local, TraceSent},
			{"peer base", base, RoutePeer, counted, TraceSent},
			{"held base", base, RouteHeld, counted, TraceSent},
			{"local base", base, RouteLocal, local, TraceNotAnswerable},
		} {
			t.Run(base.String()+"/"+tc.name, func(t *testing.T) {
				checkExitPrediction(t, cover, tc.dst, tc.verdict, tc.match, tc.outcome)
			})
		}
	}
}

func checkExitPrediction(t *testing.T, cover netip.Prefix, dst netip.Addr, verdict Verdict, match Match, fate TraceOutcome) {
	t.Helper()
	src := transitOwn[familyOf(dst)]
	var reports int
	n := newRecordingTransitNode(t, 1500, func(kind, peer string, attrs ...slog.Attr) {
		if kind == "netstack.transit.dropped" {
			reports++
		}
	})
	m := n.m
	m.SetAnswerSources(AnswerSources{})
	m.transitReport.next.Store(0)
	var peer *Peer
	switch verdict {
	case RoutePeer:
		peer = n.outPeer
		m.Routes.Set(hostPrefix(src), cover, peer)
	case RouteHeld:
		m.Routes.Set(netip.Prefix{}, cover, Unreachable)
	case RouteLocal:
		m.Routes.Set(netip.Prefix{}, cover, Local)
		m.SetEgressPrefixes([]netip.Prefix{cover})
	}
	if p, v, got := m.Routes.Resolve(src, dst); p != peer || v != verdict || got != match {
		t.Fatalf("route to %s has peer %p, verdict %v and match %+v, want %p, %v and %+v", dst, p, v, got, peer, verdict, match)
	}
	feed := openTrace(t, m, TraceFilter{}, 0, control.TraceRateMax)
	raw := udpPacket(src, dst, 100, false)
	check := func(want Explanation, next *Peer, outcome TraceOutcome) {
		t.Helper()
		packet := bytes.Clone(raw)
		got := m.ExplainRead(packet)
		if got != want || !bytes.Equal(packet, raw) {
			t.Fatalf("ExplainRead gave %+v and left %x, want %+v and %x", got, packet, want, raw)
		}
		for reason := range m.transitCounts {
			if count := m.transitCounts[reason].Load(); count != 0 {
				t.Fatalf("ExplainRead counted %d for reason %d", count, reason)
			}
		}
		if writes, records := len(n.tun.writes), queued(feed); writes != 0 || len(records) != 0 || reports != 0 || m.transitReport.next.Load() != 0 {
			t.Fatalf("ExplainRead left %d writes, records %+v, %d reports and next report %d", writes, records, reports, m.transitReport.next.Load())
		}
		if peers := classifiedTo(m, bytes.Clone(raw)); len(peers) != 1 || peers[0] != next {
			t.Fatalf("classified to %v, want one packet to %p", peers, next)
		}
		records := queued(feed)
		if len(records) != 1 {
			t.Fatalf("read drew %d records, want one, got %+v", len(records), records)
		}
		r := records[0]
		if recorded(r) != walked(got) || r.Outcome != outcome || r.Next != want.Next || r.Fragments != 0 ||
			r.Arrival != TraceArrivedTUN || r.From != "" || r.Source != src || r.Destination != dst {
			t.Fatalf("record %+v disagrees with %+v from %s to %s, want outcome %v", r, want, src, dst, outcome)
		}
	}
	if peer != nil {
		check(Explanation{Decision: TraceForward, Match: match, Next: peer.ID, MTU: 1500}, peer, TraceNoAnswer)
	}
	if peer != nil && dst == cover.Addr() {
		entry := srv6.Steer{To: schema.PrefixFrom(hostPrefix(dst)), Via: []schema.Addr{schema.AddrFrom(explainSegment)}}
		table, err := srv6.NewSteerTable([]srv6.Steer{entry}, schema.AddrFrom(transitOwn[6]))
		if err != nil {
			t.Fatal(err)
		}
		n.fromPeer.SetMTU(1500)
		m.Routes.Set(netip.Prefix{}, hostPrefix(explainSegment), n.fromPeer)
		m.SetSteering(table.WithRefusal())
		check(Explanation{Decision: TraceForward, Match: match, Policy: table.Lookup(src, dst), Next: n.fromPeer.ID, MTU: 1500}, n.fromPeer, TraceNoAnswer)
		m.SetSteeringEnabled(false)
	} else {
		m.SetSteering(m.Steering().WithRefusal())
	}
	check(Explanation{Decision: TraceAnswer, Reason: "exit_declined", Answer: "prohibited", Match: match}, nil, fate)
	if reports != 1 || m.transitCounts[transitExitDeclined].Load() != 1 {
		t.Fatalf("read drew %d reports and %d exit declines", reports, m.transitCounts[transitExitDeclined].Load())
	}

	// Only the actual reply can have spent any of the fresh mesh's two bursts.
	spent := 0
	if fate == TraceSent {
		spent = 1
	}
	for i := spent; i < int(icmpSourceBurst); i++ {
		if !m.takeICMPToken(src) {
			t.Fatalf("source draw %d of %d was withheld", i+1, icmpSourceBurst)
		}
	}
	for i := int(icmpSourceBurst); i < int(icmpNodeBurst); i++ {
		if !m.takeICMPToken(netip.Addr{}) {
			t.Fatalf("node draw %d of %d was withheld", i+1, icmpNodeBurst)
		}
	}
}
