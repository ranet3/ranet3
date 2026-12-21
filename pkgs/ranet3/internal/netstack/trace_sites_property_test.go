// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package netstack

import (
	"net/netip"
	"reflect"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// siteKind is a packet the property draws, of the families it applies to, and the record the decision gives it, reason a TraceRecord.Reason
type siteKind struct {
	name     string
	families []int
	packet   func(family int) []byte
	decision TraceDecision
	reason   string
	// forwarded is a kind the decision would forward, which it answers refused while cap.transit is off
	forwarded bool
	// budget is a kind whose peer's budget refuses it once forwarded
	budget bool
}

var both, v4, v6 = []int{4, 6}, []int{4}, []int{6}

// decideKinds are the packets of a session the property draws for a tracedNode
var decideKinds = []siteKind{
	{"forward", both, func(f int) []byte { return udpPacket(transitSender[f], transitFar[f], 100, false) }, TraceForward, "", true, false},
	{"cut", v4, func(f int) []byte { return udpPacket(transitSender[f], transitFar[f], tracedMTU+100, false) }, TraceForward, "", true, false},
	{"budget", both, func(f int) []byte { return udpPacket(transitSender[f], transitClosed[f], 100, false) }, TraceForward, "", true, true},
	{"deliver", both, func(f int) []byte { return udpPacket(transitSender[f], transitOwn[f], 100, false) }, TraceDeliver, "", false, false},
	{"link scope", v6, func(f int) []byte { return udpPacket(transitSender[f], segAddr("fe80::1"), 100, false) }, TraceDrop, "martian", false, false},
	{"group", both, func(f int) []byte {
		return udpPacket(transitSender[f], map[int]netip.Addr{4: segAddr("224.0.0.251"), 6: segAddr("ff02::fb")}[f], 100, false)
	}, TraceDrop, "session_multicast", false, false},
	{"egress", v4, func(f int) []byte { return udpPacket(transitSender[f], transitNowhere[f], 100, false) }, TraceEgress, "", false, false},
	{"not ready", v6, func(f int) []byte { return udpPacket(transitSender[f], transitNowhere[f], 100, false) }, TraceDrop, "not_ready", false, false},
	{"unrouted source", v4, func(f int) []byte { return udpPacket(transitStranger[f], transitNowhere[f], 100, false) }, TraceDrop, "unrouted_source", false, false},
	{"no route", both, func(f int) []byte { return udpPacket(transitSender[f], transitUnrouted[f], 100, false) }, TraceAnswer, "no_route", false, false},
	{"held", both, func(f int) []byte { return udpPacket(transitSender[f], transitHeldHost[f], 100, false) }, TraceAnswer, "held", false, false},
	{"expired", both, func(f int) []byte { return withTTL(udpPacket(transitSender[f], transitFar[f], 100, false), 1) }, TraceAnswer, "expired", true, false},
	{"expired with no way back", both, func(f int) []byte { return withTTL(udpPacket(transitStranger[f], transitFar[f], 100, false), 1) }, TraceAnswer, "expired", true, false},
	{"too big", both, func(f int) []byte { return udpPacket(transitSender[f], transitFar[f], tracedMTU+100, true) }, TraceAnswer, "too_big", true, false},
	{"martian", both, func(f int) []byte {
		return udpPacket(transitSender[f], map[int]netip.Addr{4: segAddr("127.0.0.1"), 6: segAddr("::1")}[f], 100, false)
	}, TraceDrop, "martian", false, false},
	{"source route", v4, func(f int) []byte {
		return withOptions(udpPacket(transitSender[f], transitFar[f], 100, false), []byte{131, 7, 4, 192, 0, 2, 3, 0})
	}, TraceDrop, "source_route", true, false},
	{"truncated", v4, func(f int) []byte { return udpPacket(transitSender[f], transitFar[f], 100, false)[:60] }, TraceDrop, "invalid", false, false},
}

// classifyKinds are the reads the property draws for a tracedLeaf
var classifyKinds = []siteKind{
	{"queued", both, func(f int) []byte { return udpPacket(transitOwn[f], transitFar[f], 100, false) }, TraceForward, "", false, false},
	{"multicast", both, func(f int) []byte {
		return udpPacket(transitOwn[f], map[int]netip.Addr{4: segAddr("224.0.0.1"), 6: segAddr("ff02::1")}[f], 100, false)
	}, TraceDrop, "multicast", false, false},
	{"link scope", v6, func(f int) []byte { return udpPacket(transitOwn[f], segAddr("fe80::1"), 100, false) }, TraceDrop, "martian", false, false},
	{"link-local source", v6, func(f int) []byte { return udpPacket(segAddr("fe80::1"), transitFar[f], 100, false) }, TraceAnswer, "martian", false, false},
	{"forged", both, func(f int) []byte { return udpPacket(transitSender[f], transitFar[f], 100, false) }, TraceDrop, "forged", false, false},
	{"routing header", v6, func(f int) []byte { return withRouting(udpPacket(transitOwn[f], transitFar[f], 100, false), 4) }, TraceDrop, "routing_header", false, false},
	{"sid", v6, func(f int) []byte { return udpPacket(transitOwn[f], edgeOwnSID, 100, false) }, TraceDrop, "sid", false, false},
	{"unowned source", both, func(f int) []byte { return udpPacket(edgeLAN[f], edgeInternet[f], 100, false) }, TraceDrop, "unowned_source", false, false},
	{"nested", v6, func(f int) []byte {
		return encapsulated(transitOwn[6], edgeOtherSID, encapsulated(transitOwn[4], transitFar[4], udpPacket(transitOwn[6], transitFar[6], 100, false)))
	}, TraceDrop, "nested", false, false},
	{"looped", both, func(f int) []byte { return udpPacket(transitOwn[f], edgeAssigned[f], 100, false) }, TraceAnswer, "looped", false, false},
	{"written back", both, func(f int) []byte { return udpPacket(transitOwn[f], edgeHeld[f], 100, false) }, TraceDeliver, "", false, false},
	{"unparseable", v4, func(int) []byte { return []byte{0x45, 0, 0, 10, 0, 0, 0, 0, 64, 17} }, TraceDrop, "invalid", false, false},
	{"held", both, func(f int) []byte { return udpPacket(transitOwn[f], transitHeldHost[f], 100, false) }, TraceAnswer, "held", false, false},
	{"too big", v6, func(f int) []byte { return udpPacket(transitOwn[f], transitFar[f], tracedMTU+100, false) }, TraceAnswer, "too_big", false, false},
	{"too big with DF", v4, func(f int) []byte { return udpPacket(transitOwn[f], transitFar[f], tracedMTU+100, true) }, TraceAnswer, "too_big", false, false},
	{"too big unanswerable", v6, func(int) []byte { return icmpv6Error(transitOwn[6], transitFar[6], tracedMTU+100) }, TraceAnswer, "too_big", false, false},
	{"cut", v4, func(f int) []byte { return udpPacket(transitOwn[f], transitFar[f], tracedMTU+100, false) }, TraceForward, "", false, false},
	{"uncut", v4, func(f int) []byte { return badChecksum(udpPacket(transitOwn[f], transitFar[f], tracedMTU+100, false)) }, TraceDrop, "too_big", false, false},
	{"options at fault", v4, func(f int) []byte {
		return withOptions(udpPacket(transitOwn[f], transitFar[f], tracedMTU+100, false), []byte{7, 9, 4, 0})
	}, TraceAnswer, "invalid", false, false},
}

// drawKinds draws a batch of kinds, each with a family it applies to
func drawKinds(tc hegel.TestCase, kinds []siteKind) ([]siteKind, [][]byte) {
	var drawn []siteKind
	var packets [][]byte
	for range hegel.Draw(tc, pbt.Spanning(1, 16)) {
		kind := kinds[hegel.Draw(tc, pbt.Spanning(0, len(kinds)-1))]
		family := kind.families[hegel.Draw(tc, pbt.Spanning(0, len(kind.families)-1))]
		drawn = append(drawn, kind)
		packets = append(packets, kind.packet(family))
	}
	return drawn, packets
}

// counted is the counters a record's decision and reason move, as TransitCounters names them, the answered among them only for an answer sent and the unsent for one unsent
func counted(records []TraceRecord) (counters TransitCounters, budget int) {
	byReason := map[string]*uint64{
		"expired": &counters.Expired, "no_route": &counters.NoRoute, "held": &counters.Held, "refused": &counters.Refused,
		"invalid": &counters.Invalid, "martian": &counters.Martian, "source_route": &counters.SourceRoute,
		"unrouted_source": &counters.UnroutedSource, "not_ready": &counters.NotReady, "too_big": &counters.TooBig,
		"session_multicast": &counters.SessionMulticast,
		"multicast":         &counters.Multicast, "forged": &counters.Forged, "routing_header": &counters.RoutingHeader, "sid": &counters.SID,
		"unowned_source": &counters.UnownedSource, "nested": &counters.Nested, "looped": &counters.Looped,
		"exit_declined": &counters.ExitDeclined,
	}
	for _, r := range records {
		switch r.Decision {
		case TraceForward:
			counters.Forwarded++
		case TraceDeliver, TraceEgress:
			counters.Delivered++
		default:
			if r.Reason == "budget" {
				budget++
				continue
			}
			*byReason[r.Reason]++
		}
		switch r.Outcome {
		case TraceSent:
			counters.Answered++
		case TraceUnsent:
			counters.Unsent++
		}
	}
	return counters, budget
}

// over drawn batches a session delivers, of every outcome the decision gives, with cap.transit on and off
// the records come in the order the packets did, one for each, the decision and reason each kind meets, and a budget drop after each forward its peer's budget refused
// and each counter of TransitCounters and the refusing peer's Dropped moved exactly as the records say
func TestTraceRecordsTheDecisionsCountersOnePerPacket(t *testing.T) {
	checkCases(t, func(ht *propertyCase) {
		n, feed := tracedNode(ht)
		transit := hegel.Draw(ht, hegel.Booleans())
		n.m.SetTransit(transit)
		kinds, packets := drawKinds(ht, decideKinds)
		records := deliverTraced(n, feed, packets...)
		var decided, budget []TraceRecord
		for _, r := range records {
			if r.Reason == "budget" {
				budget = append(budget, r)
			} else {
				decided = append(decided, r)
			}
		}
		if len(decided) != len(kinds) {
			ht.Fatalf("%d packets drew %d records but budget drops, want one each: %+v", len(kinds), len(decided), records)
		}
		refused := 0
		for i, kind := range kinds {
			decision, reason := kind.decision, kind.reason
			if kind.forwarded && !transit {
				decision, reason = TraceAnswer, "refused"
			}
			if r := decided[i]; r.Decision != decision || r.Reason != reason {
				ht.Fatalf("packet %d, %s with cap.transit %v, drew %v %q, want %v %q", i, kind.name, transit, r.Decision, r.Reason, decision, reason)
			}
			if kind.budget && transit {
				refused++
			}
		}
		if len(budget) != refused {
			ht.Fatalf("%d forwards to the closed peer drew %d budget drops", refused, len(budget))
		}
		want, dropped := counted(records)
		if got := n.m.TransitCounters(); got != want {
			ht.Fatalf("the decision counted %+v, the records say %+v", got, want)
		}
		if got := closedPeer(n).Dropped(); got != uint64(dropped) {
			ht.Fatalf("the closed peer dropped %d, the records say %d", got, dropped)
		}
	})
}

// over drawn reads off the tun of every outcome the checks give, the records come one for each packet in the order it was read, the decision and reason each kind meets
// each counter of TransitCounters moved as the records say, a forward under none, since a read classify queues or cuts for its peer is no transit
// the forwards cut into no fragment are the packets classify queued for their peer, and TooBigAnswered counts the answers about a size the records say were sent
func TestTraceRecordsTheChecksCountersOnePerRead(t *testing.T) {
	checkCases(t, func(ht *propertyCase) {
		m, feed := tracedLeaf(ht)
		kinds, packets := drawKinds(ht, classifyKinds)
		went := classifiedTo(m, packets...)
		records := queued(feed)
		if len(records) != len(kinds) {
			ht.Fatalf("%d reads drew %d records, want one each: %+v", len(kinds), len(records), records)
		}
		forwards, queuedReads, sizes := 0, 0, 0
		for i, kind := range kinds {
			r := records[i]
			if r.Decision != kind.decision || r.Reason != kind.reason {
				ht.Fatalf("read %d, %s, drew %v %q, want %v %q", i, kind.name, r.Decision, r.Reason, kind.decision, kind.reason)
			}
			wantQueued := kind.decision == TraceForward && len(packets[i]) <= tracedMTU
			if (went[i] != nil) != wantQueued || (r.Decision == TraceForward && r.Fragments == 0) != wantQueued {
				ht.Fatalf("read %d, %s, queued for %p with %d fragments, want queued %v", i, kind.name, went[i], r.Fragments, wantQueued)
			}
			if went[i] != nil {
				queuedReads++
			}
			if r.Decision == TraceForward && r.Fragments == 0 {
				forwards++
			}
			if r.Answer == answerKindNames[answerTooBig] && r.Outcome == TraceSent {
				sizes++
			}
		}
		if forwards != queuedReads {
			ht.Fatalf("%d forward records cut into no fragment for %d reads queued for their peer", forwards, queuedReads)
		}
		want, _ := counted(records)
		want.Forwarded = 0
		if got := m.TransitCounters(); got != want {
			ht.Fatalf("the checks counted %+v, the records say %+v", got, want)
		}
		if got := m.TooBigAnswered(); got != uint64(sizes) {
			ht.Fatalf("the reads answered %d about their size, the records say %d", got, sizes)
		}
		checkDeclinedReadTrace(ht)
	})
}

func checkDeclinedReadTrace(ht *propertyCase) {
	m, feed := tracedLeaf(ht)
	type read struct {
		raw  []byte
		site TraceRecord
		peer *Peer
	}
	var controls, reads []read
	// at most one family misses, so every batch declines a usable counted route
	miss := hegel.Draw(ht, pbt.Spanning(0, len(both)))
	for i, f := range both {
		src, dst := edgeAssigned[f], edgeInternet[f]
		size := hegel.Draw(ht, pbt.Spanning(100, tracedMTU-100))
		udp := func(from, to netip.Addr, site TraceRecord, peer *Peer) read {
			site.Source, site.Destination = from, to
			return read{udpPacket(from, to, size, false), site, peer}
		}
		if i == miss {
			m.Routes.Remove(netip.Prefix{}, netip.PrefixFrom(dst, 0).Masked())
			if _, verdict, _ := m.Routes.Resolve(src, dst); verdict != RouteNone {
				ht.Fatalf("IPv%d resolved to %v, want no route", f, verdict)
			}
		} else {
			exit, verdict, match := m.Routes.Resolve(src, dst)
			if verdict != RoutePeer || !match.Counted || exit == nil {
				ht.Fatalf("IPv%d default resolved to %p, verdict %v, match %+v", f, exit, verdict, match)
			}
			exit.SetMTU(tracedMTU)
			controls = append(controls, udp(src, dst, TraceRecord{Decision: TraceForward, Next: "exit"}, exit))
			reads = append(reads, udp(edgeLAN[f], dst, TraceRecord{Decision: TraceDrop, Reason: "unowned_source"}, nil))
		}
		peer, _, _ := m.Routes.Resolve(transitOwn[f], transitFar[f])
		if peer == nil {
			ht.Fatalf("IPv%d has no peer for an ordinary read", f)
		}
		reads = append(reads,
			udp(src, dst, TraceRecord{Decision: TraceAnswer, Reason: "exit_declined", Answer: "prohibited", Outcome: TraceSent}, nil),
			udp(transitOwn[f], transitFar[f], TraceRecord{Decision: TraceForward, Next: "peer"}, peer),
			udp(transitOwn[f], edgeHeld[f], TraceRecord{Decision: TraceDeliver}, nil),
			udp(transitOwn[f], src, TraceRecord{Decision: TraceAnswer, Reason: "looped", Answer: "address_unreachable", Outcome: TraceSent}, nil),
		)
	}
	for i := range hegel.Draw(ht, pbt.Spanning(1, 3)) {
		reads = append(reads, read{icmpv6Error(edgeAssigned[6], edgeInternet[6], tracedMTU+100+i), TraceRecord{
			Source: edgeAssigned[6], Destination: edgeInternet[6],
			Decision: TraceAnswer, Reason: "exit_declined", Answer: "prohibited", Outcome: TraceNotAnswerable,
		}, nil})
	}
	for i := len(reads) - 1; i > 0; i-- {
		j := hegel.Draw(ht, pbt.Spanning(0, i))
		reads[i], reads[j] = reads[j], reads[i]
	}

	check := func(batch []read) {
		packets := make([][]byte, len(batch))
		sites := make([]TraceRecord, len(batch))
		for i, item := range batch {
			packets[i], sites[i] = item.raw, item.site
			sites[i].Arrival = TraceArrivedTUN
			sites[i].Length = len(item.raw)
		}
		want, _ := counted(sites)
		want.Forwarded = 0
		went := classifiedTo(m, packets...)
		records := queued(feed)
		if len(records) != len(batch) {
			ht.Fatalf("%d reads drew %d records, want one each: %+v", len(batch), len(records), records)
		}
		for i, r := range records {
			got := decisionOf(r)
			got.Source, got.Destination, got.Length = r.Source, r.Destination, r.Length
			if went[i] != batch[i].peer || !reflect.DeepEqual(got, sites[i]) {
				ht.Fatalf("read %d queued for %p and drew %+v, want %p and %+v", i, went[i], got, batch[i].peer, sites[i])
			}
		}
		if got := m.TransitCounters(); got != want || m.TooBigAnswered() != 0 {
			ht.Fatalf("the checks counted %+v and %d size answers, want %+v and none", got, m.TooBigAnswered(), want)
		}
	}
	check(controls)
	m.SetSteering(m.Steering().WithRefusal())
	check(reads)
}
