// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
)

func TestExitDeclinedBatchReport(t *testing.T) {
	synctest.Test(t, declineReportBatch)
}

func declineReportBatch(t *testing.T) {
	cases := []struct {
		src, dst       netip.Addr
		decision       TraceDecision
		reason, answer string
		outcome        TraceOutcome
	}{
		{transitOwn[4], transitNowhere[4], TraceAnswer, "exit_declined", "prohibited", TraceSent},
		{transitOwn[4], edgeHeld[4], TraceDeliver, "", "", TraceNoAnswer},
		{uplinkSource[6], transitNowhere[6], TraceAnswer, "exit_declined", "prohibited", TraceSent},
		{transitSender[4], transitFar[4], TraceDrop, "forged", "", TraceNoAnswer},
		{edgeHeld[6], transitOwn[6], TraceAnswer, "looped", "address_unreachable", TraceSent},
	}
	var n *transitNode
	var before TransitCounters
	var reports int
	n = newRecordingTransitNode(t, tracedMTU, func(kind, peer string, attrs ...slog.Attr) {
		if kind != "netstack.transit.dropped" {
			return
		}
		reports++
		want := []slog.Attr{
			slog.String("reason", "exit_declined"),
			slog.String("src", cases[0].src.String()),
			slog.String("dst", cases[0].dst.String()),
		}
		if peer != "" || len(attrs) != len(want) {
			t.Errorf("drop report names peer %q with fields %v, want no peer and %v", peer, attrs, want)
		}
		for _, field := range want {
			if !slices.ContainsFunc(attrs, field.Equal) {
				t.Errorf("drop report %v lacks %v", attrs, field)
			}
		}
		if writes := len(n.tun.writes); writes != 0 {
			t.Errorf("drop report followed %d tun writes, want it before the first reply", writes)
		}
		if got := n.m.TransitCounters(); got != before {
			t.Errorf("counters at the drop report are %+v, want %+v before the batch tally and reply", got, before)
		}
	})
	m := n.m
	holdOwn(m)
	m.Routes.Set(netip.Prefix{}, exitShapes[0].prefixes[4][0], n.outPeer)
	if peer, verdict, match := m.Routes.Resolve(cases[0].src, cases[0].dst); peer != n.outPeer || verdict != RoutePeer || !match.Counted {
		t.Fatal("first decline needs a counted route to the outbound peer")
	}
	if _, verdict, _ := m.Routes.Resolve(cases[2].src, cases[2].dst); verdict != RouteNone {
		t.Fatal("second decline needs an unmatched destination")
	}
	m.SetSteering(m.Steering().WithRefusal())
	m.SetTransit(false)
	m.SetAnswerSources(AnswerSources{})
	feed := openTrace(t, m, TraceFilter{}, 0, 100)

	// Only the tun batch starts with a report due.
	m.transitReport.next.Store(math.MaxInt64)
	session := udpPacket(transitSender[6], transitFar[6], 100, false)
	records := deliverTraced(n, feed, session)
	if len(records) != 1 || records[0].Arrival != TraceArrivedSession || records[0].Decision != TraceAnswer ||
		records[0].Reason != "refused" || records[0].Answer != "prohibited" || records[0].Outcome != TraceUnanswered {
		t.Fatalf("session with transit off recorded %+v, want one refused packet without an answer source", records)
	}
	before = m.TransitCounters()
	if before != (TransitCounters{Refused: 1, Unanswered: 1}) {
		t.Fatalf("session with transit off counted %+v, want one refused and one unanswered", before)
	}
	m.transitReport.next.Store(0)

	reads := make([][]byte, len(cases))
	for i, c := range cases {
		reads[i] = udpPacket(c.src, c.dst, 100, false)
	}
	b := newOutboundBatch(len(reads))
	fill(b, reads...)
	m.classify(b)

	if reports != 1 {
		t.Errorf("batch made %d drop reports, want one", reports)
	}
	want := before
	want.ExitDeclined += 2
	want.Delivered++
	want.Forged++
	want.Looped++
	want.Answered += 3
	if got := m.TransitCounters(); got != want {
		t.Errorf("batch moved counters from %+v to %+v, want %+v", before, got, want)
	}
	if len(b.shares) != 0 {
		t.Errorf("batch queued shares for %d peers, want none", len(b.shares))
	}
	for i := range reads {
		if peer := b.peers[i]; peer != nil {
			t.Errorf("read %d went to peer %q, want none", i, peer.ID)
		}
	}
	if from, out := n.from.packets(t), n.out.packets(t); len(from) != 0 || len(out) != 0 {
		t.Errorf("peers received %d and %d packets, want none", len(from), len(out))
	}

	records = queued(feed)
	if len(records) != len(cases) {
		t.Fatalf("batch recorded %d traces for %d reads", len(records), len(cases))
	}
	for i, c := range cases {
		r := records[i]
		if r.Arrival != TraceArrivedTUN || r.Source != c.src || r.Destination != c.dst ||
			r.Decision != c.decision || r.Reason != c.reason || r.Answer != c.answer || r.Outcome != c.outcome ||
			r.From != "" || r.Next != "" || r.Segment.IsValid() || r.Fragments != 0 {
			t.Errorf("read %d recorded %+v, want %+v from the tun without a peer, segment or fragments", i, r, c)
		}
	}

	var written [][]byte
	for len(n.tun.writes) != 0 {
		written = append(written, (<-n.tun.writes).packets...)
	}
	if len(written) != 4 {
		t.Fatalf("tun received %d packets, want a reply, a delivery and two replies", len(written))
	}
	checkICMPv4(t, written[0], reads[0], cases[0].dst, 3, 13, 0)
	if !bytes.Equal(written[1], reads[1]) {
		t.Errorf("second tun packet is %x, want the delivered read %x", written[1], reads[1])
	}
	checkICMPv6(t, written[2], reads[2], cases[2].dst, 1, 1, 0)
	checkICMPv6(t, written[3], reads[4], cases[4].dst, 1, 3, 0)
}
