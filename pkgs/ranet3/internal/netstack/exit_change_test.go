// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
)

func TestExitDeclinedKeepsIPv4PrefixAcrossDropReport(t *testing.T) {
	for _, c := range []struct {
		change        string
		before, after Verdict
		outcome       TraceOutcome
	}{
		{"remove", RouteHeld, RouteNone, TraceNotAnswerable},
		{"add", RouteNone, RouteHeld, TraceSent},
	} {
		for _, traced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/traced=%t", c.change, traced), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					declineChangeRead(t, traced, c.before, c.after, c.outcome)
				})
			})
		}
	}
}

func declineChangeRead(t *testing.T, traced bool, before, after Verdict, outcome TraceOutcome) {
	quarters := countedShapes[2].prefixes
	prefix := segPrefix(quarters[2])
	src, dst := ownSource[4], segPrefix(quarters[3]).Addr().Prev()
	m, dev := heldMesh(t, 1, nil)
	if !prefix.Contains(dst) || prefix.Contains(dst.Next()) || m.inOverlay(dst) {
		t.Fatal("the destination must end the quarter outside the overlay")
	}
	m.SetAnswerSources(AnswerSources{})
	m.SetAnswerTTL(47)
	m.SetSteering(m.Steering().WithRefusal())
	if before == RouteHeld {
		m.Routes.Set(netip.Prefix{}, prefix, Unreachable)
	}
	declineChangeRoute := func(want Verdict) {
		t.Helper()
		var match Match
		if want == RouteHeld {
			match = Match{Bits: 2, Counted: true}
		}
		if peer, got, entry := m.Routes.Resolve(src, dst); peer != nil || got != want || entry != match {
			t.Fatalf("route has peer %v, verdict %v and match %+v, want no peer, %v and %+v", peer != nil, got, entry, want, match)
		}
	}
	declineChangeRoute(before)
	var feed *TraceFeed
	if traced {
		feed = openTrace(t, m, TraceFilter{}, 0, 2)
	}
	reports := 0
	m.events = func(kind, peer string, attrs ...slog.Attr) {
		reports++
		want := []slog.Attr{
			slog.String("reason", "exit_declined"),
			slog.String("src", src.String()),
			slog.String("dst", dst.String()),
		}
		if reports != 1 || kind != "netstack.transit.dropped" || peer != "" || !slices.EqualFunc(attrs, want, slog.Attr.Equal) {
			t.Fatalf("unexpected event %d for the read, got %q with peer %q and attributes %v", reports, kind, peer, attrs)
		}
		declineChangeRoute(before)
		untouched(t, m)
		if got := m.TransitCounters(); got != (TransitCounters{}) || len(dev.writes) != 0 {
			t.Fatalf("the drop report saw counts %+v and %d writes, want neither", got, len(dev.writes))
		}
		if feed != nil && len(queued(feed)) != 0 {
			t.Fatal("the trace preceded the drop report")
		}
		if after == RouteNone {
			m.Routes.Remove(netip.Prefix{}, prefix)
		} else {
			m.Routes.Set(netip.Prefix{}, prefix, Unreachable)
		}
		declineChangeRoute(after)
	}

	raw := udpPacket(src, dst, 100, false)
	b := newOutboundBatch(1)
	fill(b, bytes.Clone(raw))
	m.classify(b)
	m.events = nil
	if reports != 1 {
		t.Fatalf("got %d drop reports, want one", reports)
	}
	declineChangeRoute(after)
	if b.peers[0] != nil || len(b.shares) != 0 || len(b.packets[0]) != 0 {
		t.Error("the declined read queued traffic for a peer")
	}
	if r := b.reads[0]; !bytes.Equal(b.slab[r.Offset:r.Offset+r.Size], raw) {
		t.Error("the declined read changed the original packet")
	}
	want := TransitCounters{ExitDeclined: 1}
	if outcome == TraceSent {
		want.Answered = 1
	}
	if got := m.TransitCounters(); got != want {
		t.Errorf("the read counted %+v, want %+v", got, want)
	}
	if feed != nil {
		records := queued(feed)
		if len(records) != 1 {
			t.Fatalf("got %d trace records, want one", len(records))
		}
		r := records[0]
		if r.Arrival != TraceArrivedTUN || r.Decision != TraceAnswer || r.Reason != "exit_declined" ||
			r.Answer != "prohibited" || r.Outcome != outcome || r.Source != src || r.Destination != dst ||
			r.From != "" || r.Next != "" || r.Segment.IsValid() || r.Fragments != 0 {
			t.Errorf("got trace %+v, want a declined tun read with prohibited answer %v", r, outcome)
		}
	}
	if outcome == TraceNotAnswerable {
		untouched(t, m)
		if got := len(dev.writes); got != 0 {
			t.Errorf("the original broadcast drew %d tun writes, want none", got)
		}
		return
	}

	declineChangeDraw(t, m, src)
	if got := len(dev.writes); got != 1 {
		t.Fatalf("the original miss drew %d tun writes, want one", got)
	}
	written := (<-dev.writes).packets
	if len(written) != 1 || len(written[0]) < 28 {
		t.Fatalf("expected one complete ICMPv4 answer, got %d packets", len(written))
	}
	answer := written[0]
	checkICMPv4(t, answer, raw, dst, 3, 13, 0)
	if answer[6] != 0x40 || answer[7] != 0 || answer[8] != 47 {
		t.Errorf("the answer carried flags and offset %x and TTL %d, want DF alone and TTL 47", answer[6:8], answer[8])
	}
}

func declineChangeDraw(t *testing.T, m *Mesh, src netip.Addr) {
	t.Helper()
	if source, node := m.ICMPWithheld(); source != 0 || node != 0 {
		t.Errorf("the source withheld %d answers and the node withheld %d, want neither", source, node)
	}
	sources, full := held(t, &m.icmpLimit), m.icmpLimit.node.full.Load()
	if sources != 1 || full == 0 {
		t.Errorf("the answer must draw from one source and the node, got %d sources and cap full at %d", sources, full)
	}
	// With the clock stopped, exactly one token must be missing from the source's burst.
	for i := range icmpSourceBurst {
		if got := m.takeICMPToken(src); got != (i < icmpSourceBurst-1) {
			t.Errorf("source draw %d after the read returned %t, want one token spent by the read", i+1, got)
			return
		}
	}
}
