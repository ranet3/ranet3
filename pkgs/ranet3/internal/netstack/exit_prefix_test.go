// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"net/netip"
	"testing"
)

type declinePrefixCase struct {
	name       string
	refuse     bool
	verdict    Verdict
	match      Match
	prediction Explanation
	outcome    TraceOutcome
	code       byte
	counts     TransitCounters
}

func TestExitDeclinedAtPrefixBoundaries(t *testing.T) {
	quarters := countedShapes[2].prefixes
	// The second IPv4 quarter ends in the loopback block.
	v4, v6 := segPrefix(quarters[2]), segPrefix(quarters[5])
	broadcast := segPrefix(quarters[3]).Addr().Prev()
	counted := Match{Bits: 2, Counted: true}
	declined := Explanation{Decision: TraceAnswer, Reason: "exit_declined", Answer: "prohibited"}
	forward := Explanation{Decision: TraceForward, Next: "peer", MTU: tracedMTU}
	held := Explanation{Decision: TraceAnswer, Reason: "held", Answer: "no_route"}
	miss := Explanation{Decision: TraceAnswer, Reason: "no_route", Answer: "no_route"}
	for _, c := range []struct {
		name          string
		prefix        netip.Prefix
		dst           netip.Addr
		local, remote TraceOutcome
	}{
		{"ipv4/base", v4, v4.Addr(), TraceNotAnswerable, TraceSent},
		{"ipv4/first", v4, v4.Addr().Next(), TraceSent, TraceSent},
		{"ipv4/last", v4, broadcast.Prev(), TraceSent, TraceSent},
		{"ipv4/broadcast", v4, broadcast, TraceNotAnswerable, TraceNotAnswerable},
		{"ipv6/base", v6, v6.Addr(), TraceNotAnswerable, TraceSent},
		{"ipv6/first", v6, v6.Addr().Next(), TraceSent, TraceSent},
	} {
		if got, want := namesNoHost(c.dst, 2), c.local == TraceNotAnswerable; got != want {
			t.Errorf("%s namesNoHost returned %t, want %t", c.name, got, want)
		}
		prohibited, loopCode := byte(13), byte(0)
		loop := Explanation{Decision: TraceAnswer, Reason: "looped", Answer: "no_route"}
		if c.dst.Is6() {
			prohibited, loopCode = 1, 3
			loop.Answer = "address_unreachable"
		}
		loopOutcome := TraceSent
		if c.local == TraceNotAnswerable {
			loop = Explanation{Decision: TraceDrop, Reason: "looped"}
			loopOutcome = TraceNoAnswer
		}
		host := Match{Bits: c.dst.BitLen()}
		for _, tc := range []declinePrefixCase{
			{"local", true, RouteLocal, counted, declined, c.local, prohibited, TransitCounters{ExitDeclined: 1}},
			{"peer", true, RoutePeer, counted, declined, c.remote, prohibited, TransitCounters{ExitDeclined: 1}},
			{"held", true, RouteHeld, counted, declined, c.remote, prohibited, TransitCounters{ExitDeclined: 1}},
			{"miss", true, RouteNone, Match{}, declined, TraceSent, prohibited, TransitCounters{ExitDeclined: 1}},
			{"more_specific", true, RoutePeer, host, forward, TraceNoAnswer, 0, TransitCounters{}},
			{"off/local", false, RouteLocal, counted, loop, loopOutcome, loopCode, TransitCounters{Looped: 1}},
			{"off/peer", false, RoutePeer, counted, forward, TraceNoAnswer, 0, TransitCounters{}},
			{"off/held", false, RouteHeld, counted, held, c.remote, 0, TransitCounters{Held: 1}},
			{"off/miss", false, RouteNone, Match{}, miss, TraceSent, 0, TransitCounters{NoRoute: 1}},
		} {
			tc.prediction.Match = tc.match
			if tc.outcome == TraceSent {
				tc.counts.Answered = 1
			}
			name := c.name + "/" + tc.name
			t.Run(name+"/traced", func(t *testing.T) {
				declinePrefixRead(t, c.prefix, c.dst, tc, true)
			})
			t.Run(name+"/untraced", func(t *testing.T) {
				declinePrefixRead(t, c.prefix, c.dst, tc, false)
			})
		}
	}
}

func declinePrefixRead(t *testing.T, prefix netip.Prefix, dst netip.Addr, want declinePrefixCase, traced bool) {
	t.Helper()
	src := ownSource[familyOf(dst)]
	raw := udpPacket(src, dst, 200, false)
	var mesh *Mesh
	build := func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
		tb.Helper()
		m, dev := heldMesh(tb, 1, nil)
		mesh = m
		m.SetAnswerTTL(64)
		m.SetAnswerSources(AnswerSources{})
		if want.refuse {
			m.SetSteering(m.Steering().WithRefusal())
		}
		if group(dst) || martian(src, dst) || m.inOverlay(dst) || m.holdsAddress(dst) {
			tb.Fatalf("read from %s to %s is ineligible for the prefix case", src, dst)
		}
		if s := m.Steering(); s.RefusesDefault() != want.refuse || s.Default() != nil || s.Lookup(src, dst) != nil {
			tb.Fatal("unexpected steering for the read")
		}
		var via, next *Peer
		switch want.verdict {
		case RouteLocal:
			via = Local
		case RoutePeer:
			next = peers.peer(tb, "peer")
			next.SetMTU(tracedMTU)
			via = next
		case RouteHeld:
			via = Unreachable
		}
		if via != nil {
			m.Routes.Set(netip.Prefix{}, prefix, via)
			if want.match.Bits == dst.BitLen() {
				m.Routes.Set(netip.Prefix{}, hostPrefix(dst), via)
			}
		}
		if p, v, match := m.Routes.Resolve(src, dst); p != next || v != want.verdict || match != want.match {
			tb.Fatalf("route to %s has peer %p verdict %v match %+v, want %p %v %+v", dst, p, v, match, next, want.verdict, want.match)
		}
		return m, dev
	}
	got := readOn(t, build, bytes.Clone(raw), traced)
	e := want.prediction
	if got.explained != e {
		t.Errorf("ExplainRead gave %+v, want %+v", got.explained, e)
	}
	if got.counted != want.counts {
		t.Errorf("read counted %+v, want %+v", got.counted, want.counts)
	}
	if traced {
		if len(got.records) != 1 {
			t.Fatalf("read produced %d records, want one", len(got.records))
		}
		r := got.records[0]
		if r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst || r.From != "" ||
			r.Next != e.Next || r.Segment.IsValid() || r.Fragments != 0 || r.Decision != e.Decision ||
			r.Reason != e.Reason || r.Answer != e.Answer || r.Outcome != want.outcome {
			t.Errorf("record %+v, want tun read from %s to %s with %+v and outcome %v", r, src, dst, e, want.outcome)
		}
	}
	if got.to != e.Next || got.toward != e.Next {
		t.Errorf("sent to %q with session toward %q, want %q", got.to, got.toward, e.Next)
	}
	if e.Decision == TraceForward {
		if len(got.sent) != 1 || !bytes.Equal(got.sent[0], raw) {
			t.Errorf("peer took %d packets, want the unchanged read once", len(got.sent))
		}
	} else if len(got.sent) != 0 {
		t.Errorf("peer took %d packets, want none", len(got.sent))
	}
	if want.outcome != TraceSent {
		untouched(t, mesh)
		if len(got.written) != 0 {
			t.Errorf("tun took %d packets, want none", len(got.written))
		}
		return
	}
	if source, node := mesh.ICMPWithheld(); source != 0 || node != 0 {
		t.Errorf("source withheld %d and node withheld %d, want neither", source, node)
	}
	if sources := held(t, &mesh.icmpLimit); sources != 1 || mesh.icmpLimit.node.full.Load() == 0 {
		t.Errorf("limit holds %d sources, want a draw on one source and the node", sources)
	}
	if len(got.written) != 1 {
		t.Fatalf("tun took %d packets, want one answer", len(got.written))
	}
	if dst.Is4() {
		checkICMPv4(t, got.written[0], raw, dst, 3, want.code, 0)
	} else {
		checkICMPv6(t, got.written[0], raw, dst, 1, want.code, 0)
	}
}

func TestNamesNoHostPointToPointAndSingleHost(t *testing.T) {
	for _, family := range []int{4, 6} {
		addr := ownSource[family]
		bits := addr.BitLen()
		base := netip.PrefixFrom(addr, bits-2).Masked().Addr()
		if !namesNoHost(base, bits-2) {
			t.Errorf("the base of %s/%d was treated as a host", base, bits-2)
		}
		last := base.Next().Next().Next()
		if got := namesNoHost(last, bits-2); got != addr.Is4() {
			t.Errorf("namesNoHost for %s in %s/%d returned %t, want %t", last, base, bits-2, got, addr.Is4())
		}
		for _, dst := range []netip.Addr{base, base.Next()} {
			for _, length := range []int{bits - 1, bits} {
				if namesNoHost(dst, length) {
					t.Errorf("%s must name a host under /%d", dst, length)
				}
			}
		}
	}
}
