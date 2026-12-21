// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

type declineCoversRoute struct {
	via   string // empty for a hold
	match Match
}

type declineCoversResult struct {
	to             string
	reason, answer string
	code           byte
	counted        TransitCounters
}

func TestExitDeclineFollowsTheWinningDestination(t *testing.T) {
	for _, family := range []int{4, 6} {
		inside, outside := transitUnrouted[family], edgeInternet[family]
		declined := declineCoversResult{
			reason: "exit_declined", answer: "prohibited", code: 1,
			counted: TransitCounters{ExitDeclined: 1, Answered: 1},
		}
		miss := declineCoversResult{
			reason: "no_route", answer: "no_route",
			counted: TransitCounters{NoRoute: 1, Answered: 1},
		}
		held := declineCoversResult{
			reason: "held", answer: "no_route",
			counted: TransitCounters{Held: 1, Answered: 1},
		}
		insideMiss, heldAnswer := miss, held
		if family == 4 {
			declined.code = 13
			insideMiss.answer, insideMiss.code = "host_unreachable", 1
			heldAnswer.answer, heldAnswer.code = "host_unreachable", 1
		}
		declineCoversRun(t, "inside miss", inside, insideMiss, insideMiss)
		declineCoversRun(t, "outside miss", outside, miss, declined)

		peer := declineCoversRoute{"peer", Match{Bits: outside.BitLen()}}
		narrowHold := declineCoversRoute{"", peer.match}
		toPeer := declineCoversResult{to: peer.via}
		var covers []declineCoversRoute
		for bits, shape := range countedShapes {
			exit := declineCoversRoute{fmt.Sprintf("exit%d", bits), Match{Bits: bits, Counted: true}}
			hold := declineCoversRoute{"", exit.match}
			toExit := declineCoversResult{to: exit.via}
			declineCoversRun(t, shape.name+"/outside peer", outside, toExit, declined, exit)
			declineCoversRun(t, shape.name+"/outside hold", outside, held, declined, append(covers, hold)...)
			declineCoversRun(t, shape.name+"/inside hold", inside, heldAnswer, heldAnswer, hold)
			declineCoversRun(t, shape.name+"/peer under hold", outside, toPeer, toPeer, hold, peer)

			covers = append(covers, exit)
			declineCoversRun(t, shape.name+"/inside peer", inside, toExit, toExit, covers...)
			declineCoversRun(t, shape.name+"/narrower peer", outside, toPeer, toPeer, append(covers, peer)...)
			declineCoversRun(t, shape.name+"/narrower hold", outside, heldAnswer, heldAnswer, append(covers, narrowHold)...)
		}
	}
}

func declineCoversRun(t *testing.T, name string, dst netip.Addr, ordinary, refusing declineCoversResult, routes ...declineCoversRoute) {
	t.Helper()
	family := familyOf(dst)
	src := ownSource[family]
	for _, reverse := range []bool{false, true} {
		if reverse && len(routes) == 0 {
			continue
		}
		for _, refuse := range []bool{false, true} {
			want := ordinary
			if refuse {
				want = refusing
			}
			for _, traced := range []bool{false, true} {
				label := fmt.Sprintf("IPv%d/%s/reverse=%t/refuse=%t/traced=%t", family, name, reverse, refuse, traced)
				t.Run(label, func(t *testing.T) {
					m, dev := heldMesh(t, 1, nil)
					m.SetAnswerTTL(64)
					if refuse {
						m.SetSteering(m.Steering().WithRefusal())
					}
					if m.inOverlay(dst) != (dst == transitUnrouted[family]) {
						t.Fatalf("unexpected overlay membership for %s", dst)
					}
					var match Match
					raw := udpPacket(src, dst, 100, false)
					got := readOn(t, func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
						match = declineCoversInstall(tb, m, peers, src, dst, routes, reverse)
						return m, dev
					}, bytes.Clone(raw), traced)
					declineCoversCheck(t, got, want, match, src, dst, raw, traced)
					if s, p := m.SegmentCounters(), m.PathCounters(); s.Steered != 0 || s.Unrouted != 0 || p != (PathCounters{}) {
						t.Errorf("unexpected segment counts %+v and path counts %+v", s, p)
					}
				})
			}
		}
	}
}

// Routes are given broadest first, so the last is the expected winner in either installation order.
func declineCoversInstall(tb testing.TB, m *Mesh, peers namedPeers, src, dst netip.Addr, routes []declineCoversRoute, reverse bool) Match {
	tb.Helper()
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[familyOf(dst)]), peers.peer(tb, "other"))
	type declineCoversEntry struct {
		prefix netip.Prefix
		next   *Peer
	}
	var entries []declineCoversEntry
	var winner *Peer
	var match Match
	verdict := RouteNone
	for _, route := range routes {
		next := Unreachable
		winner, verdict, match = nil, RouteHeld, route.match
		if route.via != "" {
			next = peers.peer(tb, route.via)
			next.SetMTU(DefaultMTU)
			winner, verdict = next, RoutePeer
		}
		if route.match.Counted {
			for _, prefix := range countedShapes[route.match.Bits].prefixes {
				entries = append(entries, declineCoversEntry{segPrefix(prefix), next})
			}
		} else {
			entries = append(entries, declineCoversEntry{hostPrefix(dst), next})
		}
	}
	if reverse {
		slices.Reverse(entries)
	}
	for _, e := range entries {
		m.Routes.Set(netip.Prefix{}, e.prefix, e.next)
	}
	p, v, got := m.Routes.Resolve(src, dst)
	if p != winner || v != verdict || got != match {
		tb.Fatalf("resolved to %s verdict %v match %+v, want %s verdict %v match %+v", peerID(p), v, got, peerID(winner), verdict, match)
	}
	return match
}

func declineCoversCheck(t *testing.T, got readResult, want declineCoversResult, match Match, src, dst netip.Addr, raw []byte, traced bool) {
	t.Helper()
	if got.counted != want.counted {
		t.Errorf("counted %+v, want %+v", got.counted, want.counted)
	}
	if got.to != want.to || got.toward != want.to {
		t.Errorf("sent to %q and chose session %q, want %q", got.to, got.toward, want.to)
	}
	if e := got.explained; e.Match != match || e.Next != want.to || e.Answer != want.answer || e.Policy != nil || e.Path {
		t.Errorf("explained %+v, want match %+v, peer %q and answer %q without steering", e, match, want.to, want.answer)
	}
	if traced {
		decision, outcome := TraceForward, TraceNoAnswer
		if want.answer != "" {
			decision, outcome = TraceAnswer, TraceSent
		}
		if len(got.records) != 1 {
			t.Errorf("got %d trace records, want one", len(got.records))
		} else if r := got.records[0]; r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst ||
			r.Decision != decision || r.Reason != want.reason || r.Answer != want.answer || r.Outcome != outcome ||
			r.Next != want.to || r.From != "" || r.Segment.IsValid() || r.Fragments != 0 {
			t.Errorf("recorded %+v, want %v from %s to %s through %q with reason %q, answer %q and outcome %v", r, decision, src, dst, want.to, want.reason, want.answer, outcome)
		}
	}
	if want.to != "" {
		if len(got.sent) != 1 || len(got.written) != 0 {
			t.Errorf("sent %d packets and wrote %d to the tun, want only the original packet on %s", len(got.sent), len(got.written), want.to)
		} else if !bytes.Equal(got.sent[0], raw) {
			t.Errorf("the packet sent to %s differs from the tun read", got.to)
		}
		return
	}
	if len(got.sent) != 0 || len(got.written) != 1 {
		t.Fatalf("sent %d packets and wrote %d to the tun, want only one tun answer", len(got.sent), len(got.written))
	}
	if dst.Is4() {
		checkICMPv4(t, got.written[0], raw, dst, 3, want.code, 0)
	} else {
		checkICMPv6(t, got.written[0], raw, dst, 1, want.code, 0)
	}
}
