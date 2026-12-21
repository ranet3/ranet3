// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestExitDeclineICMPLimits(t *testing.T) {
	for _, family := range []int{4, 6} {
		for _, counted := range []bool{false, true} {
			for _, traced := range []bool{false, true} {
				name := fmt.Sprintf("IPv%d/counted=%t/traced=%t", family, counted, traced)
				t.Run(name, func(t *testing.T) {
					declineLimitCases(t, family, counted, traced)
				})
			}
		}
	}
}

func declineLimitCases(t *testing.T, family int, counted, traced bool) {
	src, dst := ownSource[family], transitNowhere[family]
	route, verdict := hostPrefix(transitFar[family]), RouteNone
	if counted {
		route, verdict = netip.PrefixFrom(dst, 0).Masked(), RoutePeer
	}
	const burst = icmpSourceBurst
	for _, c := range []struct {
		name          string
		tokens        int
		before, after decided
		outcome       TraceOutcome
	}{
		{"source", burst + 1, decided{allowed: burst, bySource: 1}, decided{allowed: burst, bySource: 2}, TraceWithheld},
		{"node", burst - 1, decided{allowed: burst - 1, byNode: 1}, decided{allowed: burst - 1, byNode: 2}, TraceWithheld},
		{"last token", burst, decided{allowed: burst - 1}, decided{allowed: burst}, TraceSent},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, dev := heldMesh(t, 1, nil)
			m.SetSteering(m.Steering().WithRefusal())
			m.SetAnswerSources(AnswerSources{})
			m.SetAnswerTTL(64)

			if m.segmentsStarted.IsZero() {
				m.startSegmentReports()
			}
			// Both buckets judge the read at the last draw if the mesh clock trails it.
			capHolding(m, c.tokens)
			limit := &m.icmpLimit
			last, full := limit.node.last.Load(), limit.node.full.Load()
			n := c.before.allowed + c.before.bySource + c.before.byNode
			if got := draws(limit, time.Duration(last), src, n); got != c.before {
				t.Fatalf("initial draws gave %+v, want %+v", got, c.before)
			}
			declineLimitState(t, m, src, last, full, c.before)

			raw := udpPacket(src, dst, 100, false)
			got := readOn(t, func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
				exit := peers.peer(tb, "exit")
				exit.SetMTU(tracedMTU)
				m.Routes.Set(netip.Prefix{}, route, exit)
				if _, v, match := m.Routes.Resolve(src, dst); v != verdict || match.Counted != counted {
					tb.Fatalf("route gave verdict %v and match %+v, want verdict %v and counted %t", v, match, verdict, counted)
				}
				return m, dev
			}, raw, traced)

			declineLimitState(t, m, src, last, full, c.after)
			writes := c.after.allowed - c.before.allowed
			want := TransitCounters{ExitDeclined: 1, Answered: uint64(writes)}
			if got.counted != want {
				t.Errorf("read counted %+v, want %+v", got.counted, want)
			}
			if s := m.SegmentCounters(); s.Steered != 0 || s.Unrouted != 0 {
				t.Errorf("declined read changed steering counts to %+v", s)
			}
			if len(got.sent) != 0 {
				t.Errorf("sent %d packets to %q, want none", len(got.sent), got.to)
			}
			if traced {
				if len(got.records) != 1 {
					t.Fatalf("got %d trace records, want one", len(got.records))
				}
				r := got.records[0]
				if r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst ||
					r.From != "" || r.Next != "" || r.Segment.IsValid() || r.Fragments != 0 ||
					r.Decision != TraceAnswer || r.Reason != "exit_declined" || r.Answer != "prohibited" || r.Outcome != c.outcome {
					t.Errorf("got %+v, want exit_declined for a tun read from %s to %s with answer prohibited and outcome %v", r, src, dst, c.outcome)
				}
			}
			if len(got.written) != writes {
				t.Fatalf("tun took %d packets, want %d", len(got.written), writes)
			}
			if writes == 1 {
				if family == 4 {
					checkICMPv4(t, got.written[0], raw, dst, 3, 13, 0)
				} else {
					checkICMPv6(t, got.written[0], raw, dst, 1, 1, 0)
				}
			}
		})
	}
}

func declineLimitState(t *testing.T, m *Mesh, src netip.Addr, last, full int64, want decided) {
	t.Helper()
	if source, node := m.ICMPWithheld(); source != uint64(want.bySource) || node != uint64(want.byNode) {
		t.Errorf("withheld %d by source and %d by node, want %d and %d", source, node, want.bySource, want.byNode)
	}
	limit := &m.icmpLimit
	wantFull := full + int64(want.allowed)*int64(icmpNodeCost)
	if at, end := limit.node.last.Load(), limit.node.full.Load(); at != last || end != wantFull {
		t.Errorf("node last draw %d and full at %d, want %d and %d", at, end, last, wantFull)
	}
	entry := limit.shard(src).sources[src]
	if n := held(t, limit); n != 1 || entry == nil {
		t.Fatalf("limit holds %d sources with sender present %t, want only %s", n, entry != nil, src)
	}
	interval := int64(icmpSourceInterval6)
	if src.Is4() {
		interval = int64(icmpSourceInterval4)
	}
	bucket := icmpBucket{last: last, spent: int64(want.allowed) * interval}
	if got := entry.Value.(*icmpSource).bucket; got != bucket {
		t.Errorf("source bucket is %+v, want %+v", got, bucket)
	}
}
