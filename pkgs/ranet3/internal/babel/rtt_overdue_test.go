// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// TestOverdueAnswerKeepsTheRTTPenalty is the regression check for a link
// whose answers fall behind past rttTimestampHorizon. A neighbor answers this
// node's Hellos 100 s late, which costs the link its whole RTT penalty, and
// then four minutes late, answers RFC 9616 section 3.3 takes no sample from.
// Once rttExpiry has dropped the last sample the link has no usable one, and
// it must still cost at least what the 100 s answers made it cost rather than
// its bare rx cost, less than any measured link.
func TestOverdueAnswerKeepsTheRTTPenalty(t *testing.T) {
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	atBoot := boot()
	var elapsed time.Duration
	neighborHoldNow = func() time.Duration { return atBoot + elapsed }
	start := time.Now()
	s, n, _ := captureSpeaker(t, Config{})
	params := DefaultCostParams()
	measured := params.RxCost + params.RTT.Weight

	// answer is the neighbor's Hello with an IHU echoing the Hello this node
	// sent late ago, which the neighbor read 1 ms before its own Hello left
	answer := func(seqno uint16, late time.Duration) {
		theirs := 7_000_000 + uint32(seqno)*4_000_000
		pkt := EncodePacket([]RawTLV{
			EncodeHello(Hello{Seqno: seqno, Interval: 400, TxTS: theirs, HasTS: true}),
			EncodeIHU(IHU{RxCost: 96, Interval: 400, OriginTS: nowMicros() - uint32(late/time.Microsecond), ReceiveTS: theirs - 1000, HasTS: true}),
		})
		s.mu.Lock()
		defer s.mu.Unlock()
		s.handlePacketLocked(n, n.addr, pkt, start.Add(elapsed), nowMicros())
	}
	cost := func() uint16 {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sweepExpiredLocked(start.Add(elapsed))
		return n.linkCost(neighborHoldNow(), s.cost)
	}

	answer(1, 100*time.Second)
	if got := cost(); got != measured {
		t.Fatalf("answers 100 s late cost the link %d, want %d", got, measured)
	}
	for seqno := uint16(2); seqno <= 12; seqno++ {
		elapsed += 4 * time.Second
		answer(seqno, 4*time.Minute)
		if got := cost(); got < measured {
			t.Fatalf("%s after the answers fell four minutes behind, the link costs %d, less than the %d it cost at 100 s", elapsed, got, measured)
		}
	}
}

// TestLapsedRTTTakesTheWholePenalty is the regression check for the other way a
// link's round trip becomes unknown while the link still answers: its IHUs keep
// coming with a finite rxcost but stop echoing this node's Hellos. Once
// rttExpiry has dropped the measurement the link takes the whole penalty, not
// its bare rx cost, until a usable sample comes, and that sample starts the
// measurement over.
func TestLapsedRTTTakesTheWholePenalty(t *testing.T) {
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	atBoot := boot()
	var elapsed time.Duration
	neighborHoldNow = func() time.Duration { return atBoot + elapsed }
	start := time.Now()
	s, n, _ := captureSpeaker(t, Config{})
	params := DefaultCostParams()
	const rtt = 100 * time.Millisecond
	sampled := params.RxCost + params.RTTPenalty(rtt, true)
	whole := params.RxCost + params.RTT.Weight

	// answer is the neighbor's Hello and IHU, the IHU echoing a Hello this node
	// sent rtt ago when echo is set and carrying no timestamps when it is not
	answer := func(seqno uint16, echo bool) {
		theirs := 7_000_000 + uint32(seqno)*4_000_000
		ihu := IHU{RxCost: 96, Interval: 400}
		if echo {
			ihu.OriginTS, ihu.ReceiveTS, ihu.HasTS = nowMicros()-uint32(rtt/time.Microsecond), theirs, true
		}
		pkt := EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: seqno, Interval: 400, TxTS: theirs, HasTS: true}), EncodeIHU(ihu)})
		s.mu.Lock()
		defer s.mu.Unlock()
		s.handlePacketLocked(n, n.addr, pkt, start.Add(elapsed), nowMicros())
	}
	cost := func() uint16 {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sweepExpiredLocked(start.Add(elapsed))
		return n.linkCost(neighborHoldNow(), s.cost)
	}

	answer(1, true)
	if got := cost(); got != sampled {
		t.Fatalf("a %s round trip costs the link %d, want %d", rtt, got, sampled)
	}
	seqno := uint16(2)
	for ; seqno <= 8; seqno++ {
		elapsed += 4 * time.Second
		answer(seqno, false)
	}
	if got := cost(); got != whole {
		t.Fatalf("%s after the IHUs stopped echoing, with the neighbor's Hellos and rxcost still arriving, the link costs %d, want the whole penalty, %d", elapsed, got, whole)
	}
	elapsed += 4 * time.Second
	answer(seqno, true)
	if got := cost(); got != sampled {
		t.Fatalf("a usable sample after the lapse leaves the link at %d, want %d", got, sampled)
	}
}

// TestUnansweredLinkTakesTheWholePenalty is the regression check for a link
// whose answers are overdue from its first Hello, as with a neighbor already
// stalled when its session comes up: its Hellos carry timestamps and its IHUs a
// finite rxcost, but no IHU echoes one of this node's Hellos. It takes the
// whole penalty, not its bare rx cost, until its first usable sample, and a
// neighbor that timestamps nothing is not measured and takes none.
func TestUnansweredLinkTakesTheWholePenalty(t *testing.T) {
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	atBoot := boot()
	var elapsed time.Duration
	neighborHoldNow = func() time.Duration { return atBoot + elapsed }
	start := time.Now()
	params := DefaultCostParams()
	const rtt = 100 * time.Millisecond

	for _, stamped := range []bool{true, false} {
		s, n, _ := captureSpeaker(t, Config{})
		answer := func(seqno uint16, echo bool) {
			hello := Hello{Seqno: seqno, Interval: 400}
			if stamped {
				hello.TxTS, hello.HasTS = 7_000_000+uint32(seqno)*4_000_000, true
			}
			ihu := IHU{RxCost: 96, Interval: 400}
			if echo {
				ihu.OriginTS, ihu.ReceiveTS, ihu.HasTS = nowMicros()-uint32(rtt/time.Microsecond), hello.TxTS, true
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			s.handlePacketLocked(n, n.addr, EncodePacket([]RawTLV{EncodeHello(hello), EncodeIHU(ihu)}), start.Add(elapsed), nowMicros())
		}
		cost := func() uint16 {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.sweepExpiredLocked(start.Add(elapsed))
			return n.linkCost(neighborHoldNow(), s.cost)
		}
		for seqno := uint16(1); seqno <= 4; seqno++ {
			elapsed += 4 * time.Second
			answer(seqno, false)
		}
		want := params.RxCost
		if stamped {
			want += params.RTT.Weight
		}
		if got := cost(); got != want {
			t.Fatalf("a link whose neighbor timestamps its Hellos (%v) and whose IHUs never echoed one costs %d, want %d", stamped, got, want)
		}
		if !stamped {
			continue
		}
		elapsed += 4 * time.Second
		answer(5, true)
		if got, want := cost(), params.RxCost+params.RTTPenalty(rtt, true); got != want {
			t.Fatalf("the first usable sample leaves the link at %d, want %d", got, want)
		}
	}
}

// TestNeighborThatStopsTimestampingTakesNoPenalty: RFC 9616 section 8 has a
// node fall back to no round trip for a neighbor that sends no timestamps. A
// neighbor whose Hellos carry timestamps, with no IHU echoing one, takes the
// whole penalty, none once its Hellos come without them, and the whole penalty
// again when they come back.
func TestNeighborThatStopsTimestampingTakesNoPenalty(t *testing.T) {
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	atBoot := boot()
	var elapsed time.Duration
	neighborHoldNow = func() time.Duration { return atBoot + elapsed }
	start := time.Now()
	s, n, _ := captureSpeaker(t, Config{})
	params := DefaultCostParams()
	hello := func(seqno uint16, stamped bool) {
		h := Hello{Seqno: seqno, Interval: 400}
		if stamped {
			h.TxTS, h.HasTS = 7_000_000+uint32(seqno)*4_000_000, true
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.handlePacketLocked(n, n.addr, EncodePacket([]RawTLV{EncodeHello(h), EncodeIHU(IHU{RxCost: 96, Interval: 400})}), start.Add(elapsed), nowMicros())
	}
	cost := func() uint16 {
		s.mu.Lock()
		defer s.mu.Unlock()
		return n.linkCost(neighborHoldNow(), s.cost)
	}
	for i, step := range []struct {
		stamped bool
		want    uint16
	}{{true, params.RxCost + params.RTT.Weight}, {false, params.RxCost}, {true, params.RxCost + params.RTT.Weight}} {
		elapsed += 4 * time.Second
		hello(uint16(i+1), step.stamped)
		if got := cost(); got != step.want {
			t.Fatalf("after a Hello with timestamps %v the link costs %d, want %d", step.stamped, got, step.want)
		}
	}
}

// TestWholePenaltyKeepsAFiniteRouteFinite works at the edge of the costs
// Config.Validate accepts. With rx plus rtt weight at maxWholeLinkCost, a route
// that has crossed wholePenaltyHops - 1 links at their whole penalty and comes
// in over one more, unmeasured, is still finite and is selected and installed.
// One more unit of weight is refused.
func TestWholePenaltyKeepsAFiniteRouteFinite(t *testing.T) {
	rx, weight := uint16(96), uint16(maxWholeLinkCost-96)
	cfg := Config{Cost: CostOptions{Rx: &rx, RTT: RTTOptions{Weight: &weight}}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate refused rx %d with rtt weight %d: %v", rx, weight, err)
	}
	over := weight + 1
	if err := (Config{Cost: CostOptions{Rx: &rx, RTT: RTTOptions{Weight: &over}}}).Validate(); err == nil {
		t.Fatalf("Validate accepted rx %d with rtt weight %d, past %d, so this is not the edge", rx, over, maxWholeLinkCost)
	}
	params := cfg.CostEffective()
	n := &neighborState{peer: &netstack.Peer{ID: "new"}}
	makeNeighborReachable(n)
	n.reportedCost, n.haveTheirHello = rx, true
	if link := n.linkCost(neighborHoldNow(), params); link != maxWholeLinkCost {
		t.Fatalf("the unmeasured link costs %d, want the whole %d, so the case proves nothing", link, maxWholeLinkCost)
	}
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:9::/48")}
	var installed routeSelection
	rt := newRouteTable(func(_ routeKey, sel routeSelection, _ *neighborState) { installed = sel })
	rt.cost = params
	metric := uint16((wholePenaltyHops - 1) * maxWholeLinkCost)
	rt.update(n, key, advertisement{routerID: [8]byte{9}, seqno: 1, metric: metric}, time.Hour, time.Now())
	if want := metric + maxWholeLinkCost; installed.neighbor != n || installed.cost != want {
		t.Fatalf("installed %+v, want the route advertised at %d through the unmeasured link at %d", installed, metric, want)
	}
}
