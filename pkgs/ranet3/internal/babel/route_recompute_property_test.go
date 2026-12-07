// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// recomputeOrigins is how many origins announce each prefix, as several exits
// announce an anycast default
const recomputeOrigins = 3

func recomputeOriginOf(k, o int) [8]byte { return [8]byte{0xaa, byte(k >> 8), byte(k), byte(o + 1)} }

// TestRecomputeNeighborSelectsAsAFullReselection drives two speakers built
// alike with one random sequence of Hellos, timestamped or not, IHUs echoing
// them at round trips from 2 ms to past the horizon or not at all, link loss,
// updates from several origins per prefix with old and new seqnos, holds that
// run out inside the run, retractions, clock steps, passes at Run's deadline
// and between, and advertisements, which record feasibility distances. After
// each packet with a Hello or an IHU the second speaker also reselects every
// key of that neighbor in full. Every key's selection, its neighbor, cost,
// origin and seqno, and every route's ms(R) carried to the same instant have
// to agree after every step.
func TestRecomputeNeighborSelectsAsAFullReselection(t *testing.T) {
	var weighed [2]int
	pbt.Check(t, func(ht *hegel.T) {
		seed := hegel.Draw(ht, pbt.Spanning[uint64](0, math.MaxUint64))
		neighbors := hegel.Draw(ht, pbt.Spanning(2, 40))
		keys := hegel.Draw(ht, pbt.Spanning(1, 12))
		recomputeAgrees(t, ht, seed, neighbors, keys, 400, &weighed)
	})
	t.Logf("route costs weighed for Hellos and IHUs: narrowed %d, with the full reselection %d", weighed[0], weighed[1])
	if weighed[0]*2 > weighed[1] {
		t.Fatalf("the narrowed recompute weighed %d route costs against %d for the full one, so it hardly narrowed and the comparison says little", weighed[0], weighed[1])
	}
}

func recomputeAgrees(t *testing.T, ht *hegel.T, seed uint64, neighbors, keys, steps int, weighed *[2]int) {
	boot := neighborHoldNow
	defer func() { neighborHoldNow = boot }()
	atBoot := boot()
	var elapsed time.Duration
	neighborHoldNow = func() time.Duration { return atBoot + elapsed }
	start := time.Now()
	clock := func() time.Time { return start.Add(elapsed) }

	narrowed, a := recomputeSpeaker(t, neighbors)
	full, b := recomputeSpeaker(t, neighbors)
	both := []*Speaker{narrowed, full}
	rng := rand.New(rand.NewPCG(seed, 0x5eed))
	helloSeqno := make([]uint16, neighbors)
	stamps := make([]bool, neighbors)
	for j := range stamps {
		stamps[j] = rng.IntN(5) != 0
	}
	seqno := make([][recomputeOrigins]uint16, keys)
	for k := range seqno {
		for o := range recomputeOrigins {
			seqno[k][o] = 1
		}
	}
	intervals := []uint16{400, 400, 6000, 0xffff}
	rxcosts := []uint16{96, 96, 128, 256, 512, MetricInfinity}
	rtts := []time.Duration{2 * time.Millisecond, 30 * time.Millisecond, 300 * time.Millisecond, 900 * time.Millisecond,
		3 * time.Second, 100 * time.Second, 200 * time.Second, 300 * time.Second}

	hello := func(j int, interval uint16, withIHU bool) []byte {
		h := Hello{Seqno: helloSeqno[j], Interval: interval}
		if stamps[j] {
			h.TxTS, h.HasTS = uint32(j)*1_000_000+uint32(elapsed/time.Microsecond), true
		}
		tlvs := []RawTLV{EncodeHello(h)}
		if withIHU {
			u := IHU{RxCost: rxcosts[rng.IntN(len(rxcosts))], Interval: interval}
			if stamps[j] && rng.IntN(4) != 0 {
				rtt := rtts[rng.IntN(len(rtts))]
				u.OriginTS, u.ReceiveTS, u.HasTS = nowMicros()-uint32(rtt/time.Microsecond), h.TxTS-1000, true
			}
			tlvs = append(tlvs, EncodeIHU(u))
		}
		return EncodePacket(tlvs)
	}
	updates := func(count int) []byte {
		var tlvs []RawTLV
		for range count {
			k, o := rng.IntN(keys), rng.IntN(recomputeOrigins)
			if rng.IntN(25) == 0 {
				seqno[k][o]++
			}
			sq := seqno[k][o]
			if rng.IntN(4) == 0 {
				sq-- // a neighbor still on the origin's last seqno
			}
			metric := uint16(rng.IntN(900))
			if rng.IntN(12) == 0 {
				metric = MetricInfinity
			}
			tlvs = append(tlvs, EncodeRouterID(recomputeOriginOf(k, o)), EncodeUpdate(Update{AE: AEIPv6, Plen: 128,
				Interval: []uint16{400, 1600, 0xffff}[rng.IntN(3)], Seqno: sq, Metric: metric, Prefix: net.IP(recomputePrefix(k).Addr().AsSlice())}))
		}
		return EncodePacket(tlvs)
	}
	// apply hands both speakers one packet from neighbor j. After a link packet
	// the full speaker reselects every key j holds a route for at either
	// speaker: the narrowed speaker walks fewer keys, so it flushes an expired
	// retraction later and can hold a route for j the full speaker has dropped,
	// and its recompute reselects that key too.
	apply := func(j int, pkt []byte, link bool) {
		now := clock()
		narrowed.mu.Lock()
		held := make(map[routeKey]bool)
		for key, entry := range narrowed.routes.entries {
			if _, ok := entry.routes[a[j]]; ok {
				held[key] = true
			}
		}
		before := narrowed.routes.weighed
		narrowed.handlePacketLocked(a[j], a[j].addr, pkt, now, nowMicros())
		narrowedWeighed := narrowed.routes.weighed - before
		narrowed.mu.Unlock()
		full.mu.Lock()
		before = full.routes.weighed
		full.handlePacketLocked(b[j], b[j].addr, pkt, now, nowMicros())
		if link {
			for key, entry := range full.routes.entries {
				if _, ok := entry.routes[b[j]]; ok || held[key] {
					full.routes.selectRoute(key, entry, now)
				}
			}
			weighed[0] += narrowedWeighed
			weighed[1] += full.routes.weighed - before
		}
		full.mu.Unlock()
	}
	pass := func() {
		for _, s := range both {
			s.mu.Lock()
			s.sweepExpiredLocked(clock())
			s.mu.Unlock()
		}
	}
	// deadline is when Run would next pass on its own, the earlier of the two speakers'
	deadline := func() time.Time {
		var d time.Time
		for _, s := range both {
			s.mu.Lock()
			d = earlier(d, s.deadlineLocked())
			s.mu.Unlock()
		}
		return d
	}
	selections := func(s *Speaker) map[routeKey]string {
		out := make(map[routeKey]string, len(s.routes.entries))
		for key, entry := range s.routes.entries {
			if sel := entry.selected; sel.neighbor != nil {
				out[key] = fmt.Sprintf("%s at cost %d, origin %x seqno %d", sel.neighbor.peer.ID, sel.cost, sel.routerID, sel.seqno)
			}
		}
		return out
	}

	for j := range neighbors {
		helloSeqno[j] = 1
		apply(j, hello(j, 400, true), true)
		apply(j, updates(keys), false)
	}
	for step := range steps {
		elapsed += time.Duration(rng.IntN(800)) * time.Millisecond
		// Run passes at its deadline, before a packet that arrives after it. A
		// pass that comes late is TestHelloAfterTheSelectedRouteExpiredReselects
		// and TestHelloAfterTheSelectedLinkLapsedReselects.
		if d := deadline(); !d.IsZero() && !clock().Before(d) {
			pass()
		}
		j := rng.IntN(neighbors)
		var what string
		switch r := rng.IntN(100); {
		case r < 40:
			helloSeqno[j]++
			if rng.IntN(5) == 0 {
				helloSeqno[j] += uint16(1 + rng.IntN(3)) // Hellos lost on the way
			}
			what = "hello"
			apply(j, hello(j, intervals[rng.IntN(len(intervals))], r < 34), true)
		case r < 46:
			what = "ihu"
			apply(j, EncodePacket([]RawTLV{EncodeIHU(IHU{RxCost: rxcosts[rng.IntN(len(rxcosts))], Interval: intervals[rng.IntN(len(intervals))]})}), true)
		case r < 74:
			what = "update"
			apply(j, updates(1+rng.IntN(6)), false)
		case r < 80:
			what = "clock step"
			elapsed += time.Duration(5+rng.IntN(60)) * time.Second
		case r < 88:
			what = "pass"
			pass()
		default:
			what = "advertisement"
			for _, s := range both {
				s.mu.Lock()
				send := s.emitLocked(s.updateActions(clock()))
				s.mu.Unlock()
				send()
			}
		}
		got, want := selections(narrowed), selections(full)
		for key := range keys {
			k := routeKey{dest: recomputePrefix(key)}
			if got[k] != want[k] {
				ht.Fatalf("seed %d, %d neighbors, %d keys, step %d (%s from peer%03d): %s selects %q, a full reselection %q",
					seed, neighbors, keys, step, what, j, describeRoute(k), got[k], want[k])
			}
		}
		if diff := smoothedDifference(narrowed, full, clock()); diff != "" {
			ht.Fatalf("seed %d, %d neighbors, %d keys, step %d (%s from peer%03d): %s", seed, neighbors, keys, step, what, j, diff)
		}
	}
}

// smoothedDifference describes the first route both speakers hold at a finite
// metric whose ms(R), carried to now as smooth carries it, differs between
// them, and is empty where none does
func smoothedDifference(narrowed, full *Speaker, now time.Time) string {
	at := func(r *routeInfo, tau time.Duration) float64 {
		held := float64(r.smoothedCost)
		if r.smoothed <= held || tau <= 0 || !now.After(r.smoothedAt) {
			return r.smoothed
		}
		return held + (r.smoothed-held)*math.Exp(-float64(now.Sub(r.smoothedAt))/float64(tau))
	}
	for key, entry := range narrowed.routes.entries {
		other := full.routes.entries[key]
		if other == nil {
			continue
		}
		byID := make(map[string]*routeInfo, len(other.routes))
		for n, r := range other.routes {
			byID[n.peer.ID] = r
		}
		for n, r := range entry.routes {
			o := byID[n.peer.ID]
			if o == nil || r.rxMetric == MetricInfinity || o.rxMetric == MetricInfinity {
				continue
			}
			if x, y := at(r, narrowed.routes.tau), at(o, full.routes.tau); math.Abs(x-y) > 1e-6 {
				return fmt.Sprintf("%s via %s has ms(R) %.6f, with the full reselection %.6f", describeRoute(key), n.peer.ID, x, y)
			}
		}
	}
	return ""
}
