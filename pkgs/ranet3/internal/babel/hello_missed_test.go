// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"testing"
	"time"
)

const (
	// missedHelloWatch is how long the run loop's passes are counted, thousands of the shortest Hello interval
	missedHelloWatch = time.Minute
	// sparseHelloEvery is how often the neighbor of the sparse test sends a Multicast Hello, 15 of the intervals it names
	sparseHelloEvery = 150 * time.Millisecond
)

// heldUpByUnicast has the neighbor send a Unicast Hello and an IHU that keep it up past missedHelloWatch, and a Multicast Hello naming 10 ms, at now
// nothing of the speaker's own is due inside the watch, and a pass at now has counted what was missed so far
func heldUpByUnicast(speaker *Speaker, neighbor *neighborState, now time.Time) {
	end := now.Add(missedHelloWatch)
	speaker.nextHello, speaker.nextUpdate = end.Add(time.Hour), end.Add(time.Hour)
	speaker.handlePacketLocked(neighbor, neighbor.addr, EncodePacket([]RawTLV{
		EncodeHello(Hello{Unicast: true, Seqno: 1, Interval: 60000}),
		EncodeHello(Hello{Seqno: 1, Interval: 1}),
		EncodeIHU(IHU{RxCost: 96, Interval: 60000}),
	}), now, nowMicros())
	speaker.sweepExpiredLocked(now)
}

// a neighbor stays up by its Unicast Hellos while its Multicast Hellos, promised every 10 ms, are all missed
// the first pass after them comes a quarter of the speaker's Hello interval after the last, counts every one missed by then, and fills the history of RFC 8966 Appendix A.1 with them
// none follows, since no further miss changes the cost: ETX costs the link infinity, and quality none the rxcost the neighbor reports
func TestMissedHellosWakeNoPassOnceTheHistoryHoldsNoOther(t *testing.T) {
	for _, quality := range []LinkQuality{LinkQualityETX, LinkQualityNone} {
		t.Run(quality.String(), func(t *testing.T) {
			speaker, neighbor, _ := captureSpeaker(t, Config{Quality: quality})
			speaker.mu.Lock()
			defer speaker.mu.Unlock()
			now := time.Now()
			end := now.Add(missedHelloWatch)
			heldUpByUnicast(speaker, neighbor, now)
			if floor := speaker.hello / missWakesPerHello; floor < historyDepth*10*time.Millisecond {
				t.Fatalf("a floor of %s is shorter than the %d Hellos of 10 ms it is to cover, so this proves nothing", floor, historyDepth)
			}

			// each turn is one pass of Run's loop, at the deadline the pass before it set
			passes := 0
			for deadline := speaker.deadlineLocked(); deadline.Before(end); deadline = speaker.deadlineLocked() {
				speaker.sweepExpiredLocked(deadline)
				if passes++; passes > 2*historyDepth {
					break
				}
			}
			if !neighbor.alive || neighbor.nextHelloDue.IsZero() {
				t.Fatalf("the neighbor is up %v with its next Hello due at %v, so this proves nothing", neighbor.alive, neighbor.nextHelloDue)
			}
			if passes != 1 {
				t.Errorf("%v of missed Hellos 10 ms apart woke %d passes, want the 1 that fills the history", missedHelloWatch, passes)
			}
			want := MetricInfinity
			if quality == LinkQualityNone {
				want = 96
			}
			if cost := neighbor.linkCost(neighborHoldNow(), speaker.cost); cost != want {
				t.Errorf("with quality %s a link whose Multicast Hellos are all missed costs %d, want %d", quality, cost, want)
			}
		})
	}
}

// the neighbor held up by its Unicast Hellos sends one Multicast Hello naming 10 ms every 15 of those intervals, which keeps a miss due all along
// its misses wake a pass no sooner than a quarter of the speaker's Hello interval after the last, whether its seqno counts the Hellos it sends, as RFC 8966 section 4.6.5 has it, or every interval
// at the shortest interval the speaker takes, 10 ms, they wake one no sooner than 25 ms after the last
func TestSparseMulticastHellosWakeAPassAQuarterIntervalAtMost(t *testing.T) {
	for _, step := range []struct {
		name  string
		seqno uint16
		// own is the speaker's Hello interval, and wait the least time between two passes the misses wake under it
		own, wait time.Duration
	}{
		{"seqno one a Hello", 1, 4 * time.Second, time.Second},
		{"seqno one an interval", uint16(sparseHelloEvery / (10 * time.Millisecond)), 4 * time.Second, time.Second},
		{"shortest own interval", 1, 10 * time.Millisecond, 25 * time.Millisecond},
	} {
		t.Run(step.name, func(t *testing.T) {
			speaker, neighbor, _ := captureSpeaker(t, Config{Hello: dur(step.own)})
			speaker.mu.Lock()
			defer speaker.mu.Unlock()
			now, most := time.Now(), int(missedHelloWatch/step.wait)
			end := now.Add(missedHelloWatch)
			heldUpByUnicast(speaker, neighbor, now)
			seqno, hello := 1+step.seqno, now.Add(sparseHelloEvery)
			hellos, passes := 0, 0
			for {
				deadline := speaker.deadlineLocked()
				if !hello.After(deadline) || deadline.After(end) {
					if hello.After(end) {
						break
					}
					speaker.handlePacketLocked(neighbor, neighbor.addr, EncodePacket([]RawTLV{
						EncodeHello(Hello{Seqno: seqno, Interval: 1}),
					}), hello, nowMicros())
					seqno += step.seqno
					hellos++
					hello = hello.Add(sparseHelloEvery)
					continue
				}
				speaker.sweepExpiredLocked(deadline)
				if passes++; passes > 2*most {
					break
				}
			}
			if !neighbor.alive || neighbor.multicastHistory.bits == 0 {
				t.Fatalf("the neighbor is up %v with the history %016b, so this proves nothing", neighbor.alive, neighbor.multicastHistory.bits)
			}
			if passes > most || passes < most/2 {
				t.Errorf("%d Multicast Hellos in %v, one every %s naming 10 ms, woke %d passes of a speaker on a Hello interval of %s, want %d at most, one every %s, and at least half of that", hellos, missedHelloWatch, sparseHelloEvery, passes, step.own, most, step.wait)
			}
		})
	}
}
