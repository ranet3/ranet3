// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// drawnNeighbors and drawnSteps are the most neighbors and steps one case draws
const (
	drawnNeighbors = 4
	drawnSteps     = 32
)

// drawnNeighbor is one neighbor of a case: its peer and handle, whether it may be given an interval of its own, and what was sent to it
type drawnNeighbor struct {
	peer   *testPeer
	handle *PeerHandle
	own    bool
	gone   bool
	seen   int
	// interval is the one it was last given, 0 for the speaker's
	interval time.Duration
	// sent is the pass time of each Hello it was sent, named the interval each named, late how far past its deadline the pass that sent it came, and early whether it went before the run loop's first pass
	sent  []time.Time
	named []time.Duration
	late  []time.Duration
	early []bool
}

// a neighbor never given an interval of its own is sent Hellos as a speaker where no neighbor has one sends them: at each pass where the speaker's interval is due and at the first pass after it joined, each naming the speaker's interval in the Hello and its IHU
// a reload that changes the speaker's interval sends each neighbor a Hello at once, and one that raises it may send a neighbor without one of its own more Hellos than that, on the shorter interval, for the 3.5 of it after the reload that a far end may hold this node by it
// a neighbor given one is sent each Hello and IHU no later than the interval the one before named, naming the interval it was given or the speaker's once given 0
// Run starts its timers and then takes the lock again for its first pass, so an interval can change, and its Hello go, at Run's start, and the first pass comes as late after it as the scheduler makes it. The model starts the timers as Run does and draws that lateness. A Hello may follow the one before by the interval that one named plus how late the pass that sent it came, and a far end holds each Hello for its 3.5 intervals however late the next pass comes, so one sent before the first pass is followed inside them by as many as a steady interval sends there from that pass on. Every later pass is drawn at its deadline or before. A real later pass can come late too, and its lateness would enter that gap the same way, less the 1/16 of the interval by which sendPeriod has the Hello due early
func TestNeighborWithoutOwnIntervalIsSentHellosAsWithNone(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		checkHelloSchedule(ht, func(lo, hi int64) int64 { return hegel.Draw(ht, pbt.Spanning(lo, hi)) })
	})
}

// the case of the property above that its hold clause has to catch, written out: the first pass as late as the property draws it, then an increase whose announcement the far end loses. The first pass's own Hello is held from that pass, so the shorter schedule has to send as many more inside its 3.5 intervals as a steady one would, and one that ends at the increase leaves the far end with too few
func TestFarEndKeepsANeighborWhoseIncreaseFollowsALateFirstPass(t *testing.T) {
	draws := []int64{
		100,          // the speaker's interval, 1s
		2000,         // the first pass 2s after Run's start, the latest the property draws it
		1,            // a joins and may be given an interval of its own
		14,           // the steps
		4,            // the first pass, which sends a its Hello naming the speaker's 1s
		2, 0, 1, 200, // a given 2s at once
	}
	for range 12 {
		draws = append(draws, 4, 2000) // a pass at its deadline
	}
	checkDrawnHelloSchedule(t, draws)
}

// the same clause on a Hello sent before a late first pass, written out: a given 1s and then the speaker's 4s at Run's start, and a first pass 2.9s after it, past the last Hello a steady 1s sends inside the 3.5s a far end holds the one naming 1s for. That hold ends at 3.5s however late the pass, so the pass ends the shorter schedule and none is owed on it after
func TestLateFirstPassStretchesNoHold(t *testing.T) {
	checkDrawnHelloSchedule(t, []int64{
		400,          // the speaker's interval, 4s
		2900,         // the first pass 2.9s after Run's start
		1,            // a joins and may be given an interval of its own
		4,            // the steps
		2, 0, 1, 100, // a given 1s at once
		2, 0, 0, // a given the speaker's at once
		4,       // the first pass
		4, 3500, // a pass 3.5s after it
	})
}

// checkDrawnHelloSchedule is the case of the property above that draws makes, which it has to use up
func checkDrawnHelloSchedule(t *testing.T, draws []int64) {
	t.Helper()
	checkHelloSchedule(t, func(lo, hi int64) int64 {
		t.Helper()
		if len(draws) == 0 {
			t.Fatal("the case drew past its list")
		}
		drawn := draws[0]
		draws = draws[1:]
		if drawn < lo || drawn > hi {
			t.Fatalf("the case drew %d where the property draws from %d to %d", drawn, lo, hi)
		}
		return drawn
	})
	if len(draws) != 0 {
		t.Fatalf("the case left %d of its draws unused", len(draws))
	}
}

// checkHelloSchedule is one case of the property above, each choice drawn by draw as a whole number from lo to hi
func checkHelloSchedule(ht tester, draw func(lo, hi int64) int64) {
	speakerHello := time.Duration(draw(10, 1000)) * centisecond
	speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		ht.Fatal(err)
	}
	// Run's start, and how late after it the scheduler lets its first pass come
	speaker.mu.Lock()
	speaker.startTimersLocked()
	start := speaker.clock.now()
	// passAt runs only a pass's Hello half, so the update timer, which only the update half moves on, is left out of the deadline
	speaker.nextUpdate = time.Time{}
	speaker.mu.Unlock()
	firstLate := time.Duration(draw(0, 2*int64(speakerHello/time.Millisecond))) * time.Millisecond
	passed := false
	now := start
	var neighbors []*drawnNeighbor
	defer func() {
		for _, n := range neighbors {
			n.handle.Close()
		}
	}()
	// the model of the speaker's own timer: when its interval is next due, and which neighbors were sent a Hello yet
	var modelNext time.Time
	modelSent := map[*drawnNeighbor]bool{}
	// until when a far end may still hold this node by a Hello each neighbor was sent naming a shorter interval than a reload then gave the speaker, one that may have left as late as the reload
	modelShorter := map[*drawnNeighbor]time.Time{}

	join := func() {
		n := &drawnNeighbor{peer: newHeldPeer(ht, string(rune('a'+len(neighbors))), nil), own: draw(0, 1) == 1}
		n.handle = speaker.AddPeer(n.peer.Peer, identity.Identity{})
		neighbors = append(neighbors, n)
	}
	collect := func(at time.Time, late time.Duration) map[*drawnNeighbor]int {
		got := map[*drawnNeighbor]int{}
		for _, n := range neighbors {
			packets := n.peer.sent(ht)
			want := speakerHello
			if n.interval != 0 {
				want = n.interval
			}
			for _, pair := range sentPairs(ht, packets[n.seen:]) {
				if pair != (sentPair{centis(want), centis(want)}) {
					ht.Fatalf("neighbor %s was sent a Hello naming %d and an IHU naming %d, want %d", n.peer.ID, pair.hello, pair.ihu, centis(want))
				}
				n.sent = append(n.sent, at)
				n.named = append(n.named, time.Duration(pair.hello)*centisecond)
				n.late = append(n.late, late)
				n.early = append(n.early, !passed)
				got[n]++
			}
			n.seen = len(packets)
		}
		return got
	}
	pass := func() {
		speaker.mu.Lock()
		deadline := speaker.deadlineLocked()
		speaker.mu.Unlock()
		// Run's first pass waits for no deadline and comes once Run has the lock again, firstLate after its start, and every later one at its deadline, or earlier for a packet that woke it
		var next time.Time
		var late time.Duration
		if !passed {
			next, late = start.Add(firstLate), firstLate
		} else if next = now.Add(time.Duration(draw(0, 2*int64(speakerHello/time.Millisecond))) * time.Millisecond); deadline.Before(next) {
			next = deadline
		}
		if next.After(now) {
			now = next
		}
		due := !now.Before(modelNext)
		if due {
			modelNext = now.Add(sendPeriod(speakerHello))
		}
		passAt(speaker, now)
		// the first pass's own Hellos go at that pass, not before it, and its lateness enters their gap alone
		first := !passed
		passed = true
		got := collect(now, late)
		for _, n := range neighbors {
			if n.own || n.gone {
				continue
			}
			// the gaps and the counts below hold the Hellos on the shorter interval, which a late first pass ends
			if shorter := modelShorter[n]; now.Before(shorter) || first && !shorter.IsZero() {
				if got[n] > 1 {
					ht.Fatalf("neighbor %s was sent %d Hellos by the pass at %s, want at most one", n.peer.ID, got[n], now.Sub(start))
				}
				continue
			}
			want := 0
			if due || !modelSent[n] {
				want = 1
			}
			modelSent[n] = true
			if got[n] != want {
				ht.Fatalf("neighbor %s was sent %d Hellos by the pass at %s, want %d", n.peer.ID, got[n], now.Sub(start), want)
			}
		}
	}
	join()
	for range draw(1, drawnSteps) {
		switch draw(0, 5) {
		case 0:
			if len(neighbors) < drawnNeighbors {
				join()
			}
		case 1:
			n := neighbors[draw(0, int64(len(neighbors)-1))]
			n.handle.Close()
			n.gone = true
		case 2:
			n := neighbors[draw(0, int64(len(neighbors)-1))]
			if !n.own || n.gone {
				continue
			}
			var interval time.Duration
			if draw(0, 1) == 1 {
				interval = time.Duration(draw(1, 2000)) * centisecond
			}
			n.interval = interval
			speaker.mu.Lock()
			send := speaker.setHelloIntervalLocked(speaker.neighbors[n.peer.ID], interval, now)
			speaker.mu.Unlock()
			send()
			collect(now, 0)
		case 3:
			hello := time.Duration(draw(10, 1000)) * centisecond
			if hello == speakerHello {
				continue
			}
			for _, n := range neighbors {
				if last := len(n.sent) - 1; last >= 0 && hello > n.named[last] {
					modelShorter[n] = now.Add(deadTimeout(n.named[last]))
				}
			}
			speakerHello, modelNext = hello, now.Add(sendPeriod(hello))
			reloadAt(speaker, Config{Hello: dur(hello)}, now)
			speaker.mu.Lock()
			speaker.nextUpdate = time.Time{}
			speaker.mu.Unlock()
			got := collect(now, 0)
			for _, n := range neighbors {
				if n.gone {
					continue
				}
				modelSent[n] = true
				if got[n] != 1 {
					ht.Fatalf("neighbor %s was sent %d Hellos by the reload at %s, want one", n.peer.ID, got[n], now.Sub(start))
				}
			}
		default:
			pass()
		}
	}

	for _, n := range neighbors {
		for i := 1; i < len(n.sent); i++ {
			if gap := n.sent[i].Sub(n.sent[i-1]); gap > n.named[i-1]+n.late[i] {
				ht.Fatalf("neighbor %s was sent Hello %d %s after one naming %s, by a pass %s late", n.peer.ID, i, gap, n.named[i-1], n.late[i])
			}
		}
	}
	// and inside the 3.5 intervals a far end holds each Hello for, by the interval it named, as many more as a steady interval sends there, so one that loses a Hello, the one announcing a longer interval included, still hears as many as it would at a steady interval
	for _, n := range neighbors {
		if n.gone {
			continue
		}
		for i, at := range n.sent {
			held := at.Add(deadTimeout(n.named[i]))
			if held.After(now) {
				continue
			}
			want := heldHellos
			if n.early[i] {
				want = 0
				step := sendPeriod(n.named[i])
				for next := max(step, firstLate); next < deadTimeout(n.named[i]); next += step {
					want++
				}
			}
			inHold := 0
			for _, next := range n.sent[i+1:] {
				if next.Before(held) {
					inHold++
				}
			}
			if inHold < want {
				ht.Fatalf("neighbor %s was sent %d Hellos in the %s after Hello %d, which named %s, want %d", n.peer.ID, inHold, deadTimeout(n.named[i]), i, n.named[i], want)
			}
		}
	}
}
