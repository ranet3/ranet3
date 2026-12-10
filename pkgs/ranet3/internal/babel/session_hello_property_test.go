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
	// sent is the pass time of each Hello it was sent, and named the interval each named
	sent  []time.Time
	named []time.Duration
}

// a neighbor never given an interval of its own is sent Hellos as a speaker where no neighbor has one sends them: at each pass where the speaker's interval is due and at the first pass after it joined, each naming the speaker's interval in the Hello and its IHU
// a neighbor given one is sent each Hello and IHU no later than the interval the one before named, naming the interval it was given or the speaker's once given 0
func TestNeighborWithoutOwnIntervalIsSentHellosAsWithNone(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		speakerHello := time.Duration(hegel.Draw(ht, pbt.Spanning[int64](10, 1000))) * centisecond
		speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
		if err != nil {
			ht.Fatal(err)
		}
		start := time.Now()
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

		join := func() {
			n := &drawnNeighbor{peer: newHeldPeer(ht, string(rune('a'+len(neighbors))), nil), own: hegel.Draw(ht, hegel.Booleans())}
			n.handle = speaker.AddPeer(n.peer.Peer, identity.Identity{})
			neighbors = append(neighbors, n)
		}
		collect := func(at time.Time) map[*drawnNeighbor]int {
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
			// the run loop passes at its deadline, or earlier for a packet that woke it, and with no deadline yet at once, as Run makes its first pass when it starts
			next := now.Add(time.Duration(hegel.Draw(ht, pbt.Spanning[int64](0, 2*int64(speakerHello/time.Millisecond)))) * time.Millisecond)
			if deadline.IsZero() || deadline.Before(next) {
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
			got := collect(now)
			for _, n := range neighbors {
				if n.own || n.gone {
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
		for range hegel.Draw(ht, pbt.Spanning(1, drawnSteps)) {
			switch hegel.Draw(ht, pbt.Spanning(0, 4)) {
			case 0:
				if len(neighbors) < drawnNeighbors {
					join()
				}
			case 1:
				n := neighbors[hegel.Draw(ht, pbt.Spanning(0, len(neighbors)-1))]
				n.handle.Close()
				n.gone = true
			case 2:
				n := neighbors[hegel.Draw(ht, pbt.Spanning(0, len(neighbors)-1))]
				if !n.own || n.gone {
					continue
				}
				var interval time.Duration
				if hegel.Draw(ht, hegel.Booleans()) {
					interval = time.Duration(hegel.Draw(ht, pbt.Spanning[int64](1, 2000))) * centisecond
				}
				n.interval = interval
				speaker.mu.Lock()
				send := speaker.setHelloIntervalLocked(speaker.neighbors[n.peer.ID], interval, now)
				speaker.mu.Unlock()
				send()
				collect(now)
			default:
				pass()
			}
		}

		for _, n := range neighbors {
			for i := 1; i < len(n.sent); i++ {
				if gap := n.sent[i].Sub(n.sent[i-1]); gap > n.named[i-1] {
					ht.Fatalf("neighbor %s was sent Hello %d %s after one naming %s", n.peer.ID, i, gap, n.named[i-1])
				}
			}
		}
	})
}
