// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

func lanRandom() *rand.Rand { return rand.New(rand.NewPCG(123, 456)) }

func TestSchedule(t *testing.T) {
	clock := lanNow
	random := lanRandom()
	var link Link
	link.Start(clock, random)
	first := link.Next()
	if delay := first.Sub(clock); delay < burstMin || delay > burstMax {
		t.Fatalf("burst delay %v", delay)
	}
	if link.Send(clock, random) {
		t.Fatal("sent before deadline")
	}
	for i, gap := range []time.Duration{time.Second, 2 * time.Second} {
		at := link.Next()
		if !link.Send(at, random) || link.Next().Sub(at) != gap {
			t.Fatalf("burst %d: next %v", i, link.Next().Sub(at))
		}
	}
	at := link.Next()
	if !link.Send(at, random) {
		t.Fatal("missed third burst")
	}
	for i := range 5 {
		at = link.Next()
		if !link.Send(at, random) {
			t.Fatal("missed ordinary query")
		}
		if interval := link.Next().Sub(at); interval < ordinaryMin || interval > ordinaryMax {
			t.Fatalf("ordinary %d interval %v", i, interval)
		}
		if link.Sparse() {
			t.Fatal("silent link went sparse early")
		}
	}
	at = link.Next()
	link.Send(at, random)
	if !link.Sparse() {
		t.Fatal("silent link not sparse")
	}
	for range 12 {
		at = link.Next()
		if !link.Send(at, random) {
			t.Fatal("sparse query stopped")
		}
		if interval := link.Next().Sub(at); interval < 480*time.Second || interval > 720*time.Second {
			t.Fatalf("sparse interval %v", interval)
		}
	}
	link.Heard(at, lanPeer, Message{Source: lanSource, Port: 500}, random)
	if link.Sparse() || link.Next().Sub(at) < ordinaryMin || link.Next().Sub(at) > ordinaryMax {
		t.Fatal("quiet link did not recover")
	}
	if entry, ok := link.Peer(at.Add(EntryLife), lanPeer); !ok || entry.Port != 500 {
		t.Fatal("entry died at boundary")
	}
	if _, ok := link.Peer(at.Add(EntryLife+time.Nanosecond), lanPeer); ok {
		t.Fatal("stale entry survived")
	}
	for !link.Sparse() {
		at = link.Next()
		link.Send(at, random)
	}
	link.Start(at, random)
	if link.Sparse() || link.Next().Sub(at) > burstMax {
		t.Fatal("change did not reset link")
	}
}

// a query sent late keeps the whole gap to the next of its burst, and the last of the burst starts the ordinary schedule
func TestLateBurstKeepsItsGaps(t *testing.T) {
	var link Link
	random := lanRandom()
	link.Start(lanNow, random)
	at := link.Next().Add(4 * time.Second)
	for _, gap := range []time.Duration{burstFirstGap, burstSecondGap} {
		if !link.Send(at, random) || link.Next() != at.Add(gap) {
			t.Fatalf("a burst query sent at %v left the next %v after it, want %v", at.Sub(lanNow), link.Next().Sub(at), gap)
		}
		at = link.Next()
	}
	if !link.Send(at, random) {
		t.Fatal("third burst send missing")
	}
	if gap := link.Next().Sub(at); gap < ordinaryMin || gap > ordinaryMax {
		t.Fatalf("ordinary interval after the burst: %v", gap)
	}
}

func TestNeighborsStayVisibleAllDay(t *testing.T) {
	const seconds = int(24 * time.Hour / time.Second)
	for _, n := range []int{2, 24} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			links := make([]Link, n)
			ids := make([]identity.Identity, n)
			sources := make([]netip.Addr, n)
			random := lanRandom()
			source := lanSource
			for i := range links {
				links[i].Start(lanNow, random)
				ids[i] = identity.MustParse(fmt.Sprintf("%s%d", lanPeer, i))
				sources[i] = source
				source = source.Next()
			}
			learned := 0
			now := lanNow
			hear := func(to, from int, kind Kind) {
				if _, ok := links[to].Peer(now, ids[from]); !ok {
					learned++
				}
				links[to].Heard(now, ids[from], Message{Kind: kind, Source: sources[from], Port: 500}, random)
			}
			for range seconds {
				now = now.Add(time.Second)
				for i := range links {
					if !links[i].Send(now, random) {
						continue
					}
					for j := range links {
						if i == j {
							continue
						}
						hear(j, i, Query)
						if !links[j].AnswerAllowed(now, sources[i]) {
							t.Fatal("scheduled query went unanswered")
						}
						hear(i, j, Answer)
					}
				}
			}
			if want := n * (n - 1); learned != want {
				t.Errorf("learned %d times in one day, want %d", learned, want)
			}
			for i := range links {
				if got := len(links[i].Entries(now)); got != n-1 {
					t.Errorf("link %d ended the day with %d neighbors, want %d", i, got, n-1)
				}
			}
		})
	}
}

func TestEntrySurvivesLostSparseExchange(t *testing.T) {
	var link Link
	link.Heard(lanNow, lanPeer, Message{Source: lanSource, Port: 500}, lanRandom())
	next := lanNow.Add(2 * sparseMax)
	link.Expire(next)
	if _, ok := link.Peer(next, lanPeer); !ok || len(link.Entries(next)) != 1 {
		t.Fatal("entry vanished before the second sparse exchange")
	}
	after := next.Add(time.Nanosecond)
	if _, ok := link.Entries(after)[lanPeer]; ok {
		t.Error("Entries still lists the peer after two maximum sparse intervals")
	}
	if _, ok := link.Peer(after, lanPeer); ok {
		t.Error("Peer still returns the entry after two maximum sparse intervals")
	}
}

func TestAnswerBucket(t *testing.T) {
	var link Link
	addr := netip.MustParseAddr("192.0.2.23")
	for range 3 {
		if !link.AnswerAllowed(lanNow, addr) {
			t.Fatal("refused first three answers")
		}
	}
	if link.AnswerAllowed(lanNow, addr) {
		t.Fatal("allowed a fourth answer")
	}
	if !link.AnswerAllowed(lanNow.Add(10*time.Second), addr) {
		t.Fatal("answer bucket failed to reopen")
	}
}

func TestSoftStateExpires(t *testing.T) {
	var link Link
	link.Start(lanNow, lanRandom())
	link.Heard(lanNow, lanPeer, Message{Source: lanSource, Port: 500}, lanRandom())
	link.AnswerAllowed(lanNow, lanSource)
	link.Expire(lanNow.Add(EntryLife))
	if len(link.peers) != 1 || len(link.answers) != 0 {
		t.Fatalf("at the end of an entry's life the link keeps %d entries and %d answer records, want the entry alone", len(link.peers), len(link.answers))
	}
	link.Expire(lanNow.Add(EntryLife + softCleanup))
	if len(link.peers) != 0 {
		t.Fatal("expired entry retained")
	}
}

func TestEntriesAndDrop(t *testing.T) {
	var link Link
	link.Start(lanNow, lanRandom())
	link.Heard(lanNow, lanPeer, Message{Source: lanSource, Port: 4500}, lanRandom())
	entries := link.Entries(lanNow)
	if entries[lanPeer].Address != lanSource {
		t.Fatal("live entry missing")
	}
	delete(entries, lanPeer)
	if _, ok := link.Peer(lanNow, lanPeer); !ok {
		t.Fatal("entries exposed the link's map")
	}
	if len(link.Entries(lanNow.Add(EntryLife+time.Nanosecond))) != 0 {
		t.Fatal("an expired entry was listed")
	}
	link.Drop(lanPeer)
	if _, ok := link.Peer(lanNow, lanPeer); ok {
		t.Fatal("removed record retained an entry")
	}
}

// a link takes in ArrivalRate datagrams at once and ArrivalRate a second after, and a start gives it the whole burst again
func TestLinkArrivalLimit(t *testing.T) {
	var link Link
	link.Start(lanNow, lanRandom())
	taken := func(at time.Time, count int) int {
		n := 0
		for range count {
			if link.Arrived(at) {
				n++
			}
		}
		return n
	}
	if got := taken(lanNow, 4*ArrivalRate); got != ArrivalRate {
		t.Fatalf("a burst took in %d datagrams, want %d", got, ArrivalRate)
	}
	if got := taken(lanNow.Add(time.Second/2), 4*ArrivalRate); got != ArrivalRate/2 {
		t.Fatalf("half a second later %d datagrams were taken in, want %d", got, ArrivalRate/2)
	}
	if got := taken(lanNow.Add(10*time.Second), 4*ArrivalRate); got != ArrivalRate {
		t.Fatalf("a link idle for 10 seconds took in %d datagrams, want %d", got, ArrivalRate)
	}
	link.Start(lanNow.Add(10*time.Second), lanRandom())
	if got := taken(lanNow.Add(10*time.Second), 4*ArrivalRate); got != ArrivalRate {
		t.Fatalf("a restarted link took in %d datagrams, want %d", got, ArrivalRate)
	}
}
