// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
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
	if !link.Sparse() || link.isolation {
		t.Fatal("silent link not sparse")
	}
	for range 12 {
		at = link.Next()
		if !link.Send(at, random) {
			t.Fatal("sparse query stopped")
		}
		if interval := link.Next().Sub(at); interval < 480*time.Second || interval > 720*time.Second || interval > QuietLinkCap*12/10 {
			t.Fatalf("quiet cap interval %v", interval)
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
	link.Start(at, random)
	if link.Sparse() || link.failures != 0 {
		t.Fatal("change did not reset link")
	}
}

func TestLateBurstAndIsolationDuringBurst(t *testing.T) {
	for _, failedBeforeFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "before first", false: "after first"}[failedBeforeFirst], func(t *testing.T) {
			var link Link
			random := lanRandom()
			link.Start(lanNow, random)
			first := link.Next()
			if !failedBeforeFirst {
				first = first.Add(4 * time.Second)
				if !link.Send(first, random) || link.Next() != first.Add(burstFirstGap) {
					t.Fatalf("late first burst collapsed second: %v", link.Next().Sub(first))
				}
			}
			pending := link.Next()
			failure := first.Add(500 * time.Millisecond)
			if failedBeforeFirst {
				failure = lanNow.Add(time.Millisecond)
			}
			for range isolationFailures {
				link.FailedDial(failure, lanPeer, random)
			}
			if !link.Sparse() || link.Next() != pending {
				t.Fatal("isolation displaced pending burst")
			}
			if failedBeforeFirst {
				if !link.Send(pending, random) || link.Next() != pending.Add(burstFirstGap) {
					t.Fatal("first burst send missing after isolation")
				}
			}
			second := link.Next()
			if !link.Send(second, random) || link.Next() != second.Add(burstSecondGap) {
				t.Fatal("second burst send missing after isolation")
			}
			third := link.Next()
			if !link.Send(third, random) {
				t.Fatal("third burst send missing after isolation")
			}
			if gap := link.Next().Sub(third); gap < 480*time.Second || gap > 720*time.Second {
				t.Fatalf("first sparse gap %v", gap)
			}
			next := link.Next()
			if !link.Send(next, random) {
				t.Fatal("first sparse query missing")
			}
			if gap := link.Next().Sub(next); gap < 960*time.Second || gap > 1440*time.Second {
				t.Fatalf("second sparse gap %v", gap)
			}
		})
	}
}

func TestSessionKeepsPendingBurst(t *testing.T) {
	var link Link
	random := lanRandom()
	link.Start(lanNow, random)
	first := link.Next()
	for range isolationFailures {
		link.FailedDial(lanNow.Add(time.Millisecond), lanPeer, random)
	}
	link.Session(lanNow.Add(2*time.Millisecond), lanPeer, random)
	if link.Sparse() || link.Next() != first {
		t.Fatal("session displaced pending startup query")
	}
	for range burstCount {
		at := link.Next()
		if !link.Send(at, random) {
			t.Fatal("startup query missing after session")
		}
	}
	third := first.Add(burstFirstGap + burstSecondGap)
	if gap := link.Next().Sub(third); gap < ordinaryMin || gap > ordinaryMax {
		t.Fatalf("ordinary interval after burst: %v", gap)
	}
}

func TestIsolationAndHoldoff(t *testing.T) {
	random := lanRandom()
	var link Link
	link.Start(lanNow, random)
	for range 3 {
		if !link.Send(link.Next(), random) {
			t.Fatal("initial burst did not complete")
		}
	}
	now := lanNow.Add(4 * time.Second)
	for n, want := range []time.Duration{62, 124, 248, 496, 992, 1200, 1200} {
		until := link.FailedDial(now, lanPeer, random)
		if got := until.Sub(now); got != want*time.Second {
			t.Fatalf("failure %d: %v, want %v", n+1, got, want*time.Second)
		}
		if link.CanDial(now, lanPeer) || !link.CanDial(until, lanPeer) {
			t.Fatalf("wrong holdoff at failure %d", n+1)
		}
		if n == 2 {
			if !link.Sparse() {
				t.Fatal("three failures did not enter isolation")
			}
			if delay := link.Next().Sub(now); delay < 480*time.Second || delay > 720*time.Second {
				t.Fatalf("first sparse delay %v", delay)
			}
		}
		now = until.Add(time.Second)
	}
	for i := range 5 {
		at := link.Next()
		if at.Before(now) {
			at = now
		}
		link.Send(at, random)
		if interval := link.Next().Sub(at); interval > 2160*time.Second || (i >= 2 && interval < 1440*time.Second) {
			t.Fatalf("isolation interval %d: %v", i, interval)
		}
		now = at
	}
	link.Session(now, lanPeer, random)
	if link.Sparse() || !link.CanDial(now, lanPeer) || link.Next().Sub(now) > ordinaryMax {
		t.Fatal("session did not clear isolation and holdoff")
	}
	until := link.FailedDial(now, lanPeer, random)
	if until.Sub(now) != 62*time.Second {
		t.Fatal("session did not reset peer backoff")
	}
	if !link.CanDial(now.Add(BackoffLife), lanPeer) {
		t.Fatal("expired backoff persisted")
	}
	until = link.FailedDial(now.Add(BackoffLife), lanPeer, random)
	if until.Sub(now.Add(BackoffLife)) != 62*time.Second {
		t.Fatal("expired backoff did not reset")
	}
	link.Start(now, random)
	if !link.CanDial(now, lanPeer) {
		t.Fatal("link change did not clear backoff")
	}
}

func TestAnswerBucketAndPeerLifecycle(t *testing.T) {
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
	link.Heard(lanNow, lanPeer, Message{Port: 4500, Source: addr}, lanRandom())
	link.DialEnded(lanPeer)
	if _, ok := link.Peer(lanNow, lanPeer); ok {
		t.Fatal("entry survived completed dial")
	}
}

func TestSoftStateExpires(t *testing.T) {
	var link Link
	link.Start(lanNow, lanRandom())
	link.FailedDial(lanNow, lanPeer, lanRandom())
	link.Heard(lanNow, lanPeer, Message{Source: lanSource, Port: 500}, lanRandom())
	link.AnswerAllowed(lanNow, lanSource)
	link.Expire(lanNow.Add(BackoffLife))
	if len(link.peers) != 0 || len(link.backoffs) != 0 || len(link.answers) != 0 {
		t.Fatal("expired soft state retained")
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
