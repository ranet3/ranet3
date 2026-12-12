// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package lan

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// scheduleReference tracks only the contract's phases and interval ranges.
// It does not reuse Link state, draw helpers or random values.
type scheduleReference struct {
	burst, silence int
}

func (m *scheduleReference) sparse() bool { return m.silence >= 6 }

func (m *scheduleReference) expect(ht *hegel.T, link *Link, from time.Time, low, high time.Duration) {
	gap := link.Next().Sub(from)
	if gap < low || gap > high || link.Sparse() != m.sparse() {
		ht.Fatalf("next %v outside [%v,%v], sparse %t want %t", gap, low, high, link.Sparse(), m.sparse())
	}
}

// expectDrawn is expect for the interval the link's phase draws
func (m *scheduleReference) expectDrawn(ht *hegel.T, link *Link, from time.Time) {
	if m.sparse() {
		m.expect(ht, link, from, 480*time.Second, 720*time.Second)
	} else {
		m.expect(ht, link, from, 240*time.Second, 360*time.Second)
	}
}

// the first steps take every phase into every other: a burst into the ordinary schedule, its silence into the sparse one, a message out of that, and a restart out of an ordinary and of a sparse link
// the steps after them draw a message, a restart or neither
func TestLinkScheduleProperty(t *testing.T) {
	const (
		heardSparse, restartOrdinary, restartSparse = 11, 15, 27
		drawn                                       = 28
	)
	pbt.Check(t, func(ht *hegel.T) {
		random := rand.New(rand.NewPCG(1, 2))
		var link Link
		model := scheduleReference{burst: 3}
		link.Start(lanNow, random)
		last := lanNow
		model.expect(ht, &link, last, 20*time.Millisecond, 120*time.Millisecond)
		for i := range 80 {
			event := -1
			if i >= drawn {
				event = hegel.Draw(ht, pbt.Spanning(0, 19))
			}
			if (i == heardSparse || i == restartSparse) && !model.sparse() || i == restartOrdinary && (model.sparse() || model.burst != 0) {
				ht.Fatalf("step %d finds the link in another phase than it is there for", i)
			}
			switch {
			case i == restartOrdinary || i == restartSparse || event == 0:
				model = scheduleReference{burst: 3}
				link.Start(last, random)
				model.expect(ht, &link, last, 20*time.Millisecond, 120*time.Millisecond)
			case i == heardSparse || event == 1:
				wasSparse, before := model.sparse(), link.Next()
				model.silence = 0
				link.Heard(last, lanPeer, Message{Source: lanSource, Port: 500}, random)
				if wasSparse {
					model.expectDrawn(ht, &link, last)
				} else if link.Next() != before {
					ht.Fatalf("a message moved the next query of a link that was not sparse at step %d", i)
				}
			}
			at := link.Next()
			if link.Send(at.Add(-time.Nanosecond), random) {
				ht.Fatalf("early send at step %d", i)
			}
			at = at.Add(time.Duration(hegel.Draw(ht, pbt.Spanning(0, 2000))) * time.Millisecond)
			if !link.Send(at, random) {
				ht.Fatalf("missing query at step %d", i)
			}
			switch {
			case model.burst > 1:
				model.burst--
				gap := time.Duration(3-model.burst) * time.Second
				model.expect(ht, &link, at, gap, gap)
			case model.burst == 1:
				model.burst = 0
				model.expectDrawn(ht, &link, at)
			default:
				if !model.sparse() {
					model.silence++
				}
				model.expectDrawn(ht, &link, at)
			}
			last = at
		}
	})
}

// two nodes whose links went sparse while neither heard the other hold a live entry of each other after the first query and its answer, which come within one sparse interval
func TestTwoNodeRecoveryBound(t *testing.T) {
	ownWire, peerWire := lanWires(t)
	wires := [2]*Wire{ownWire, peerWire}
	links := [2]Link{}
	random := [2]*rand.Rand{rand.New(rand.NewPCG(1, 2)), rand.New(rand.NewPCG(3, 4))}
	ids := [2]identity.Identity{lanSelf, lanPeer}
	sources := [2]netip.Addr{lanOwn, lanSource}
	var recovered time.Time
	for i := range links {
		links[i].Start(lanNow, random[i])
		at := lanNow
		for !links[i].Sparse() {
			at = links[i].Next()
			if !links[i].Send(at, random[i]) {
				t.Fatal("a silent link stopped its queries")
			}
		}
		if at.After(recovered) {
			recovered = at
		}
	}
	sender := 0
	if links[1].Next().Before(links[0].Next()) {
		sender = 1
	}
	receiver := 1 - sender
	now := links[sender].Next()
	if late := now.Sub(recovered); late > 720*time.Second {
		t.Fatalf("the first sparse query comes %v after both links went sparse", late)
	}
	if !links[sender].Send(now, random[sender]) {
		t.Fatal("sparse query stopped")
	}
	query, err := wires[sender].Send(Query, 500, sources[sender], netip.Addr{}, now)
	if err != nil {
		t.Fatal(err)
	}
	at := lanArrival()
	at.Source, at.Own = sources[sender], []netip.Addr{sources[receiver]}
	v := wires[receiver].Receive(now, at, query[:])
	if v.Reason != Accepted || v.Node != ids[sender] {
		t.Fatalf("query missed receiver: %+v", v)
	}
	links[receiver].Heard(now, v.Node, v.Message, random[receiver])
	if !links[receiver].AnswerAllowed(now, sources[sender]) {
		t.Fatal("sparse receiver did not answer")
	}
	answer, err := wires[receiver].Send(Answer, 500, sources[receiver], sources[sender], now)
	if err != nil {
		t.Fatal(err)
	}
	at.Source, at.Own = sources[receiver], []netip.Addr{sources[sender]}
	if v = wires[sender].Receive(now, at, answer[:]); v.Reason != Accepted || v.Node != ids[receiver] {
		t.Fatalf("answer missed sender: %+v", v)
	}
	links[sender].Heard(now, v.Node, v.Message, random[sender])
	for i := range links {
		entry, ok := links[i].Peer(now, ids[1-i])
		if !ok || entry.Address != sources[1-i] || entry.Port != 500 || links[i].Sparse() {
			t.Fatalf("node %d holds %+v %t of its peer, sparse %t", i, entry, ok, links[i].Sparse())
		}
	}
}
