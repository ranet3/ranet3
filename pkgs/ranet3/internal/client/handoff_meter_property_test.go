// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"maps"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// whatever the two ends' clocks stand at, a stream reads each loss with its gap, its lost sends on the sender's clock and its
// span and silence on the receiver's, a loss at either edge of the stream or of all of it as lost and as no run, a repeat at
// the time of its first copy, and a fault on the sender's clock as the longest run whose sends it overlaps
func TestHandoffReadingHoldsWhateverEachClockStandsAt(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		millis := func(lo, hi int) time.Duration {
			return time.Duration(hegel.Draw(ht, pbt.Spanning(lo, hi))) * time.Millisecond
		}
		const day = 24 * 60 * 60 * 1000
		sender, receiver := millis(-day, day), millis(-day, day)

		// the run on one true clock: sends lost ahead of the first arrival, stretches that arrive and then do not, so that the
		// last may end the stream in loss, and every copy of a datagram that arrives at a delay of its own
		var sent []time.Duration
		var arrivals []handoffArrival
		now, duplicated := time.Duration(0), 0
		send := func(arrives bool) {
			now += millis(1, 20)
			if arrives {
				for n := range hegel.Draw(ht, pbt.Spanning(1, 2)) {
					arrivals = append(arrivals, handoffArrival{len(sent), now + millis(0, 40)})
					duplicated += min(n, 1)
				}
			}
			sent = append(sent, now)
		}
		for range hegel.Draw(ht, pbt.Spanning(0, 4)) {
			send(false)
		}
		for range hegel.Draw(ht, pbt.Spanning(0, 5)) {
			for range hegel.Draw(ht, pbt.Spanning(1, 4)) {
				send(true)
			}
			for range hegel.Draw(ht, pbt.Spanning(0, 4)) {
				send(false)
			}
		}
		slices.SortStableFunc(arrivals, func(a, b handoffArrival) int { return int(a.at - b.at) })

		// the model reads the arrivals in time order, each datagram at its first copy
		first := map[int]int{}
		for i, arrival := range arrivals {
			if _, ok := first[arrival.seq]; !ok {
				first[arrival.seq] = i
			}
		}
		want := handoffReading{sent: len(sent), lost: len(sent) - len(first), duplicated: duplicated}
		for seq, i := range first {
			if slices.ContainsFunc(arrivals[:i], func(other handoffArrival) bool { return other.seq > seq }) {
				want.reordered++
			}
		}
		delivered := slices.Sorted(maps.Keys(first))
		for k := 1; k < len(delivered); k++ {
			before, after := delivered[k-1], delivered[k]
			if after == before+1 {
				continue
			}
			// the first of the longest pauses between two reads in a row from the read of before to that of after
			arrived := arrivals[first[after]].at
			pause, heard := handoffSpan{arrived, arrived}, after
			for j, next := range arrivals[:first[after]+1] {
				if j > first[before] && next.at-arrivals[j-1].at > pause.to-pause.from {
					pause, heard = handoffSpan{arrivals[j-1].at, next.at}, arrivals[j-1].seq
				}
			}
			due := pause.from
			if heard <= before {
				due = min(due+sent[before+1]-sent[heard], arrived)
			}
			want.losses = append(want.losses, handoffLoss{
				first: before + 1, last: after - 1,
				sender:   handoffSpan{sent[before+1] + sender, sent[after-1] + sender},
				gap:      sent[after] - sent[before],
				receiver: handoffSpan{due + receiver, arrived + receiver},
				silence:  pause.to - pause.from,
			})
		}

		var stream handoffStream
		for _, at := range sent {
			stream.sent = append(stream.sent, at+sender)
		}
		for _, arrival := range arrivals {
			stream.arrivals = append(stream.arrivals, handoffArrival{arrival.seq, arrival.at + receiver})
		}
		got := stream.read()
		if got.sent != want.sent || got.lost != want.lost || got.duplicated != want.duplicated || got.reordered != want.reordered || !slices.Equal(got.losses, want.losses) {
			ht.Fatalf("with the sender's clock at %s and the receiver's at %s the stream reads\n%+v, want\n%+v", sender, receiver, got, want)
		}

		// a fault on the true clock, read on the sender's, picks the first of the longest runs whose lost sends it overlaps
		from := millis(0, int(now/time.Millisecond)+1)
		fault := handoffSpan{from + sender, from + millis(0, 200) + sender}
		var longest handoffLoss
		found := false
		for _, loss := range want.losses {
			if loss.sender.from <= fault.to && loss.sender.to >= fault.from && (!found || loss.last-loss.first > longest.last-longest.first) {
				longest, found = loss, true
			}
		}
		if loss, ok := got.during(fault, onSender); ok != found || loss != longest {
			ht.Fatalf("the fault %+v on the sender's clock reads %+v, %t, want %+v, %t", fault, loss, ok, longest, found)
		}
	})
}
