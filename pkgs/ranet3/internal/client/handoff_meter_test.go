// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"testing"
	"time"
)

// handoffSpan is a stretch of time on one end's clock
type handoffSpan struct{ from, to time.Duration }

// handoffArrival is a datagram its receiver read, at a time on the receiver's clock
type handoffArrival struct {
	seq int
	at  time.Duration
}

// handoffStream is one direction of a run's traffic
type handoffStream struct {
	// sent holds each datagram's send time on the sender's clock, its sequence the index
	sent []time.Duration
	// arrivals are in the order the receiver read them
	arrivals []handoffArrival
}

// handoffLoss is a run of consecutive datagrams that never arrived, between two that did
// every time in it is read on one clock, and a difference of two readings of one clock is all that crosses to the other
type handoffLoss struct {
	first, last int
	// sender runs from the first lost send to the last, on the sender's clock
	sender handoffSpan
	// gap is the time between the sends of the two datagrams around the run, on the sender's clock
	gap time.Duration
	// receiver runs on the receiver's clock from when the run's first datagram was due to the arrival of the datagram after it
	// it was due as long after the read its silence began at as it was sent after that read's datagram, and never past the span's end
	receiver handoffSpan
	// silence is the longest the receiver read nothing between its reads of the two datagrams around the run, on its clock and in
	// the order it read them, so a datagram that came in behind later ones hides none of it, and none where the later was read first
	silence time.Duration
}

// handoffReading counts the datagrams one direction of a run delivered and lost
type handoffReading struct {
	sent, lost, duplicated, reordered int
	// losses leaves out what a stream lost before its first arrival or after its last, which lost counts
	losses []handoffLoss
}

func (s handoffStream) read() handoffReading {
	reading := handoffReading{sent: len(s.sent)}
	// read is where each datagram's first copy stands among the arrivals
	read := make(map[int]int, len(s.sent))
	highest := -1
	for i, arrival := range s.arrivals {
		if _, again := read[arrival.seq]; again {
			reading.duplicated++
			continue
		}
		read[arrival.seq] = i
		if arrival.seq < highest {
			reading.reordered++
		}
		highest = max(highest, arrival.seq)
	}
	before := -1
	for seq, sent := range s.sent {
		i, ok := read[seq]
		if !ok {
			reading.lost++
			continue
		}
		if first := before + 1; before >= 0 && first < seq {
			arrived := s.arrivals[i].at
			due, silence := arrived, time.Duration(0)
			for j := read[before] + 1; j <= i; j++ {
				if quiet := s.arrivals[j].at - s.arrivals[j-1].at; quiet > silence {
					due, silence = s.arrivals[j-1].at, quiet
					if heard := s.arrivals[j-1].seq; heard < first {
						due = min(due+s.sent[first]-s.sent[heard], arrived)
					}
				}
			}
			reading.losses = append(reading.losses, handoffLoss{
				first: first, last: seq - 1,
				sender:   handoffSpan{s.sent[first], s.sent[seq-1]},
				gap:      sent - s.sent[before],
				receiver: handoffSpan{due, arrived},
				silence:  silence,
			})
		}
		before = seq
	}
	return reading
}

// during is the longest loss that overlaps fault on the clock on picks, so a stray loss ahead of a fault never stands for it
func (r handoffReading) during(fault handoffSpan, on func(handoffLoss) handoffSpan) (longest handoffLoss, found bool) {
	for _, loss := range r.losses {
		span := on(loss)
		if span.from > fault.to || span.to < fault.from {
			continue
		}
		if !found || loss.last-loss.first > longest.last-longest.first {
			longest, found = loss, true
		}
	}
	return longest, found
}

func onSender(loss handoffLoss) handoffSpan   { return loss.sender }
func onReceiver(loss handoffLoss) handoffSpan { return loss.receiver }

// handoffSwitch is a route change of a sender toward the other end, when it was made on the sender's clock and the neighbor it left
type handoffSwitch struct {
	at   time.Duration
	left string
}

// handoffQueued bounds how long before a route change a datagram the change dropped was sent, far past any wait in a sender's
// queue, which its delay control holds near its target, and short of the time a fault holds between its two changes
const handoffQueued = time.Second

// unaccounted is how many datagrams of a direction no route change of its sender accounts for
// a change drops what was queued to the neighbor it left, all of it sent before the change, so a run of loss a change made
// lies ahead of it and starts less than handoffQueued ahead of it, and the runs at the changes away from one neighbor take no
// more than the packets the sender dropped there, dropped by neighbor
// a loss before the first arrival or after the last, a run with no change after it and a run past the drops are all unaccounted
func (r handoffReading) unaccounted(switches []handoffSwitch, dropped map[string]uint64) int {
	left := make(map[string]uint64, len(dropped))
	for neighbor, count := range dropped {
		left[neighbor] = count
	}
	unaccounted := r.lost
	for _, loss := range r.losses {
		for _, change := range switches {
			if change.at <= loss.sender.to || change.at-loss.sender.from >= handoffQueued {
				continue
			}
			taken := min(uint64(loss.last-loss.first+1), left[change.left])
			left[change.left] -= taken
			unaccounted -= int(taken)
			break
		}
	}
	return unaccounted
}

// a loss of the fault's own is read on either clock, whatever was lost alone before it or after it
func TestHandoffReadingPicksTheLossOfTheFault(t *testing.T) {
	const apart, delay, ahead = 10 * time.Millisecond, 3 * time.Millisecond, time.Hour
	var stream handoffStream
	for seq := range 100 {
		sent := time.Duration(seq) * apart
		stream.sent = append(stream.sent, sent)
		if seq != 10 && (seq < 40 || seq >= 60) && seq != 90 {
			stream.arrivals = append(stream.arrivals, handoffArrival{seq, sent + delay + ahead})
		}
	}
	reading := stream.read()
	if reading.lost != 22 || len(reading.losses) != 3 {
		t.Fatalf("the stream reads %d lost in %d runs, want 22 in 3", reading.lost, len(reading.losses))
	}
	want := handoffLoss{
		first: 40, last: 59, sender: handoffSpan{40 * apart, 59 * apart}, gap: 21 * apart,
		receiver: handoffSpan{40*apart + delay + ahead, 60*apart + delay + ahead}, silence: 21 * apart,
	}
	fault := handoffSpan{39*apart + apart/2, 59*apart + apart/2}
	if got, ok := reading.during(fault, onSender); !ok || got != want {
		t.Errorf("on the sender's clock the fault's loss is %+v, %t, want %+v", got, ok, want)
	}
	if got, ok := reading.during(handoffSpan{fault.from + ahead, fault.to + ahead}, onReceiver); !ok || got != want {
		t.Errorf("on the receiver's clock the fault's loss is %+v, %t, want %+v", got, ok, want)
	}
	if got, ok := reading.during(handoffSpan{5 * apart, 95 * apart}, onSender); !ok || got != want {
		t.Errorf("of every loss across a fault the longest is %+v, %t, want %+v", got, ok, want)
	}
	if got, ok := reading.during(fault, onReceiver); ok {
		t.Errorf("a fault on the sender's clock is read on the receiver's as %+v", got)
	}
	if got, ok := reading.during(handoffSpan{65 * apart, 85 * apart}, onSender); ok {
		t.Errorf("a fault that lost nothing reads %+v", got)
	}
}

// a loss is placed by the sends it lost, not by the send that came through after it
func TestHandoffReadingPlacesALossByItsLostSends(t *testing.T) {
	const ms = time.Millisecond
	stream := handoffStream{
		sent:     []time.Duration{0, 10 * ms, 20 * ms, 30 * ms, 40 * ms, 50 * ms},
		arrivals: []handoffArrival{{0, 1 * ms}, {3, 31 * ms}, {5, 51 * ms}},
	}
	reading := stream.read()
	if len(reading.losses) != 2 {
		t.Fatalf("the stream reads the runs %+v, want two", reading.losses)
	}
	got, ok := reading.during(handoffSpan{25 * ms, 45 * ms}, onSender)
	if want := reading.losses[1]; !ok || got != want || got.first != 4 || got.sender != (handoffSpan{40 * ms, 40 * ms}) {
		t.Errorf("a fault from 25 to 45 ms reads the loss %+v, %t, want the one of the send at 40 ms", got, ok)
	}
}

// how long nothing arrived is read on the receiver's clock in the order it read the datagrams, and a late datagram before a loss
// never runs its span backward
func TestHandoffReadingTimesTheSilenceInArrivalOrder(t *testing.T) {
	const ms = time.Millisecond
	sent := []time.Duration{0, 10 * ms, 20 * ms}
	for _, test := range []struct {
		name     string
		arrivals []handoffArrival
		receiver handoffSpan
		silence  time.Duration
	}{
		{"in order", []handoffArrival{{0, 0}, {2, 60 * ms}}, handoffSpan{10 * ms, 60 * ms}, 60 * ms},
		{"the datagram after the loss early", []handoffArrival{{0, 0}, {2, 5 * ms}}, handoffSpan{5 * ms, 5 * ms}, 5 * ms},
		{"the datagram before the loss last", []handoffArrival{{2, 0}, {0, 60 * ms}}, handoffSpan{0, 0}, 0},
		{"the datagram after the loss behind a later one", []handoffArrival{{0, 0}, {3, 40 * ms}, {2, 60 * ms}}, handoffSpan{10 * ms, 60 * ms}, 40 * ms},
	} {
		t.Run(test.name, func(t *testing.T) {
			stream := handoffStream{sent: sent, arrivals: test.arrivals}
			if len(test.arrivals) == 3 {
				stream.sent = append(stream.sent, 30*ms)
			}
			reading := stream.read()
			if len(reading.losses) != 1 {
				t.Fatalf("the stream reads the runs %+v, want one", reading.losses)
			}
			loss := reading.losses[0]
			if loss.receiver != test.receiver || loss.silence != test.silence || loss.gap != 20*ms || loss.receiver.from > loss.receiver.to {
				t.Errorf("the loss reads %+v, want the receiver's span %+v, a silence of %s and a send gap of 20ms", loss, test.receiver, test.silence)
			}
		})
	}
}

// a loss at either edge of a stream, or of all of it, counts as lost and as no run, and a repeat keeps its first arrival's time
func TestHandoffReadingCountsTheEdgesAndRepeats(t *testing.T) {
	const ms = time.Millisecond
	sent := []time.Duration{0, 10 * ms, 20 * ms, 30 * ms}
	for _, test := range []struct {
		name     string
		arrivals []handoffArrival
		lost     int
	}{
		{"the head lost", []handoffArrival{{2, 21 * ms}, {3, 31 * ms}}, 2},
		{"the tail lost", []handoffArrival{{0, 1 * ms}, {1, 11 * ms}}, 2},
		{"all lost", nil, 4},
	} {
		reading := handoffStream{sent: sent, arrivals: test.arrivals}.read()
		if reading.lost != test.lost || len(reading.losses) != 0 {
			t.Errorf("%s: the stream reads %d lost in the runs %+v, want %d in none", test.name, reading.lost, reading.losses, test.lost)
		}
	}
	reading := handoffStream{sent: sent, arrivals: []handoffArrival{{0, 1 * ms}, {2, 21 * ms}, {3, 31 * ms}, {2, 40 * ms}}}.read()
	if want := (handoffSpan{11 * ms, 21 * ms}); reading.duplicated != 1 || len(reading.losses) != 1 || reading.losses[0].receiver != want || reading.losses[0].silence != 20*ms {
		t.Errorf("a repeat of datagram 2 at 40 ms reads %+v, want one repeat and the loss of datagram 1 from 11ms to 21ms after 20ms of silence", reading)
	}
}

// a loss is accounted for only by a route change of its sender just after all of its sends, within the drops the sender
// counted at the neighbor the change left, so neither an unrelated drop nor a loss away from a change is
func TestHandoffReadingAccountsForALossOnlyAtARouteChange(t *testing.T) {
	const ms = time.Millisecond
	var stream handoffStream
	for seq := range 400 {
		stream.sent = append(stream.sent, time.Duration(seq)*10*ms)
		// one datagram lost as the route turns at 1 s, and one lost on the wire 2 s from any change
		if seq != 99 && seq != 300 {
			stream.arrivals = append(stream.arrivals, handoffArrival{seq, time.Duration(seq)*10*ms + ms})
		}
	}
	reading := stream.read()
	turn := []handoffSwitch{{at: 995 * ms, left: "direct"}}
	for _, test := range []struct {
		name        string
		dropped     map[string]uint64
		unaccounted int
	}{
		{"the switch's drop", map[string]uint64{"direct": 1}, 1},
		{"a drop at another neighbor", map[string]uint64{"transit": 2}, 2},
		{"drops enough for both", map[string]uint64{"direct": 2}, 1},
		{"no drop", nil, 2},
	} {
		if got := reading.unaccounted(turn, test.dropped); got != test.unaccounted {
			t.Errorf("%s: %d datagrams unaccounted for, want %d", test.name, got, test.unaccounted)
		}
	}
	if got := reading.unaccounted([]handoffSwitch{{at: 3005 * ms, left: "direct"}}, map[string]uint64{"direct": 2}); got != 1 {
		t.Errorf("a change just after the wire loss and 2 s after the other leaves %d unaccounted, want the one lost at 1 s", got)
	}
	edges := handoffStream{sent: stream.sent[:3], arrivals: []handoffArrival{{1, 11 * ms}}}.read()
	if got := edges.unaccounted([]handoffSwitch{{at: 5 * ms, left: "direct"}, {at: 25 * ms, left: "direct"}}, map[string]uint64{"direct": 2}); got != 2 {
		t.Errorf("losses at the stream's edges read %d unaccounted, want both", got)
	}
	// a run that began handoffQueued or more ahead of a change is none of the change's drops, however close to it the run ends
	// and however many the sender dropped at the neighbor the change left
	for _, test := range []struct {
		name        string
		first, last int
		at          time.Duration
		unaccounted int
	}{
		{"two lost from 990 ms with a change at 1995 ms", 99, 100, 1995 * ms, 2},
		{"150 lost up to 5 ms ahead of a change", 100, 249, 2495 * ms, 150},
		{"two lost up to 5 ms ahead of a change", 248, 249, 2495 * ms, 0},
	} {
		var run handoffStream
		for seq := range 400 {
			run.sent = append(run.sent, time.Duration(seq)*10*ms)
			if seq < test.first || seq > test.last {
				run.arrivals = append(run.arrivals, handoffArrival{seq, time.Duration(seq)*10*ms + ms})
			}
		}
		dropped := map[string]uint64{"direct": uint64(test.last - test.first + 1)}
		if got := run.read().unaccounted([]handoffSwitch{{at: test.at, left: "direct"}}, dropped); got != test.unaccounted {
			t.Errorf("%s, with as many drops at the neighbor it left: %d datagrams unaccounted for, want %d", test.name, got, test.unaccounted)
		}
	}
}
