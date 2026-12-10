// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"fmt"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// sentPair is the interval a Hello named and the interval of the IHU that went with it, in centiseconds
type sentPair struct{ hello, ihu uint16 }

// sentPairs is the pair of every packet in packets that holds a Hello, in the order they left
func sentPairs(t tester, packets [][]byte) []sentPair {
	t.Helper()
	var out []sentPair
	for _, raw := range packets {
		payload, err := parsePacket(raw)
		if err != nil {
			t.Fatal(err)
		}
		tlvs, err := DecodePacket(payload)
		if err != nil {
			t.Fatal(err)
		}
		var pair sentPair
		hello := false
		for _, tlv := range tlvs {
			switch tlv.Type {
			case TLVHello:
				h, err := DecodeHello(tlv.Body)
				if err != nil {
					t.Fatal(err)
				}
				pair.hello, hello = h.Interval, true
			case TLVIHU:
				ihu, _, err := DecodeIHU(tlv.Body)
				if err != nil {
					t.Fatal(err)
				}
				pair.ihu = ihu.Interval
			}
		}
		if hello {
			out = append(out, pair)
		}
	}
	return out
}

// centis is interval as the 16-bit fields of RFC 8966 section 4.6 carry it
func centis(interval time.Duration) uint16 { return uint16(interval / centisecond) }

// twoNeighbors is a speaker on a Hello interval of hello with neighbor b, which keeps the speaker's interval, and neighbor c, whose handle is returned to give it one of its own
func twoNeighbors(t *testing.T, hello time.Duration) (*Speaker, *testPeer, *testPeer, *PeerHandle) {
	t.Helper()
	speaker, err := New(Config{Hello: dur(hello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	b, c := newHeldPeer(t, "b", nil), newHeldPeer(t, "c", nil)
	t.Cleanup(speaker.AddPeer(b.Peer, identity.Identity{}).Close)
	handle := speaker.AddPeer(c.Peer, identity.Identity{})
	t.Cleanup(handle.Close)
	return speaker, b, c, handle
}

// passAt runs the Hello half of a run loop pass at now and sends what it built
func passAt(s *Speaker, now time.Time) {
	s.mu.Lock()
	send := s.emitLocked(s.scheduledHellosLocked(now))
	s.mu.Unlock()
	send()
}

// heldFor is how long a receiver holds the neighbor whose Hello and IHU raw carries up, by its Hello and by its IHU
func heldFor(t *testing.T, raw []byte) (hello, ihu time.Duration) {
	t.Helper()
	payload, err := parsePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	receiver, neighbor, _ := captureSpeaker(t, Config{})
	receiver.handlePacket(neighbor, payload)
	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	heard := neighbor.lastHelloHold
	if !neighbor.isAlive(heard) {
		t.Fatal("the receiver does not hold the sender up, so this proves nothing")
	}
	return neighbor.helloHoldExpiry() - heard, neighbor.ihuHoldExpiry - heard
}

// selfPasses bounds the passes TestNeighborHellosGoAtItsOwnInterval runs, against a deadline that stops moving
const selfPasses = 64

// a neighbor with a Hello interval of its own is sent Hellos on it, each naming it in the Hello and in its IHU, beside a neighbor on the speaker's
// the run loop's deadline carries both timers, and each receiver holds the sender 3.5 times the interval it was sent
func TestNeighborHellosGoAtItsOwnInterval(t *testing.T) {
	const speakerHello, own = 4 * time.Second, time.Second
	speaker, b, c, handle := twoNeighbors(t, speakerHello)
	if err := handle.SetHelloInterval(own); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	at := map[*testPeer][]time.Time{}
	seen := map[*testPeer]int{}
	note := func(now time.Time) {
		for _, peer := range []*testPeer{b, c} {
			if n := len(peer.sent(t)); n > seen[peer] {
				at[peer] = append(at[peer], now)
				seen[peer] = n
			}
		}
	}
	note(start)
	passAt(speaker, start)
	note(start)
	end := start.Add(2 * speakerHello)
	for passes := 0; ; passes++ {
		if passes == selfPasses {
			t.Fatalf("%d passes did not reach %s, so the deadline stopped moving", selfPasses, end.Sub(start))
		}
		speaker.mu.Lock()
		now := speaker.deadlineLocked()
		speaker.mu.Unlock()
		if now.After(end) {
			break
		}
		passAt(speaker, now)
		note(now)
	}

	for _, want := range []struct {
		name     string
		peer     *testPeer
		interval time.Duration
		least    int
	}{{"b", b, speakerHello, 3}, {"c", c, own, 8}} {
		times := at[want.peer]
		if len(times) < want.least {
			t.Errorf("%s was sent %d Hellos in %s, want at least %d", want.name, len(times), end.Sub(start), want.least)
		}
		// the first gap of c starts at the Hello its handle sent, whose time the clock read rather than this loop
		for i := 2; i < len(times); i++ {
			if gap := times[i].Sub(times[i-1]); gap != sendPeriod(want.interval) {
				t.Errorf("%s was sent Hello %d %s after the one before, want %s", want.name, i, gap, sendPeriod(want.interval))
			}
		}
		pairs := sentPairs(t, want.peer.sent(t))
		for i, pair := range pairs {
			if pair != (sentPair{centis(want.interval), centis(want.interval)}) {
				t.Errorf("%s's Hello %d named %d and its IHU %d, want %d in both", want.name, i, pair.hello, pair.ihu, centis(want.interval))
			}
		}
		sent := want.peer.sent(t)
		hello, ihu := heldFor(t, sent[len(sent)-1])
		if hold := want.interval * holdHalves / 2; hello != hold || ihu != hold {
			t.Errorf("a receiver holds %s's sender %s by its Hello and %s by its IHU, want %s", want.name, hello, ihu, hold)
		}
	}
}

// the hold of RFC 8966 Appendix B, 3.5 times the interval a Hello and an IHU named, before and after it ends
// it holds a neighbor whose Hellos name 1 second for 3.5 seconds and one whose Hellos name 4 seconds for 14 seconds
func TestNeighborIsHeldThreeAndAHalfIntervalsItsHellosName(t *testing.T) {
	for interval, hold := range map[time.Duration]time.Duration{time.Second: 3500 * time.Millisecond, 4 * time.Second: 14 * time.Second} {
		speaker, neighbor, _ := captureSpeaker(t, Config{})
		speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
			EncodeHello(Hello{Seqno: 1, Interval: centis(interval)}),
			EncodeIHU(IHU{RxCost: 96, Interval: centis(interval)}),
		}))
		speaker.mu.Lock()
		heard, cost := neighbor.lastHelloHold, speaker.cost
		if !neighbor.isAlive(heard+hold-1) || neighbor.linkCost(heard+hold-1, cost) == MetricInfinity {
			t.Errorf("a neighbor naming %s is down or unreachable before %s", interval, hold)
		}
		if neighbor.isAlive(heard+hold) || neighbor.linkCost(heard+hold, cost) != MetricInfinity {
			t.Errorf("a neighbor naming %s is still up and reachable at %s", interval, hold)
		}
		speaker.mu.Unlock()
	}
}

// RFC 8966 sections 3.4.1 and 3.4.2 let the Hello and IHU interval shrink at any time
// a shorter one is sent at once to that neighbor alone, and its next Hello is due on it
func TestShorterNeighborHelloIntervalIsSentAtOnce(t *testing.T) {
	const speakerHello, own = 4 * time.Second, time.Second
	speaker, b, c, handle := twoNeighbors(t, speakerHello)
	passAt(speaker, time.Now())
	before, toB := time.Now(), len(b.sent(t))
	if err := handle.SetHelloInterval(own); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	if got := sentPairs(t, c.sent(t)); len(got) != 2 || got[1] != (sentPair{centis(own), centis(own)}) {
		t.Errorf("c was sent Hellos and IHUs naming %v, want the one of the pass and then one naming %d at the change", got, centis(own))
	}
	if sent := len(b.sent(t)) - toB; sent != 0 {
		t.Errorf("b was sent %d packets at c's change", sent)
	}
	// the interval it already has is no change
	toC := len(c.sent(t))
	if err := handle.SetHelloInterval(own); err != nil {
		t.Fatal(err)
	}
	if sent := len(c.sent(t)) - toC; sent != 0 {
		t.Errorf("c was sent %d packets when given the interval it had", sent)
	}
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	next := speaker.neighbors["c"].nextHello
	if early := sendPeriod(own); next.Before(before.Add(early)) || next.After(after.Add(early)) {
		t.Errorf("c's next Hello is due %s after the change, want %s", next.Sub(before), early)
	}
	if deadline := speaker.deadlineLocked(); deadline.After(next) {
		t.Errorf("the run loop sleeps until %s after the change, past c's next Hello", deadline.Sub(before))
	}
}

// RFC 8966 sections 3.4.1 and 3.4.2 let the Hello and IHU interval grow only immediately before a Hello and an IHU name it
// the change sends c that Hello at once, and every Hello before it named the shorter interval
func TestLongerNeighborHelloIntervalIsAnnouncedBeforeItIsInForce(t *testing.T) {
	const speakerHello, own = 4 * time.Second, time.Second
	speaker, _, c, handle := twoNeighbors(t, speakerHello)
	if err := handle.SetHelloInterval(own); err != nil {
		t.Fatal(err)
	}
	passAt(speaker, time.Now())
	before := time.Now()
	if err := handle.SetHelloInterval(0); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	got := sentPairs(t, c.sent(t))
	if len(got) < 2 || got[len(got)-1] != (sentPair{centis(speakerHello), centis(speakerHello)}) {
		t.Fatalf("c was sent Hellos and IHUs naming %v, want the last, at the change, naming %d", got, centis(speakerHello))
	}
	for i, pair := range got[:len(got)-1] {
		if pair != (sentPair{centis(own), centis(own)}) {
			t.Errorf("c's Hello %d named %d and its IHU %d before the change, want %d", i, pair.hello, pair.ihu, centis(own))
		}
	}
	// back on the speaker's timer: a pass before it is due sends c nothing, and the one when it is sends c the speaker's interval
	sent := len(got)
	passAt(speaker, after)
	if got := sentPairs(t, c.sent(t)); len(got) != sent {
		t.Errorf("c was sent %v by a pass %s after the change, before the speaker's interval was due", got[sent:], time.Since(before))
	}
	speaker.mu.Lock()
	due := speaker.nextHello
	speaker.mu.Unlock()
	passAt(speaker, due)
	if got := sentPairs(t, c.sent(t)); len(got) != sent+1 || got[sent] != (sentPair{centis(speakerHello), centis(speakerHello)}) {
		t.Errorf("c was sent %v by the pass at the speaker's interval, want one Hello and IHU naming %d", got[sent:], centis(speakerHello))
	}
}

// a refused Hello is tried again within a quarter of the interval its neighbor is sent, see sendRetriesPerHello
func TestRefusedHelloIsRetriedWithinAQuarterOfItsNeighborsInterval(t *testing.T) {
	const speakerHello, own = time.Minute, time.Second
	speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	stuck := refusingPeer("stuck")
	t.Cleanup(stuck.Close)
	handle := speaker.AddPeer(stuck, identity.Identity{})
	t.Cleanup(handle.Close)
	before := time.Now()
	if err := handle.SetHelloInterval(own); err != nil {
		t.Fatal(err)
	}
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if speaker.neighbors["stuck"].sentHello {
		t.Fatal("the refusing peer took the Hello, so this proves nothing")
	}
	speaker.retryAt = time.Time{}
	speaker.emitLocked([]sendAction{speaker.helloAction(speaker.neighbors["stuck"], before)})
	after := time.Now()
	if quarter := own / sendRetriesPerHello; speaker.retryAt.Before(before.Add(quarter)) || speaker.retryAt.After(after.Add(quarter)) {
		t.Errorf("the refused Hello is tried again %s after it, want %s", speaker.retryAt.Sub(before), quarter)
	}
}

// ownRounds is how many of a neighbor's own intervals TestRunningSpeakerSendsANeighborHellosOnItsOwnInterval moves the clock through
const ownRounds = 3

// the run loop wakes for a neighbor's own interval rather than sleeping out the speaker's
// the interval is given after the loop's first pass, so only the wake the change makes can move the deadline the loop sleeps to, and the clock moves to each deadline the loop recorded rather than the test waiting out real time
func TestRunningSpeakerSendsANeighborHellosOnItsOwnInterval(t *testing.T) {
	const speakerHello, own = 10 * time.Minute, 10 * time.Second
	slept := sleepingClock(t)
	speaker, err := New(Config{Hello: dur(speakerHello), Update: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	b, c := newHeldPeer(t, "b", nil), newHeldPeer(t, "c", nil)
	t.Cleanup(speaker.AddPeer(b.Peer, identity.Identity{}).Close)
	handle := speaker.AddPeer(c.Peer, identity.Identity{})
	t.Cleanup(handle.Close)
	runSpeaker(t, speaker)
	speaker.mu.Lock()
	asleep := speaker.sleepUntil.Sub(speaker.clock.now())
	speaker.mu.Unlock()
	if asleep < own {
		t.Fatalf("the run loop sleeps %s, inside c's interval, so this proves nothing", asleep)
	}
	if err := handle.SetHelloInterval(own); err != nil {
		t.Fatal(err)
	}
	toB, toC := len(sentPairs(t, b.sent(t))), len(sentPairs(t, c.sent(t)))
	var last time.Time
	for step := range ownRounds {
		var due time.Time
		waitFor(t, firstPassWait, fmt.Sprintf("interval %d: the run loop sleeps past c's next Hello", step), func() bool {
			speaker.mu.Lock()
			defer speaker.mu.Unlock()
			due = speaker.neighbors["c"].nextHello
			return due.After(last) && !speaker.sleepUntil.IsZero() && !speaker.sleepUntil.After(due)
		})
		// the clock moves to that deadline and the loop wakes, as its timer would
		slept.Add(int64(max(0, due.Sub(speaker.clock.now())) + suspendStep))
		speaker.wake()
		waitFor(t, firstPassWait, fmt.Sprintf("interval %d: c was sent no Hello at its deadline", step), func() bool {
			return len(sentPairs(t, c.sent(t))) > toC+step
		})
		last = due
	}
	sent := sentPairs(t, c.sent(t))[toC:]
	if len(sent) != ownRounds {
		t.Errorf("c was sent %d Hellos in %d of its intervals, want %d", len(sent), ownRounds, ownRounds)
	}
	for i, pair := range sent {
		if pair != (sentPair{centis(own), centis(own)}) {
			t.Errorf("c's Hello %d named %d and its IHU %d, want %d", i, pair.hello, pair.ihu, centis(own))
		}
	}
	if sent := len(sentPairs(t, b.sent(t))) - toB; sent != 0 {
		t.Errorf("b was sent %d Hellos with the speaker's interval not due", sent)
	}
}

// an interval the 16-bit centisecond fields cannot name exactly is refused and changes nothing, as cap.babel's own hello is, and 0 gives back the speaker's
func TestNeighborHelloIntervalOutsideTheFieldIsRefused(t *testing.T) {
	speaker, _, c, handle := twoNeighbors(t, 4*time.Second)
	for _, interval := range []time.Duration{-time.Second, 5 * time.Millisecond, 1501 * time.Millisecond, maxInterval + centisecond} {
		before := len(c.sent(t))
		if err := handle.SetHelloInterval(interval); err == nil {
			t.Errorf("an interval of %s was taken", interval)
		}
		speaker.mu.Lock()
		kept := speaker.neighbors["c"].sendHello
		speaker.mu.Unlock()
		if kept != 0 || len(c.sent(t)) != before {
			t.Errorf("a refused interval of %s left c on %s and sent it %d packets", interval, kept, len(c.sent(t))-before)
		}
	}
	for _, interval := range []time.Duration{centisecond, time.Second, maxInterval, 0} {
		if err := handle.SetHelloInterval(interval); err != nil {
			t.Errorf("an interval of %s was refused: %v", interval, err)
		}
		speaker.mu.Lock()
		got := speaker.neighbors["c"].sendHello
		speaker.mu.Unlock()
		if got != interval {
			t.Errorf("c runs on %s of its own after it was given %s", got, interval)
		}
	}
}

// a handle whose session another replaced sets nothing on the replacement and sends nothing through its own peer
func TestReplacedHandleSetsNoHelloInterval(t *testing.T) {
	speaker, _, c, handle := twoNeighbors(t, 4*time.Second)
	replacement := speaker.AddPeer(newHeldPeer(t, "c", nil).Peer, identity.Identity{})
	t.Cleanup(replacement.Close)
	before := len(c.sent(t))
	if err := handle.SetHelloInterval(time.Second); err != nil {
		t.Fatal(err)
	}
	if sent := len(c.sent(t)) - before; sent != 0 {
		t.Errorf("the replaced session was sent %d packets", sent)
	}
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if got := speaker.neighbors["c"].sendHello; got != 0 {
		t.Errorf("the replacement runs on %s of its own", got)
	}
	if handle.state.sendHello != 0 {
		t.Errorf("the replaced neighbor took %s", handle.state.sendHello)
	}
}
