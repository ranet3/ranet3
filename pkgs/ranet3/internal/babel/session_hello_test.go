// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"fmt"
	"slices"
	"sync/atomic"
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

// passAt runs the Hello half of a run loop pass at now and sends what it built, clearing the retry the pass before set as Run does
func passAt(s *Speaker, now time.Time) {
	s.mu.Lock()
	s.retryAt = time.Time{}
	send := s.emitLocked(s.scheduledHellosLocked(now))
	s.mu.Unlock()
	send()
}

// setAt gives neighbor id the Hello interval at now, as SetHelloInterval does at its clock's reading, and sends what that built
func setAt(s *Speaker, id string, interval time.Duration, now time.Time) {
	s.mu.Lock()
	send := s.setHelloIntervalLocked(s.neighbors[id], interval, now)
	s.mu.Unlock()
	send()
}

// reloadAt gives s cfg at now, as SetConfig does at its clock's reading, and sends what that built
func reloadAt(s *Speaker, cfg Config, now time.Time) {
	s.mu.Lock()
	send := s.setConfigLocked(cfg, now, neighborHoldNow())
	s.mu.Unlock()
	send()
}

// drivenPasses bounds the passes atDeadlines runs, against a deadline that stops moving
const drivenPasses = 256

// atDeadlines calls pass at each deadline the run loop sets after now, up to until, a deadline already past being taken at now, and returns the time of the last
// pass runs the pass itself, passAt and whatever the test notes beside it
func atDeadlines(t *testing.T, s *Speaker, now, until time.Time, pass func(time.Time)) time.Time {
	t.Helper()
	for range drivenPasses {
		s.mu.Lock()
		next := s.deadlineLocked()
		s.mu.Unlock()
		if next.After(until) {
			return now
		}
		if next.After(now) {
			now = next
		}
		pass(now)
	}
	t.Fatalf("%d passes did not reach %s, so the deadline stopped moving", drivenPasses, until.Sub(now))
	return now
}

// heldHellos is how many more Hellos a steady interval sends inside the 3.5 intervals a far end holds the last one for, each 15/16 of the interval after the one before
const heldHellos = 3

// helloLog is the time each of some peers was sent each Hello, noted after each send a test drives
type helloLog struct {
	seen map[*testPeer]int
	at   map[*testPeer][]time.Time
}

func newHelloLog(peers ...*testPeer) *helloLog {
	log := &helloLog{seen: map[*testPeer]int{}, at: map[*testPeer][]time.Time{}}
	for _, peer := range peers {
		log.at[peer] = nil
	}
	return log
}

// note records each Hello the peers were sent since the last note as sent at now
func (l *helloLog) note(t tester, now time.Time) {
	t.Helper()
	for peer := range l.at {
		sent := len(sentPairs(t, peer.sent(t)))
		for range sent - l.seen[peer] {
			l.at[peer] = append(l.at[peer], now)
		}
		l.seen[peer] = sent
	}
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

// a direct neighbor is registered with its interval, so already the first Hello and IHU name it, and its next Hello is due on it
func TestDirectPeerIsGreetedOnItsOwnInterval(t *testing.T) {
	const speakerHello, own = 4 * time.Second, 2 * time.Second
	speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	peer, before := newHeldPeer(t, "direct", nil), time.Now()
	t.Cleanup(speaker.AddDirectPeer(peer.Peer, directIdentity(1).At("0"), own).Close)
	after := time.Now()
	passAt(speaker, after)
	want := []sentPair{{centis(own), centis(own)}}
	if got := sentPairs(t, peer.sent(t)); !slices.Equal(got, want) {
		t.Errorf("the first pass sent Hellos and IHUs naming %v, want %v", got, want)
	}
	speaker.mu.Lock()
	next, deadline := speaker.neighbors["direct"].nextHello, speaker.deadlineLocked()
	speaker.mu.Unlock()
	if early := sendPeriod(own); next.Before(before.Add(early)) || next.After(after.Add(early)) {
		t.Fatalf("the next Hello is due %s after the registration, want %s", next.Sub(before), early)
	}
	if deadline.After(next) {
		t.Errorf("the run loop sleeps until %s after the registration, past the next Hello", deadline.Sub(before))
	}
	passAt(speaker, next)
	if got := sentPairs(t, peer.sent(t)); !slices.Equal(got, append(want, want...)) {
		t.Errorf("the pass at the next Hello left the peer with Hellos and IHUs naming %v, want two of %v", got, want)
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
// the change sends c that Hello at once, every Hello before it named the shorter interval and every one from it names the longer
// a far end may still hold c's sender by the last Hello naming the shorter, for 3.5 shorter intervals after it, and until then c's Hellos keep the shorter one's schedule, so a far end that lost the announcement still hears as many inside that hold as at a steady interval, and then they go on the speaker's timer with b's
func TestLongerNeighborHelloIntervalIsAnnouncedBeforeItIsInForce(t *testing.T) {
	const speakerHello, own = 8 * time.Second, time.Second
	speaker, b, c, _ := twoNeighbors(t, speakerHello)
	log := newHelloLog(b, c)
	pass := func(at time.Time) {
		passAt(speaker, at)
		log.note(t, at)
	}
	start := time.Now()
	setAt(speaker, "c", own, start)
	pass(start)
	now := atDeadlines(t, speaker, start, start.Add(3*time.Second), pass)
	before := len(log.at[c])
	last := log.at[c][before-1]
	// as late before c's next Hello as the shorter interval allows, with the most of its hold spent
	change := last.Add(sendPeriod(own) - time.Millisecond)
	if change.Before(now) {
		t.Fatalf("a pass %s in came after c's last Hello %s in, so the change cannot go between two of c's", now.Sub(start), last.Sub(start))
	}
	setAt(speaker, "c", 0, change)
	log.note(t, change)
	atDeadlines(t, speaker, change, change.Add(3*speakerHello), pass)

	times, pairs := log.at[c], sentPairs(t, c.sent(t))
	if len(times) != len(pairs) || len(times) <= before {
		t.Fatalf("c was noted %d Hellos and sent %d, so none at the change", len(times), len(pairs))
	}
	named := make([]time.Duration, len(pairs))
	for i, pair := range pairs {
		named[i] = own
		if i >= before {
			named[i] = speakerHello
		}
		if pair != (sentPair{centis(named[i]), centis(named[i])}) {
			t.Errorf("c's Hello %d named %d and its IHU %d, want %d", i, pair.hello, pair.ihu, centis(named[i]))
		}
	}
	if !times[before].Equal(change) {
		t.Errorf("c's first Hello naming %s went %s after the change, want at it", speakerHello, times[before].Sub(change))
	}
	held, inHold := last.Add(deadTimeout(own)), 0
	for _, at := range times[before:] {
		if at.Before(held) {
			inHold++
		}
	}
	if inHold < heldHellos {
		t.Errorf("c was sent %d Hellos in the %s a far end holds it by its last naming %s, want %d as at a steady interval", inHold, deadTimeout(own), own, heldHellos)
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap > named[i-1] {
			t.Errorf("c was sent Hello %d %s after one naming %s", i, gap, named[i-1])
		}
	}
	if tail := times[len(times)-1]; !slices.ContainsFunc(log.at[b], tail.Equal) {
		t.Errorf("c's last Hello went %s after the change, in none of b's passes, so not on the speaker's timer", tail.Sub(change))
	}
}

// a refused Hello is tried again within a quarter of the interval its neighbor is sent, see sendRetriesPerHello
// after the interval grew, that is a quarter of the shorter one the neighbor may still hold this node by rather than of the longer, so the retries fit inside that hold
func TestRefusedHelloIsRetriedWithinAQuarterOfItsNeighborsInterval(t *testing.T) {
	const speakerHello, own = time.Minute, time.Second
	for _, change := range []struct {
		name     string
		from, to time.Duration
	}{{"shorter", 0, own}, {"longer", own, 0}} {
		t.Run(change.name, func(t *testing.T) {
			speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
			if err != nil {
				t.Fatal(err)
			}
			var refusing atomic.Bool
			stuck := refusablePeer(t, "stuck", &refusing)
			handle := speaker.AddPeer(stuck.Peer, identity.Identity{})
			t.Cleanup(handle.Close)
			passAt(speaker, time.Now())
			if err := handle.SetHelloInterval(change.from); err != nil {
				t.Fatal(err)
			}
			refusing.Store(true)
			speaker.mu.Lock()
			speaker.retryAt = time.Time{}
			speaker.mu.Unlock()
			before := time.Now()
			if err := handle.SetHelloInterval(change.to); err != nil {
				t.Fatal(err)
			}
			after := time.Now()
			speaker.mu.Lock()
			defer speaker.mu.Unlock()
			if speaker.neighbors["stuck"].sentHello {
				t.Fatal("the session took the Hello, so this proves nothing")
			}
			if quarter := own / sendRetriesPerHello; speaker.retryAt.Before(before.Add(quarter)) || speaker.retryAt.After(after.Add(quarter)) {
				t.Errorf("the refused Hello is tried again %s after it, want %s", speaker.retryAt.Sub(before), quarter)
			}
		})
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
