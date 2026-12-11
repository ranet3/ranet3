// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// refusablePeer is a peer that keeps each packet its session takes, as a held testPeer does, and refuses every reservation while refusing is set, as a session whose sender queue is full does
// settle reserves through the same session, so a test reads what it sent only while refusing is clear
func refusablePeer(t tester, id string, refusing *atomic.Bool) *testPeer {
	p := &testPeer{settled: make(chan struct{}, 1)}
	p.Peer = netstack.NewPeer(id, func(count int) (netstack.BatchSealer, error) {
		if refusing.Load() {
			return nil, errors.New("send queue full")
		}
		return plainSealer(count)
	}, func(sealed [][]byte) error {
		for _, raw := range sealed {
			if len(raw) == 0 {
				p.settled <- struct{}{}
				continue
			}
			p.mu.Lock()
			p.held = append(p.held, slices.Clone(raw))
			p.mu.Unlock()
		}
		return nil
	}, nil)
	t.Cleanup(p.Close)
	return p
}

// farEnd is the receiving end of one neighbor's session, which holds the sender on a hold clock reading the time the test has moved to, and the sender's speaker clock reads it too
type farEnd struct {
	speaker   *Speaker
	neighbor  *neighborState
	start, at time.Time
	heard     bool
}

func newFarEnd(t *testing.T, start time.Time) *farEnd {
	t.Helper()
	far := &farEnd{start: start, at: start}
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	atBoot := boot()
	neighborHoldNow = func() time.Duration { return atBoot + far.at.Sub(far.start) }
	far.speaker, far.neighbor, _ = captureSpeaker(t, Config{})
	return far
}

// moveTo moves the test's time on to at
func (f *farEnd) moveTo(at time.Time) {
	if at.After(f.at) {
		f.at = at
	}
}

// holds reports whether the far end holds the sender at the test's time, by its Hellos and by its IHUs
func (f *farEnd) holds() bool {
	hold := neighborHoldNow()
	f.speaker.mu.Lock()
	defer f.speaker.mu.Unlock()
	return f.neighbor.isAlive(hold) && hold < f.neighbor.ihuHoldExpiry
}

// receive hands the far end raw at the test's time, failing the test where it had already timed the sender out
func (f *farEnd) receive(t *testing.T, raw []byte) {
	t.Helper()
	if f.heard && !f.holds() {
		t.Fatalf("the far end timed the sender out before a packet that arrived %s in", f.at.Sub(f.start))
	}
	payload, err := parsePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.speaker.mu.Lock()
	f.speaker.handlePacketLocked(f.neighbor, f.neighbor.addr, payload, f.at, nowMicros())
	f.speaker.mu.Unlock()
	f.heard = true
}

// farLink carries to the far end each packet peer's session took, at the time it is called, and loses those drop is called for
type farLink struct {
	far   *farEnd
	peer  *testPeer
	taken int
}

// carry delivers each packet the session took since the last carry or drop
func (l *farLink) carry(t *testing.T) {
	t.Helper()
	sent := l.peer.sent(t)
	for _, raw := range sent[l.taken:] {
		l.far.receive(t, raw)
	}
	l.taken = len(sent)
}

// drop loses on the way each packet the session took since the last carry or drop
func (l *farLink) drop(t *testing.T) {
	t.Helper()
	l.taken = len(l.peer.sent(t))
}

// increasing is a speaker on speakerHello whose neighbor c has an interval of own, its Hellos carried to a far end through c's session, a pass on the run loop's deadlines up to 3 seconds in behind it, and the time of the last
func increasing(t *testing.T, speakerHello, own time.Duration, c *testPeer) (*Speaker, *farLink, func(time.Time), time.Time) {
	t.Helper()
	start := time.Now()
	far := newFarEnd(t, start)
	speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(speaker.AddPeer(c.Peer, identity.Identity{}).Close)
	link := &farLink{far: far, peer: c}
	pass := func(at time.Time) {
		far.moveTo(at)
		passAt(speaker, at)
		link.carry(t)
	}
	pass(start)
	setAt(speaker, "c", own, start)
	link.carry(t)
	return speaker, link, pass, atDeadlines(t, speaker, start, start.Add(3*time.Second), pass)
}

// offsets is each of times as the time after from, for a message
func offsets(times []time.Time, from time.Time) []time.Duration {
	out := make([]time.Duration, len(times))
	for i, at := range times {
		out[i] = at.Sub(from)
	}
	return out
}

// heldAfter fails the test unless the far end still holds the sender at at, by the longer interval it grew to
func heldAfter(t *testing.T, far *farEnd, at time.Time, longer time.Duration) {
	t.Helper()
	far.moveTo(at)
	if !far.holds() {
		t.Fatalf("the far end no longer holds the sender %s in", at.Sub(far.start))
	}
	far.speaker.mu.Lock()
	interval := far.neighbor.helloInterval
	far.speaker.mu.Unlock()
	if interval != longer {
		t.Errorf("the far end holds the sender by an interval of %s, want the %s it grew to", interval, longer)
	}
}

// a far end that loses the Hello announcing a longer interval after this node's session took it still hears one on the shorter interval inside the hold it keeps by the last Hello naming the shorter, so it never times this node out
func TestFarEndKeepsANeighborWhoseLongerIntervalsAnnouncementIsLost(t *testing.T) {
	const speakerHello, own = time.Minute, time.Second
	c := newHeldPeer(t, "c", nil)
	speaker, link, pass, last := increasing(t, speakerHello, own, c)
	change := last.Add(sendPeriod(own) / 2)
	link.far.moveTo(change)
	setAt(speaker, "c", 0, change)
	link.drop(t)
	end := change.Add(2 * speakerHello)
	atDeadlines(t, speaker, change, end, pass)
	heldAfter(t, link.far, end, speakerHello)
}

// refusedFor is how much of the hold the far end keeps by the last Hello naming the shorter interval the session refuses every packet in, in TestFarEndKeepsANeighborWhoseSessionRefusesTheLongerIntervalsAnnouncement
const refusedFor = 2900 * time.Millisecond

// a far end hears a Hello inside the hold it keeps by the last one naming the shorter interval though the session refuses the one announcing the longer and every one after it for most of that hold, since each refused one is tried again a quarter of the shorter interval later, see sendRetriesPerHello
func TestFarEndKeepsANeighborWhoseSessionRefusesTheLongerIntervalsAnnouncement(t *testing.T) {
	const speakerHello, own = time.Minute, time.Second
	var refusing atomic.Bool
	c := refusablePeer(t, "c", &refusing)
	speaker, link, pass, last := increasing(t, speakerHello, own, c)
	change := last.Add(sendPeriod(own) / 2)
	refusing.Store(true)
	link.far.moveTo(change)
	setAt(speaker, "c", 0, change)
	// nothing the session refuses reaches the far end
	refused := func(at time.Time) {
		link.far.moveTo(at)
		passAt(speaker, at)
	}
	now := atDeadlines(t, speaker, change, last.Add(refusedFor), refused)
	refusing.Store(false)
	end := change.Add(2 * speakerHello)
	atDeadlines(t, speaker, now, end, pass)
	heldAfter(t, link.far, end, speakerHello)
}

// a reload that makes the interval a neighbor's Hellos name no longer than the shorter one it is held by after its interval grew ends that schedule at once, so its Hellos go on the interval they name, RFC 8966 section 4.6.5, and the far end, which holds it by that interval, keeps it
func TestReloadBelowTheHeldIntervalEndsTheShorterSchedule(t *testing.T) {
	const speakerHello, own, reloaded = time.Minute, 2 * time.Second, 500 * time.Millisecond
	c := newHeldPeer(t, "c", nil)
	speaker, link, pass, last := increasing(t, speakerHello, own, c)
	change := last.Add(sendPeriod(own) / 2)
	link.far.moveTo(change)
	setAt(speaker, "c", 0, change)
	link.carry(t)
	// the Hellos from the reload on, each at the pass that sent it
	log := newHelloLog(c)
	log.note(t, change)
	log.at[c] = nil
	reload := change.Add(sendPeriod(own) / 2)
	link.far.moveTo(reload)
	// an update interval past the test's end, since passAt runs only a pass's Hello half
	speaker.SetConfig(Config{Hello: dur(reloaded), Update: dur(10 * time.Minute)})
	link.carry(t)
	log.note(t, reload)
	end := reload.Add(3 * own)
	atDeadlines(t, speaker, reload, end, func(at time.Time) {
		pass(at)
		log.note(t, at)
	})

	times := log.at[c]
	if len(times) == 0 || !times[0].Equal(reload) {
		t.Fatalf("c was sent Hellos at %v after the reload, want the first at it", offsets(times, reload))
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap > reloaded {
			t.Errorf("c was sent Hello %d after the reload %s after the one before, which named %s", i, gap, reloaded)
		}
	}
	heldAfter(t, link.far, end, reloaded)
}

// a Hello the session refuses gives back what it changed of the shorter schedule after the interval grew, so a refused one that would have been the last on it leaves that schedule in place, is tried again within a quarter of the shorter interval, and the Hello that gets through ends it
func TestRefusedLastHeldHelloLeavesTheShorterScheduleInPlace(t *testing.T) {
	const speakerHello, own = time.Minute, time.Second
	var refusing atomic.Bool
	c := refusablePeer(t, "c", &refusing)
	speaker, link, pass, last := increasing(t, speakerHello, own, c)
	change := last.Add(sendPeriod(own) / 2)
	link.far.moveTo(change)
	setAt(speaker, "c", 0, change)
	link.carry(t)
	held := func() (next, until time.Time, period time.Duration) {
		speaker.mu.Lock()
		defer speaker.mu.Unlock()
		n := speaker.neighbors["c"]
		return n.nextHello, n.holdUntil, n.holdPeriod
	}
	// the passes on the shorter schedule before the one whose Hello would end it
	next, until, period := held()
	for passes := 0; next.Add(sendPeriod(own)).Before(until); passes++ {
		if period != own || passes == drivenPasses {
			t.Fatalf("c left the schedule of %s %s after the change, before its last Hello on it", own, next.Sub(change))
		}
		pass(next)
		next, until, period = held()
	}
	refusing.Store(true)
	link.far.moveTo(next)
	passAt(speaker, next)
	speaker.mu.Lock()
	retry, sent := speaker.retryAt, speaker.neighbors["c"].sentHello
	speaker.mu.Unlock()
	if sent {
		t.Fatal("the session took the Hello, so this proves nothing")
	}
	if _, _, period := held(); period != own {
		t.Errorf("after the refused Hello c's Hellos go on a schedule of %s, want the %s the far end may hold it by", period, own)
	}
	if wait := retry.Sub(next); wait <= 0 || wait > own/sendRetriesPerHello {
		t.Errorf("the refused Hello is tried again %s after it, want within %s", wait, own/sendRetriesPerHello)
	}
	refusing.Store(false)
	pass(retry)
	if _, _, period := held(); period != 0 {
		t.Errorf("the Hello that got through left c on a schedule of %s, want the shorter one ended", period)
	}
	heldAfter(t, link.far, retry, speakerHello)
}

// a second increase while the far end may still hold this node by the shorter interval keeps the shorter schedule until the later of the two holds ends, the one by the last Hello naming the middle interval, so a far end that loses every packet from the second change to the end of the first hold still hears a Hello inside the hold it keeps
func TestFarEndKeepsANeighborWhoseIntervalGrowsAgainInsideItsHold(t *testing.T) {
	const speakerHello, own, middle = time.Minute, time.Second, 2 * time.Second
	c := newHeldPeer(t, "c", nil)
	speaker, link, pass, last := increasing(t, speakerHello, own, c)
	first := last.Add(sendPeriod(own) / 2)
	link.far.moveTo(first)
	setAt(speaker, "c", middle, first)
	link.carry(t)
	// after one Hello on the shorter schedule, which names the middle interval
	second := first.Add(sendPeriod(own) + sendPeriod(own)/4)
	atDeadlines(t, speaker, first, second, pass)
	link.far.moveTo(second)
	setAt(speaker, "c", 0, second)
	link.drop(t)
	lost := func(at time.Time) {
		link.far.moveTo(at)
		passAt(speaker, at)
		link.drop(t)
	}
	now := atDeadlines(t, speaker, second, last.Add(deadTimeout(own)), lost)
	end := second.Add(2 * speakerHello)
	atDeadlines(t, speaker, now, end, pass)
	heldAfter(t, link.far, end, speakerHello)
}
