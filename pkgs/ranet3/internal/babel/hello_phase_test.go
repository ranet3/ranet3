// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// sentAfter is the time of each Hello log noted for peer after from
func sentAfter(log *helloLog, peer *testPeer, from time.Time) []time.Time {
	var times []time.Time
	for _, at := range log.at[peer] {
		if at.After(from) {
			times = append(times, at)
		}
	}
	return times
}

// latePasses is how many passes TestNeighborsOnOneIntervalShareItsPasses runs late, and lateBy how late each runs, as a busy host's do
const (
	latePasses = 5
	lateBy     = 10 * time.Millisecond
)

// neighbors given the same interval of their own at different times share one phase, so from the last of them on every pass that sends one of them a Hello sends one to each, and the run loop passes for them once an interval rather than once for each
// each joins the phase the others are on by sending early, so none waits longer than the interval its last Hello named, and the phase holds through passes that run late
func TestNeighborsOnOneIntervalShareItsPasses(t *testing.T) {
	const speakerHello, own, joinGap = time.Minute, time.Second, 300 * time.Millisecond
	speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	peers := []*testPeer{newHeldPeer(t, "b", nil), newHeldPeer(t, "c", nil), newHeldPeer(t, "d", nil)}
	for _, peer := range peers {
		t.Cleanup(speaker.AddPeer(peer.Peer, identity.Identity{}).Close)
	}
	log := newHelloLog(peers...)
	pass := func(at time.Time) {
		passAt(speaker, at)
		log.note(t, at)
	}
	start := time.Now()
	pass(start)
	now := start
	for i, peer := range peers {
		at := start.Add(time.Duration(i) * joinGap)
		atDeadlines(t, speaker, now, at, pass)
		setAt(speaker, peer.ID, own, at)
		log.note(t, at)
		now = at
	}
	deadlines := make([]time.Time, latePasses)
	for i := range deadlines {
		speaker.mu.Lock()
		deadlines[i] = speaker.deadlineLocked()
		speaker.mu.Unlock()
		pass(deadlines[i].Add(lateBy))
	}

	shared := sentAfter(log, peers[0], now)
	if len(shared) != latePasses {
		t.Errorf("b was sent %d Hellos in the %d passes after the last joined, want one in each", len(shared), latePasses)
	}
	for _, peer := range peers[1:] {
		if got := sentAfter(log, peer, now); !slices.EqualFunc(got, shared, time.Time.Equal) {
			t.Errorf("%s was sent Hellos at %v after the last joined and b at %v, want the same passes", peer.ID, offsets(got, now), offsets(shared, now))
		}
	}
	for i := 1; i < len(deadlines); i++ {
		if gap := deadlines[i].Sub(deadlines[i-1]); gap != sendPeriod(own) {
			t.Errorf("the run loop's deadline moved %s after a pass %s late, want %s, the phase kept", gap, lateBy, sendPeriod(own))
		}
	}
	// the first Hello, at start, named the speaker's interval, and each from the change on names own
	for _, peer := range peers {
		times := log.at[peer]
		for i := 2; i < len(times); i++ {
			if gap := times[i].Sub(times[i-1]); gap > own {
				t.Errorf("%s was sent Hello %d %s after one naming %s", peer.ID, i, gap, own)
			}
		}
	}
}

// a neighbor whose interval grew joins the phase of the neighbors already on the longer interval once its hold by the shorter has ended, so it too shares their passes
func TestNeighborJoinsItsLongerIntervalsPhaseOnceItsHoldEnds(t *testing.T) {
	const speakerHello, short, long = time.Minute, time.Second, 2 * time.Second
	speaker, err := New(Config{Hello: dur(speakerHello)}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	b, c := newHeldPeer(t, "b", nil), newHeldPeer(t, "c", nil)
	t.Cleanup(speaker.AddPeer(b.Peer, identity.Identity{}).Close)
	t.Cleanup(speaker.AddPeer(c.Peer, identity.Identity{}).Close)
	log := newHelloLog(b, c)
	pass := func(at time.Time) {
		passAt(speaker, at)
		log.note(t, at)
	}
	start := time.Now()
	pass(start)
	setAt(speaker, "b", long, start)
	joined := start.Add(300 * time.Millisecond)
	setAt(speaker, "c", short, joined)
	log.note(t, joined)
	// between passes, off b's phase, so c shares b's passes only by joining that phase
	change := atDeadlines(t, speaker, joined, start.Add(2*time.Second), pass).Add(sendPeriod(short) / 8)
	setAt(speaker, "c", long, change)
	log.note(t, change)
	end := change.Add(6 * long)
	atDeadlines(t, speaker, change, end, pass)

	// past the hold by the shorter interval, and a longer interval after it
	settled := change.Add(deadTimeout(short) + long)
	got, want := sentAfter(log, c, settled), sentAfter(log, b, settled)
	if len(want) == 0 || !slices.EqualFunc(got, want, time.Time.Equal) {
		t.Errorf("c was sent Hellos at %v once its hold by %s had ended and b at %v, want the same passes", offsets(got, settled), short, offsets(want, settled))
	}
}
