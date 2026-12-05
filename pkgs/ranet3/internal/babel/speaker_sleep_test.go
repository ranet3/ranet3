// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// briefInterval is the Hello, IHU and update interval, in centiseconds, of a neighbor whose holds all end inside simulatedSleep
const briefInterval = 100

// steadyInterval is the Hello and IHU interval, in centiseconds, of a neighbor that stays up through routeSleep
const steadyInterval = 6000

// sourceRouteInterval is the update interval, in centiseconds, of a route whose hold ends inside routeSleep
const sourceRouteInterval = 1000

// routeSleep is a suspend past the hold of a route sent every sourceRouteInterval, inside sourceGCTime and the holds of a neighbor sending every steadyInterval
const routeSleep = time.Minute

// paceHello is the Hello interval of the running speaker TestRunKeepsItsPaceAcrossSleep counts the passes of
const paceHello = 100 * time.Millisecond

// paceSleep is a suspend far longer than paceWait, so a run loop that sleeps it out again makes no pass in time
const paceSleep = time.Hour

// pacePasses is how many passes after a suspend show the run loop kept its pace
const pacePasses = 3

// paceWait bounds the wait for pacePasses passes, many Hello intervals long
const paceWait = 5 * time.Second

// sleepRTT bounds a round trip sample of a reply sent at once, far below simulatedSleep
const sleepRTT = time.Second

// leadShortfall is how much shorter TestSpeakerClockNeverStepsBack reads the suspended time the second time, far more than passes between its two reads of the clock
const leadShortfall = time.Second

// sleepingClock replaces the hold clock with one the test moves ahead, as a suspend moves it past the monotonic clock, and that a running speaker reads without a race
func sleepingClock(t *testing.T) *atomic.Int64 {
	t.Helper()
	var slept atomic.Int64
	boot := neighborHoldNow
	neighborHoldNow = func() time.Duration { return boot() + time.Duration(slept.Load()) }
	t.Cleanup(func() { neighborHoldNow = boot })
	return &slept
}

// helloIHU is a neighbor's Hello and IHU, both naming interval
func helloIHU(from netip.Addr, seqno, interval uint16) []byte {
	return buildPacket(from, multicastGroup, EncodePacket([]RawTLV{
		EncodeHello(Hello{Seqno: seqno, Interval: interval}),
		EncodeIHU(IHU{RxCost: 96, Interval: interval}),
	}))
}

// selectedNeighbor is the neighbor whose route s selected for key, nil where it selected none
func selectedNeighbor(s *Speaker, key routeKey) *neighborState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry := s.routes.entries[key]; entry != nil {
		return entry.selected.neighbor
	}
	return nil
}

// runSpeaker runs s until the test ends, stopped before sleepingClock restores the hold clock, and returns after its first pass
func runSpeaker(t *testing.T, s *Speaker) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, firstPassWait, "the run loop made no pass", func() bool { return s.Passes() > 0 })
}

// waitFor fails the test with what unless held holds within the wait, asking once more past it
func waitFor(t *testing.T, wait time.Duration, what string, held func() bool) {
	t.Helper()
	for deadline := time.Now().Add(wait); !held(); time.Sleep(firstPassPoll) {
		if time.Now().After(deadline) && !held() {
			t.Fatal(what)
		}
	}
}

// a test bubble's fake clock, which the hold clock does not follow, is the speaker's clock too, before and after it moves
func TestSpeakerClockIsTheBubblesClock(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var clock speakerClock
		for range 2 {
			if bubbleNow, now := time.Now(), clock.now(); !now.Equal(bubbleNow) {
				t.Errorf("the speaker reads %v in a bubble at %v", now, bubbleNow)
			}
			time.Sleep(time.Hour)
		}
	})(t)
}

// a neighbor that withdrew a route while this node slept past the route's hold, and greets it on waking, does not have the route selected again
func TestSleepPastRouteHoldExpiresWithdrawnRoute(t *testing.T) {
	slept := sleepingClock(t)
	s, n, _ := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("2001:db8:5::/48")
	key := routeKey{dest: dest}
	s.Receive(n.peer, helloIHU(n.addr, 1, briefInterval))
	s.Receive(n.peer, routePacket(dest, 1, 96, briefInterval))
	if selectedNeighbor(s, key) != n || deadTimeout(briefInterval*10*time.Millisecond) >= simulatedSleep {
		t.Fatal("the route is not selected or outlasts the sleep, so this proves nothing")
	}

	slept.Store(int64(simulatedSleep))
	s.Receive(n.peer, helloIHU(n.addr, 2, briefInterval))
	if selectedNeighbor(s, key) == n {
		t.Error("a route whose hold ended in the sleep is selected again on the neighbor's first Hello")
	}
	if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("2001:db8:ffff::1"), dest.Addr()); verdict == netstack.RoutePeer && peer == n.peer {
		t.Error("the expired route still forwards to the neighbor")
	}
}

// a relay that slept past the suppression window of a seqno request it forwarded forwards the asker's repeat, as it does once the window passes awake
func TestSleepEndsSeqnoRequestSuppression(t *testing.T) {
	slept := sleepingClock(t)
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("2001:db8:6::/48")
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	request := buildPacket(netip.MustParseAddr("fe80::a"), multicastGroup, EncodePacket([]RawTLV{
		EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, Seqno: 5, HopCount: 64, RouterID: routerID("c")}),
	}))
	forwarded := func() int {
		fabric.reset()
		fabric.speakers["b"].Receive(fabric.neighbor("b", "a").peer, request)
		fabric.deliver()
		return len(seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest))
	}
	if got := forwarded(); got != 1 {
		t.Fatalf("relay forwarded %d requests, want 1", got)
	}
	if got := forwarded(); got != 0 || simulatedSleep <= seqnoRequestSuppress {
		t.Fatalf("relay forwarded %d repeats inside the window or the sleep ends inside it, so this proves nothing", got)
	}

	slept.Store(int64(simulatedSleep))
	if got := forwarded(); got != 1 {
		t.Errorf("past the window in a sleep, the relay forwarded %d requests, want 1", got)
	}
}

// passState holds the selection and forwarding of a route and whether its source entry exists, read as one pass of the run loop ended
type passState struct {
	pass       uint64
	selected   *neighborState
	forwarding *netstack.Peer
	source     bool
}

// firstPassAfterSleep moves the hold clock sleep ahead and wakes the running speaker s once, as its timer does when the host resumes, and returns what look read, under s.mu, as the first pass that read the speaker's clock after the sleep ended
// a pass before the sleep reads the clock short of half of it, and one after it reads the clock past that
func firstPassAfterSleep(t *testing.T, s *Speaker, slept *atomic.Int64, sleep time.Duration, look func() passState) passState {
	t.Helper()
	after := time.Now().Add(sleep / 2)
	seen := make(chan passState, 1)
	observed := false
	s.mu.Lock()
	s.observePass = func(now time.Time) {
		if observed || now.Before(after) {
			return
		}
		observed = true
		state := look()
		state.pass = s.passes
		seen <- state
	}
	s.mu.Unlock()
	slept.Store(int64(sleep))
	s.wake()
	select {
	case state := <-seen:
		return state
	case <-time.After(firstPassWait):
		t.Fatal("the run loop made no pass after the sleep")
		return passState{}
	}
}

// a route whose hold ended in a sleep expires in the run loop's first pass after it, and the source entry its advertisement left stays until its own garbage-collection time, RFC 8966 section 3.7.3
func TestSleepExpiresRouteBeforeItsSource(t *testing.T) {
	slept := sleepingClock(t)
	s, b, _ := captureSpeaker(t, Config{})
	s.Receive(b.peer, helloIHU(b.addr, 1, steadyInterval))
	addReachablePeer(t, s, "a", 96)
	dest := netip.MustParsePrefix("2001:db8:7::/48")
	key := routeKey{dest: dest}
	index := sourceKey{route: key, routerID: [8]byte{1}}
	s.Receive(b.peer, routePacket(dest, 1, 96, sourceRouteInterval))
	look := func() passState {
		var state passState
		if entry := s.routes.entries[key]; entry != nil {
			state.selected = entry.selected.neighbor
		}
		if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("2001:db8:ffff::1"), dest.Addr()); verdict == netstack.RoutePeer {
			state.forwarding = peer
		}
		state.source = s.routes.sources[index] != nil
		return state
	}
	runSpeaker(t, s)
	waitFor(t, firstPassWait, "the route is not selected and forwarding with a source entry, so this proves nothing", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		state := look()
		return state.selected == b && state.forwarding == b.peer && state.source
	})

	state := firstPassAfterSleep(t, s, slept, routeSleep, look)
	if state.selected != nil {
		t.Errorf("pass %d, the first after the sleep, kept the route selected past its hold", state.pass)
	}
	if state.forwarding == b.peer {
		t.Errorf("pass %d, the first after the sleep, left the route forwarding past its hold", state.pass)
	}
	if !state.source {
		t.Fatalf("pass %d, the first after the sleep, dropped the source entry with the route, before its garbage-collection time", state.pass)
	}

	if state := firstPassAfterSleep(t, s, slept, routeSleep+sourceGCTime, look); state.source {
		t.Errorf("pass %d, the first after the source's garbage-collection time, kept the source entry", state.pass)
	}
}

// a run loop whose clock a sleep moved far ahead wakes at its own deadlines rather than sleeping the suspend out again
func TestRunKeepsItsPaceAcrossSleep(t *testing.T) {
	slept := sleepingClock(t)
	s, _, _ := captureSpeaker(t, Config{Hello: dur(paceHello)})
	runSpeaker(t, s)

	slept.Store(int64(paceSleep))
	passes := s.Passes()
	waitFor(t, paceWait, "the run loop slept the suspend out again", func() bool { return s.Passes() >= passes+pacePasses })
}

// a round trip sample taken after a sleep differences two readings of one clock
func TestRoundTripAfterSleep(t *testing.T) {
	slept := sleepingClock(t)
	s, n, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(n)

	slept.Store(int64(simulatedSleep))
	sent := nowMicros()
	s.Receive(n.peer, buildPacket(n.addr, multicastGroup, EncodePacket([]RawTLV{
		EncodeHello(Hello{Seqno: 1, Interval: 400, TxTS: 5000, HasTS: true}),
		EncodeIHU(IHU{RxCost: 96, Interval: 400, OriginTS: sent, ReceiveTS: 5000, HasTS: true}),
	})))
	s.mu.Lock()
	defer s.mu.Unlock()
	if !n.haveRTT || n.measuredRTT >= sleepRTT {
		t.Errorf("after a sleep the round trip sample is %v (taken %v), want one below %v", n.measuredRTT, n.haveRTT, sleepRTT)
	}
}

// acrossSleepRTT is how far short of the sleep the neighbor in TestRoundTripAcrossSleep leaves the time between its timestamps, the round trip it reports
const acrossSleepRTT = time.Millisecond

// a round trip sample whose Hello this node sent before a sleep and whose answer came after it counts the sleep once at this node's end, as the neighbor's timestamps count it at its end
// a suspend moves the wall clock and the hold clock alike, as the bubble's sleep and the moved hold clock do here
func TestRoundTripAcrossSleep(t *testing.T) {
	slept := sleepingClock(t)
	s, n, c := captureSpeaker(t, Config{})
	makeNeighborReachable(n)
	// a closed peer refuses every send before one of its batches could belong to the bubble
	c.peer.Close()
	bubble.Run(func(t *testing.T) {
		sent := nowMicros()
		time.Sleep(simulatedSleep)
		slept.Store(int64(simulatedSleep))
		between := uint32((simulatedSleep - acrossSleepRTT) / time.Microsecond)
		s.Receive(n.peer, buildPacket(n.addr, multicastGroup, EncodePacket([]RawTLV{
			EncodeHello(Hello{Seqno: 1, Interval: 400, TxTS: 5000 + between, HasTS: true}),
			EncodeIHU(IHU{RxCost: 96, Interval: 400, OriginTS: sent, ReceiveTS: 5000, HasTS: true}),
		})))
		s.mu.Lock()
		defer s.mu.Unlock()
		if !n.haveRTT || n.measuredRTT >= sleepRTT {
			t.Errorf("across a sleep the round trip sample is %v (taken %v), want one below %v", n.measuredRTT, n.haveRTT, sleepRTT)
		}
	})(t)
}

// a suspended time read shorter than one read before it, as a delay between holdLead's two reads makes it, does not move the speaker's clock back
func TestSpeakerClockNeverStepsBack(t *testing.T) {
	slept := sleepingClock(t)
	var clock speakerClock
	slept.Store(int64(simulatedSleep))
	before := clock.now()
	slept.Store(int64(simulatedSleep - leadShortfall))
	if after := clock.now(); after.Before(before) {
		t.Errorf("the speaker's clock stepped back %v", before.Sub(after))
	}
}
