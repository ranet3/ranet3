// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// seqnoEvents is every babel.seqno and babel.state event bus holds, each as its kind, its peer and the attributes named in order
func seqnoEvents(bus *events.Bus, attrs ...string) []string {
	var out []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool {
		return strings.HasPrefix(kind, "babel.seqno.") || strings.HasPrefix(kind, "babel.state.")
	}, 0) {
		var line strings.Builder
		line.WriteString(event.Kind + " " + event.Peer)
		for _, name := range attrs {
			if value, ok := event.Attrs[name]; ok {
				line.WriteString(" " + name + "=" + value)
			}
		}
		out = append(out, line.String())
	}
	return out
}

// askSeqno is a seqno request for prefix under id
func askSeqno(id [8]byte, prefix netip.Prefix, seqno uint16) RawTLV {
	return EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: prefix, Seqno: seqno, HopCount: 64, RouterID: id})
}

// a start records its raise with the router id
// a seqno request naming this node records whether a raise answers it
// a raise for a request records the neighbor whose request owed it first, once the next update is built
// a run after the first records its own raise
// every request asking past the seqno of a prefix this node originates before that update is answered by the one raise
// a request naming another router id records nothing and leaves the seqno where it was
func TestSeqnoRequestsAndRaisesAreRecorded(t *testing.T) {
	bus := events.New()
	id, foreign := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}, [8]byte{0x72, 9, 9, 9, 9, 9, 9, 9}
	speaker, neighbor, _ := captureSpeaker(t, Config{}, Runtime{RouterID: id, Events: bus})
	mine, other := netip.MustParsePrefix("fd00:5::/64"), netip.MustParsePrefix("fd00:6::/64")
	speaker.Originate(mine)
	speaker.SetOrigin(Origin{RouterID: id, Limit: 10}, func(Origin) error { return nil }, "")
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{askSeqno(id, mine, 12), askSeqno(id, mine, 13)}))
	speaker.sendTriggered(time.Now())
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
		askSeqno(id, mine, 12), askSeqno(id, mine, 11), askSeqno(foreign, mine, 40), askSeqno(id, other, 40),
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 2 {
		_ = speaker.Run(ctx)
	}

	got := seqnoEvents(bus, "route", "asked", "seqno", "raised", "cause", "from", "to", "limit", "router_id", "drawn")
	want := []string{
		"babel.seqno.raised  cause=start from=10 to=11 limit=267 router_id=7201020304050607",
		"babel.seqno.requested peer route=fd00:5::/64 asked=12 seqno=11 raised=true",
		"babel.seqno.requested peer route=fd00:5::/64 asked=13 seqno=11 raised=true",
		"babel.seqno.raised peer cause=request from=11 to=12 limit=267",
		"babel.seqno.requested peer route=fd00:5::/64 asked=12 seqno=12 raised=false",
		"babel.seqno.requested peer route=fd00:5::/64 asked=11 seqno=12 raised=false",
		"babel.seqno.requested peer route=fd00:6::/64 asked=40 seqno=12 raised=false",
		"babel.seqno.raised  cause=start from=12 to=13 limit=267",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the speaker recorded\n%q\nwant\n%q", got, want)
	}

	// a router id drawn for want of one to keep says why
	drawn := events.New()
	fresh, _, _ := captureSpeaker(t, Config{}, Runtime{RouterID: id, Events: drawn})
	fresh.SetOrigin(Origin{}, func(Origin) error { return nil }, "no state file")
	if got := seqnoEvents(drawn, "cause", "from", "to", "router_id", "drawn"); !slices.Equal(got, []string{
		"babel.seqno.raised  cause=start from=0 to=1 router_id=7201020304050607 drawn=no state file",
	}) {
		t.Errorf("a start under a drawn router id recorded %q", got)
	}
}

// firstUpdatesWait bounds how long a test waits for a run's first updates of every prefix the speaker originates
const firstUpdatesWait = 10 * time.Second

// firstUpdatesPoll is the pause between two looks at what the run has sent
const firstUpdatesPoll = 10 * time.Millisecond

// the first pass of a run sends every prefix this node originates at the seqno its start raised, and so does the first pass of a run after it
// a dump at the seqno before the raise could repeat one the process before sent with another metric, which a neighbor holding it finds unfeasible
func TestFirstPassOfARunSendsTheSeqnoItsStartRaised(t *testing.T) {
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 9}
	speaker, _, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id})
	mine := []netip.Prefix{netip.MustParsePrefix("fd00:5:2::/64"), netip.MustParsePrefix("fd00:5:3::/64")}
	for _, prefix := range mine {
		speaker.Originate(prefix)
	}
	speaker.SetOrigin(Origin{RouterID: id, Limit: 10}, func(Origin) error { return nil }, "")
	for run := range 2 {
		packets.reset()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = speaker.Run(ctx) }()
		deadline := time.Now().Add(firstUpdatesWait)
		var first map[netip.Prefix]uint16
		for {
			first = map[netip.Prefix]uint16{}
			for _, prefix := range mine {
				if updates := updatesIn(t, packets.sent(), prefix); len(updates) != 0 {
					first[prefix] = updates[0].Seqno
				}
			}
			if len(first) == len(mine) || time.Now().After(deadline) {
				break
			}
			time.Sleep(firstUpdatesPoll)
		}
		cancel()
		<-done
		_, seqno := speaker.Origin()
		for _, prefix := range mine {
			if got, ok := first[prefix]; !ok || got != seqno {
				t.Errorf("run %d first sent %s at seqno %d (sent %v), want the raised %d", run+1, prefix, got, ok, seqno)
			}
		}
	}
}

// a raise for a request owes every neighbor a triggered update of the prefix asked for, RFC 8966 section 3.7.2
// b asks a for one of its two prefixes
// b and c hear that one at the raised seqno from the next triggered pass, and the other only from the next periodic dump
func TestRaiseForARequestTriggersOnlyThePrefixAskedFor(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c")
	origin := fabric.speakers["a"]
	asked, other := netip.MustParsePrefix("fd00:a::/64"), netip.MustParsePrefix("fd00:a:1::/64")
	origin.Originate(asked)
	origin.Originate(other)
	fabric.flush("a")
	_, seqno := origin.Origin()
	fabric.reset()
	fabric.inject("a", "b", askSeqno(routerID("a"), asked, seqno+1))
	fabric.trigger("a")
	for _, peer := range []string{"b", "c"} {
		if got := updatesFor(t, fabric.tlvs("a", peer), asked); len(got) != 1 || got[0].Seqno != seqno+1 {
			t.Errorf("a sent %s %+v for %s after the raise, want one Update at seqno %d", peer, got, asked, seqno+1)
		}
		if got := updatesFor(t, fabric.tlvs("a", peer), other); len(got) != 0 {
			t.Errorf("a sent %s %+v for %s, which nobody asked for, before the periodic dump", peer, got, other)
		}
	}
	fabric.flush("a")
	if got := updatesFor(t, fabric.tlvs("a", "c"), other); len(got) != 1 || got[0].Seqno != seqno+1 {
		t.Errorf("the periodic dump sent c %+v for %s, want one Update at the raised seqno %d", got, other, seqno+1)
	}
}

// two neighbors ask past the seqno before the next update is built, and the one raise names the first as its peer
func TestRaiseNamesTheFirstNeighborWhoseRequestOwedIt(t *testing.T) {
	bus := events.New()
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 8}
	speaker, first, _ := captureSpeaker(t, Config{}, Runtime{RouterID: id, Events: bus})
	other := newHeldPeer(t, "other", nil)
	speaker.AddPeer(other.Peer, identity.Identity{})
	second := speaker.neighbors[other.ID]
	mine := netip.MustParsePrefix("fd00:5:1::/64")
	speaker.Originate(mine)
	_, seqno := speaker.Origin()
	speaker.handlePacket(first, EncodePacket([]RawTLV{askSeqno(id, mine, seqno+1)}))
	speaker.handlePacket(second, EncodePacket([]RawTLV{askSeqno(id, mine, seqno+1)}))
	speaker.sendTriggered(time.Now())
	var raised []string
	for _, event := range seqnoEvents(bus, "cause") {
		if strings.HasPrefix(event, "babel.seqno.raised ") {
			raised = append(raised, event)
		}
	}
	if want := []string{"babel.seqno.raised " + first.peer.ID + " cause=request"}; !slices.Equal(raised, want) {
		t.Errorf("the raise was recorded as %q, want %q", raised, want)
	}
}

// settleSave returns once no save is under way
func (s *Speaker) settleSave() {
	for {
		s.mu.Lock()
		saving := s.saving
		s.mu.Unlock()
		if !saving {
			return
		}
		runtime.Gosched()
	}
}

// a start whose save fails uses the limit the file holds and no seqno past it, logged and recorded
// the raise it owes is made once a later update's save has succeeded, and the update after it carries the raised seqno
func TestFailedSaveHoldsTheSeqnoAtTheLimitSaved(t *testing.T) {
	bus := events.New()
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id, Events: bus})
	prefix := netip.MustParsePrefix("fd00:5::/64")
	speaker.Originate(prefix)
	var full atomic.Bool
	full.Store(true)
	tried := make(chan Origin, 8)
	speaker.SetOrigin(Origin{RouterID: id, Limit: 10}, func(origin Origin) error {
		tried <- origin
		if full.Load() {
			return errors.New("no space left on device")
		}
		return nil
	}, "")
	now := time.Now()
	pass := func() (Origin, uint16) {
		now = now.Add(speaker.update)
		speaker.flushUpdatesAt(now)
		speaker.settleSave()
		return speaker.Origin()
	}
	if origin, seqno := speaker.Origin(); origin.Limit != 10 || seqno != 10 {
		t.Errorf("a start whose save failed holds the limit %d and the seqno %d, want 10 and 10", origin.Limit, seqno)
	}
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{askSeqno(id, prefix, 11)}))
	if origin, seqno := pass(); origin.Limit != 10 || seqno != 10 {
		t.Errorf("an update whose save failed holds the limit %d and the seqno %d, want 10 and 10", origin.Limit, seqno)
	}
	// updates inside the interval after a failed save leave the disk alone
	for i := range 3 {
		speaker.flushUpdatesAt(now.Add(time.Duration(i+1) * time.Millisecond))
		speaker.settleSave()
	}
	full.Store(false)
	if origin, seqno := pass(); origin.Limit != 266 || seqno != 10 {
		t.Errorf("the update that saved holds the limit %d and the seqno %d, want 266 and still 10", origin.Limit, seqno)
	}
	packets.reset()
	if origin, seqno := pass(); origin.Limit != 266 || seqno != 11 {
		t.Errorf("the update after the save holds the limit %d and the seqno %d, want 266 and 11", origin.Limit, seqno)
	}
	if got := updatesIn(t, packets.sent(), prefix); len(got) != 1 || got[0].Seqno != 11 {
		t.Errorf("the update after the save sent %+v, want the prefix at seqno 11", got)
	}
	close(tried)
	var limits []uint16
	for origin := range tried {
		limits = append(limits, origin.Limit)
	}
	if want := []uint16{267, 266, 266}; !slices.Equal(limits, want) {
		t.Errorf("the speaker tried to save the limits %v, want %v", limits, want)
	}
	got := seqnoEvents(bus, "cause", "from", "to", "limit", "seqno", "router_id", "err")
	want := []string{
		"babel.state.unsaved  limit=267 seqno=10 err=no space left on device",
		"babel.seqno.requested peer seqno=10",
		"babel.state.unsaved  limit=266 seqno=10 err=no space left on device",
		"babel.seqno.raised  cause=start from=10 to=11 limit=266 router_id=7201020304050607",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the speaker recorded\n%q\nwant\n%q", got, want)
	}
}

// a router id no file holds starts past nothing a restart could resume under, so it uses the limit of its first save though that save fails, and no seqno past it
// each later raise tries the save again, and the first to succeed lets the seqno go on
func TestNewRouterIDWhoseSavesFailRaisesWithinItsFirstLimit(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	prefix := netip.MustParsePrefix("fd00:5::/64")
	speaker.Originate(prefix)
	var full atomic.Bool
	full.Store(true)
	var tries atomic.Int32
	speaker.SetOrigin(Origin{}, func(Origin) error {
		tries.Add(1)
		if full.Load() {
			return errors.New("no space left on device")
		}
		return nil
	}, "no state file")
	now := time.Now()
	ask := func() uint16 {
		now = now.Add(speaker.update)
		_, seqno := speaker.Origin()
		speaker.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(speaker.routerID, prefix, seqno+1)}), now, neighborHoldNow())
		speaker.flushUpdatesAt(now)
		speaker.settleSave()
		_, seqno = speaker.Origin()
		return seqno
	}
	if _, seqno := speaker.Origin(); seqno != 1 {
		t.Fatalf("the start uses seqno %d, want 1", seqno)
	}
	for i := range seqnoLimitAhead {
		if got, want := ask(), uint16(i+2); got != want {
			t.Fatalf("raise %d of a node whose saves fail reached seqno %d, want %d", i+1, got, want)
		}
	}
	if got := tries.Load(); got != seqnoLimitAhead+1 {
		t.Errorf("the start and %d raises tried %d saves, want one each", seqnoLimitAhead, got)
	}
	for range 3 {
		if got := ask(); got != 1+seqnoLimitAhead {
			t.Fatalf("past its first limit the node uses seqno %d, want %d", got, 1+seqnoLimitAhead)
		}
	}
	full.Store(false)
	ask()
	if got := ask(); got != 2+seqnoLimitAhead {
		t.Errorf("after a save that succeeded the node uses seqno %d, want %d", got, 2+seqnoLimitAhead)
	}
}

// stalledSaveWait is when the disk of the test below answers a speaker that waits for it
const stalledSaveWait = 30 * time.Second

// a save the disk stalls holds neither the packets a speaker reads nor the updates it sends
// the seqno rises to the limit in force and waits there, the save of the next one begun seqnoSaveAhead before it
// once the disk answers the speaker wakes and dumps its table at the raised seqno
func TestStalledSaveHoldsOnlyTheSeqnoPastItsLimit(t *testing.T) {
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id})
	prefix := netip.MustParsePrefix("fd00:5::/64")
	speaker.Originate(prefix)
	stalled, answer := make(chan Origin, 8), make(chan struct{})
	release := sync.OnceFunc(func() { close(answer) })
	// a speaker that waits for the disk goes on once it answers here, and fails below
	watch := time.AfterFunc(stalledSaveWait, release)
	first := true
	speaker.SetOrigin(Origin{RouterID: id, Limit: 10}, func(origin Origin) error {
		if first {
			first = false
			return nil
		}
		stalled <- origin
		<-answer
		return nil
	}, "")
	const limit = 11 + seqnoLimitAhead
	now := time.Now()
	ask := func() uint16 {
		now = now.Add(speaker.update)
		_, seqno := speaker.Origin()
		speaker.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(id, prefix, seqno+1)}), now, neighborHoldNow())
		speaker.flushUpdatesAt(now)
		_, seqno = speaker.Origin()
		return seqno
	}
	for seqno := uint16(11); seqno != limit; {
		next := ask()
		if next != seqno+1 {
			t.Fatalf("a request under the limit %d moved the seqno from %d to %d", limit, seqno, next)
		}
		seqno = next
	}
	if !watch.Stop() {
		t.Fatalf("the speaker waited %v for a stalled save", stalledSaveWait)
	}
	speaker.mu.Lock()
	saving := speaker.saving
	speaker.mu.Unlock()
	if !saving {
		t.Fatalf("at the limit %d no save of the next one is under way", limit)
	}
	if next := <-stalled; limit-(next.Limit-seqnoLimitAhead) != seqnoSaveAhead-1 {
		t.Errorf("the save of the limit %d began at seqno %d under the limit %d, want it %d seqnos ahead", next.Limit, next.Limit-seqnoLimitAhead, limit, seqnoSaveAhead-1)
	}
	for range 3 {
		if got := ask(); got != limit {
			t.Fatalf("with the save stalled the node uses seqno %d past its limit %d", got, limit)
		}
	}
	packets.reset()
	ask()
	if got := updatesIn(t, packets.sent(), prefix); len(got) != 1 || got[0].Seqno != limit {
		t.Errorf("with the save stalled the periodic update sent %+v, want the prefix at seqno %d", got, limit)
	}
	settleRunLoop(speaker)
	release()
	speaker.settleSave()
	if len(speaker.changed) == 0 || !speaker.updatePending {
		t.Error("the save returned with a raise owed and left the run loop asleep or with no dump to make")
	}
	packets.reset()
	speaker.flushUpdatesAt(now.Add(time.Second))
	if got := updatesIn(t, packets.sent(), prefix); len(got) != 1 || got[0].Seqno != limit+1 {
		t.Errorf("the dump after the save sent %+v, want the prefix at seqno %d", got, limit+1)
	}
}

// stallAtLimit starts speaker under id on a disk that answers its first save alone, with the seqno in use, held, at the limit in force, as raises up to it leave it
// saves carries each later save as it begins, and release has the disk answer them all
func stallAtLimit(t *testing.T, speaker *Speaker, id [8]byte) (held uint16, saves <-chan Origin, release func()) {
	t.Helper()
	stalled, answer := make(chan Origin, 8), make(chan struct{})
	answered := sync.OnceFunc(func() { close(answer) })
	t.Cleanup(answered)
	// a speaker that waits for the disk goes on once it answers here, and fails at release
	watch := time.AfterFunc(stalledSaveWait, answered)
	first := true
	speaker.SetOrigin(Origin{RouterID: id, Limit: 10}, func(origin Origin) error {
		if first {
			first = false
			return nil
		}
		stalled <- origin
		<-answer
		return nil
	}, "")
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.seqnoLimit, speaker.nextSave = speaker.originSeqno, time.Time{}
	return speaker.originSeqno, stalled, func() {
		t.Helper()
		if !watch.Stop() {
			t.Fatalf("the speaker waited %v for a stalled save", stalledSaveWait)
		}
		answered()
	}
}

// at the limit with the save of the next one stalled, requests for two prefixes each owe the raise, since the first starts no update interval while no raise is made
// once the disk answers, the dump carries both at the one raised seqno, and the interval starts there: a request inside it is refused and one after it raises again
func TestRequestsAtAStalledLimitWaitForOneRaise(t *testing.T) {
	bus := events.New()
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id, Events: bus})
	mine, other := netip.MustParsePrefix("fd00:5::/64"), netip.MustParsePrefix("fd00:6::/64")
	speaker.Originate(mine)
	speaker.Originate(other)
	held, saves, release := stallAtLimit(t, speaker, id)
	ask := func(prefix netip.Prefix, seqno uint16, at time.Time) {
		speaker.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(id, prefix, seqno)}), at, neighborHoldNow())
		speaker.sendTriggered(at)
	}
	now := time.Now()
	ask(mine, held+1, now)
	<-saves
	ask(other, held+1, now.Add(time.Millisecond))
	if _, seqno := speaker.Origin(); seqno != held {
		t.Fatalf("with the save stalled at the limit %d the node uses seqno %d", held, seqno)
	}
	release()
	speaker.settleSave()
	packets.reset()
	raisedAt := now.Add(time.Second)
	speaker.flushUpdatesAt(raisedAt)
	for _, prefix := range []netip.Prefix{mine, other} {
		if got := updatesIn(t, packets.sent(), prefix); len(got) != 1 || got[0].Seqno != held+1 {
			t.Errorf("the dump after the save sent %+v for %s, want one Update at the raised seqno %d", got, prefix, held+1)
		}
	}
	ask(mine, held+2, raisedAt.Add(time.Millisecond))
	ask(mine, held+2, raisedAt.Add(speaker.update))

	got := seqnoEvents(bus, "route", "raised", "cause", "from", "to")
	want := []string{
		"babel.seqno.raised  cause=start from=10 to=11",
		"babel.seqno.requested peer route=fd00:5::/64 raised=true",
		"babel.seqno.requested peer route=fd00:6::/64 raised=true",
		"babel.seqno.raised peer cause=request from=11 to=12",
		"babel.seqno.requested peer route=fd00:5::/64 raised=false",
		"babel.seqno.requested peer route=fd00:5::/64 raised=true",
		"babel.seqno.raised peer cause=request from=12 to=13",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the speaker recorded\n%q\nwant\n%q", got, want)
	}
}

// repeatedRequests is how many requests for one prefix follow the first inside one triggerPace, and paceSteps the steps of it they are spaced by
const repeatedRequests, paceSteps = 20, 50

// at the limit with the save of the next one stalled, a neighbor repeats its request for one prefix after every pass, inside one triggerPace
// only the first request for each prefix wakes a pass over the whole table, and the end of the pace one more, which sends the second prefix at the seqno in use
// the save that returns still wakes the dump of both at the raised seqno
func TestRepeatedRequestsAtAStalledLimitWakeNoPass(t *testing.T) {
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id})
	mine, other := netip.MustParsePrefix("fd00:5::/64"), netip.MustParsePrefix("fd00:6::/64")
	speaker.Originate(mine)
	speaker.Originate(other)
	held, saves, release := stallAtLimit(t, speaker, id)
	settleRunLoop(speaker)
	packets.reset()

	now, pace := time.Now(), speaker.triggerPace()
	passes := 0
	// turn is Run's loop at one time, a pass where a packet woke it or its deadline has come and none otherwise
	turn := func(at time.Time) {
		speaker.mu.Lock()
		due := !at.Before(speaker.sleepUntil)
		select {
		case <-speaker.changed:
			due = true
		default:
		}
		send := func() {}
		if due {
			passes++
			speaker.sweepExpiredLocked(at)
			send = speaker.emitLocked(speaker.triggeredActions(at))
			speaker.sleepUntil = speaker.deadlineLocked()
		}
		speaker.mu.Unlock()
		send()
	}
	step := 0
	ask := func(prefix netip.Prefix) {
		at := now.Add(pace * time.Duration(step) / paceSteps)
		step++
		speaker.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(id, prefix, held+1)}), at, neighborHoldNow())
		turn(at)
	}
	want := func(when string, count int) {
		t.Helper()
		if passes != count {
			t.Errorf("%s the run loop has made %d passes, want %d", when, passes, count)
		}
	}

	ask(mine)
	<-saves
	want("after the first request", 1)
	for range repeatedRequests {
		ask(mine)
	}
	want("after the same request again and again", 1)
	ask(other)
	want("after the first request for another prefix", 2)
	for range repeatedRequests / 2 {
		ask(mine)
		ask(other)
	}
	want("after both requests again and again", 2)
	if step >= paceSteps {
		t.Fatalf("%d requests reach past one pace of %d steps, so this proves nothing", step, paceSteps)
	}
	turn(now.Add(pace))
	want("at the end of the pace", 3)
	for _, prefix := range []netip.Prefix{mine, other} {
		if got := updatesIn(t, packets.sent(), prefix); len(got) != 1 || got[0].Seqno != held {
			t.Errorf("with the save stalled the neighbor was sent %+v for %s, want one Update at the seqno in use, %d", got, prefix, held)
		}
	}

	release()
	speaker.settleSave()
	if len(speaker.changed) == 0 || !speaker.updatePending {
		t.Error("the save returned with a raise owed and left the run loop asleep or with no dump to make")
	}
	packets.reset()
	speaker.flushUpdatesAt(now.Add(2 * pace))
	for _, prefix := range []netip.Prefix{mine, other} {
		if got := updatesIn(t, packets.sent(), prefix); len(got) != 1 || got[0].Seqno != held+1 {
			t.Errorf("the dump after the save sent %+v for %s, want one Update at the raised seqno %d", got, prefix, held+1)
		}
	}
}

// changedSets is how many configurations of one prefix each the test below goes through while a save is stalled
const changedSets = 100

// a prefix this node stops originating leaves those the owed raise was asked for, so however often the configuration changes while a save is stalled, they are no more than the node originates
// the first prefix, originated and asked for again, is among them again, stays there while a configuration keeps it, and goes out at the raised seqno once the save returns
func TestAskedPrefixLeavesWithItsConfiguration(t *testing.T) {
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id})
	held, saves, release := stallAtLimit(t, speaker, id)
	now := time.Now()
	askedAlone := func(prefix netip.Prefix) {
		t.Helper()
		speaker.mu.Lock()
		defer speaker.mu.Unlock()
		if _, asked := speaker.raiseOwed.asked[routeKey{dest: prefix}]; !asked || len(speaker.raiseOwed.asked) != 1 {
			t.Fatalf("the owed raise holds %d prefixes, %s among them %v, want that one alone", len(speaker.raiseOwed.asked), prefix, asked)
		}
	}
	// configure has the node originate the one prefix of set, and the neighbor ask for it
	configure := func(set byte) netip.Prefix {
		t.Helper()
		prefix := netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, 0, 5, 0, 0, 0, set}), 64)
		speaker.SetOriginated([]OriginatedRoute{{Destination: prefix}})
		speaker.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(id, prefix, held+1)}), now, neighborHoldNow())
		speaker.sendTriggered(now)
		askedAlone(prefix)
		return prefix
	}
	for set := range byte(changedSets) {
		configure(set)
	}
	<-saves
	first := configure(0)
	speaker.Originate(netip.MustParsePrefix("fd00:6::/64"))
	askedAlone(first)
	release()
	speaker.settleSave()
	packets.reset()
	speaker.flushUpdatesAt(now.Add(time.Second))
	if got := updatesIn(t, packets.sent(), first); len(got) != 1 || got[0].Seqno != held+1 {
		t.Errorf("the dump after the save sent %+v for %s, want one Update at the raised seqno %d", got, first, held+1)
	}
}

// refusedSaves is how many saves the disk of the test below refuses before it takes one, the start's the first
const refusedSaves = 3

// runAfterStartSave is how long after the start's save the run loop of the test below starts, which puts its Hellos and periodic updates between the times the save is tried again
const runAfterStartSave = 5 * time.Second

// slowRefusalMargin is how long before nextSave the disk of the test below refuses a save, with no Hello and no update of the run loop due in between
const slowRefusalMargin = time.Second

// a start whose save fails owes its raise at the limit the file holds, and the run loop tries the save again each time nextSave comes, with no neighbor to send it anything and no update due then
// so it does where the disk takes nearly until then to refuse the one before
// the save the disk takes wakes the dump that makes the raise, and none follows it
func TestFailedSaveIsTriedAgainAtNextSave(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		speaker, err := New(Config{}, Routes{}, Runtime{}, netstack.NewRoutesOnly())
		if err != nil {
			t.Fatal(err)
		}
		start, period := time.Now(), sendPeriod(speaker.update)
		// one save runs at a time, and the speaker's lock orders each after the one before it
		var tries []time.Duration
		speaker.SetOrigin(Origin{RouterID: [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}, Limit: 10}, func(Origin) error {
			tries = append(tries, time.Since(start))
			switch n := len(tries); {
			case n > refusedSaves:
				return nil
			case n > 1:
				time.Sleep(period - slowRefusalMargin)
			}
			return errors.New("no space left on device")
		}, "")
		time.Sleep(runAfterStartSave)
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() { defer close(stopped); _ = speaker.Run(ctx) }()
		time.Sleep((refusedSaves+1)*period - runAfterStartSave + time.Second)
		cancel()
		<-stopped

		origin, seqno := speaker.Origin()
		var want []time.Duration
		for try := range refusedSaves + 1 {
			want = append(want, time.Duration(try)*period)
		}
		if !slices.Equal(tries, want) {
			t.Errorf("the save was tried %v after the start, want %v", tries, want)
		}
		if origin.Limit != 10+seqnoLimitAhead || seqno != 11 {
			t.Errorf("after the save the node uses seqno %d under the limit %d, want 11 under %d", seqno, origin.Limit, 10+seqnoLimitAhead)
		}
	})(t)
}

// a request that arrives while the start's save is under way, outside the speaker's lock, and the update it triggers start no second save beside it
func TestRequestDuringTheStartSaveStartsNoSecondSave(t *testing.T) {
	id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 7}
	speaker, neighbor, _ := captureSpeaker(t, Config{}, Runtime{RouterID: id})
	prefix := netip.MustParsePrefix("fd00:5::/64")
	speaker.Originate(prefix)
	entered, answer := make(chan Origin, 8), make(chan struct{})
	var saves atomic.Int32
	started := make(chan struct{})
	go func() {
		defer close(started)
		speaker.SetOrigin(Origin{RouterID: id, Limit: 10}, func(origin Origin) error {
			saves.Add(1)
			entered <- origin
			<-answer
			return nil
		}, "")
	}()
	<-entered
	now := time.Now()
	speaker.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(id, prefix, 11)}), now, neighborHoldNow())
	speaker.sendTriggered(now)
	// a save started here sets when the next may start, which the start's sets only once it returns
	// its own call of persist runs on a goroutine, which may come after the count below
	speaker.mu.Lock()
	next := speaker.nextSave
	speaker.mu.Unlock()
	if !next.IsZero() {
		t.Errorf("a request during the start's save started a save of its own, the next one due at %v", next)
	}
	close(answer)
	<-started
	speaker.settleSave()
	if got := saves.Load(); got != 1 {
		t.Errorf("a request during the start's save left %d saves made, want the start's alone", got)
	}
	if _, seqno := speaker.Origin(); seqno != 11 {
		t.Errorf("after the start's save the node uses seqno %d, want 11", seqno)
	}
}

// a restarted origin's routes are feasible at once at a node holding a feasibility distance from before the restart, which asks for no seqno
// the origin last advertised the limit it saved, and comes back over a costlier link, so only a seqno past that limit is feasible there
func TestRestartedOriginIsFeasibleFarAwayWithoutASeqnoRequest(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "d-a", "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	// the disk takes each start's save and no later one, so the origin stops at the limit saved
	var saved Origin
	full := false
	save := func(origin Origin) error {
		if full {
			return errors.New("no space left on device")
		}
		saved, full = origin, true
		return nil
	}
	origin := fabric.speakers["c"]
	origin.SetOrigin(Origin{}, save, "no state file")
	origin.Originate(dest)
	fabric.flush("c", "b", "a", "d")
	limit := saved.Limit
	now := time.Now()
	for range seqnoLimitAhead {
		if origin.originSeqno != limit {
			now = now.Add(origin.update)
			neighbor := fabric.neighbor("c", "b")
			origin.receive(neighbor.peer, neighbor.addr, EncodePacket([]RawTLV{askSeqno(routerID("c"), dest, origin.originSeqno+1)}), now, neighborHoldNow())
			origin.flushUpdatesAt(now)
			origin.settleSave()
			fabric.deliver()
		}
	}
	fabric.flush("c", "b", "a", "d")
	if got := fabric.selected("a", key); fabric.nextHop("a", key) != "b" || got.seqno != limit {
		t.Fatalf("a selected %+v before the restart, want the route through b at the saved limit %d", got, limit)
	}

	fabric.down("b-c")
	fabric.flush("b", "a")
	delete(fabric.speakers, "c")
	restarted := fabric.node(Config{}, "c")
	full = false
	restarted.SetOrigin(saved, save, "")
	restarted.Originate(dest)
	fabric.connect(Config{}, "b", "c")
	fabric.cost("b", "c", 1000)
	fabric.reset()
	fabric.flush("c", "b", "a", "d")
	if got := fabric.selected("a", key); fabric.nextHop("a", key) != "b" || got.seqno != limit+1 {
		t.Errorf("a selected %+v after the restart, want the route through b at seqno %d", got, limit+1)
	}
	for _, link := range [][2]string{{"a", "b"}, {"b", "c"}, {"d", "a"}} {
		if asked := seqnoRequestsFor(t, fabric.tlvs(link[0], link[1]), dest); len(asked) != 0 {
			t.Errorf("%s asked %s for seqnos %+v after the restart", link[0], link[1], asked)
		}
	}
}

func TestSeqnoRequestLoopIsBoundedByUpdateInterval(t *testing.T) {
	for _, start := range []struct {
		name  string
		seqno uint16
	}{{"ordinary", 10}, {"wrap", 65535}} {
		t.Run(start.name, func(t *testing.T) {
			initial := start.seqno
			id := [8]byte{0x72, 1, 2, 3, 4, 5, 6, 8}
			bus := events.New()
			speaker, first, packets := captureSpeaker(t, Config{}, Runtime{RouterID: id, Events: bus})
			other := newHeldPeer(t, "other", nil)
			speaker.AddPeer(other.Peer, identity.Identity{})
			second := speaker.neighbors[other.ID]
			second.addr = first.addr
			dest := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 0, 1}), 64)
			source := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 0, 2}), 64)
			keys := []routeKey{{dest: dest}, {dest: dest, source: source}}
			speaker.Originate(dest)
			speaker.OriginateFrom(dest, source)
			speaker.SetOrigin(Origin{RouterID: id, Limit: initial - 1}, nil, "")
			now := time.Now()
			speaker.flushUpdatesAt(now)
			packets.reset()
			request := func(n *neighborState, key routeKey, asked uint16, at time.Time) {
				t.Helper()
				speaker.receive(n.peer, n.addr, EncodePacket([]RawTLV{EncodeSeqnoRequest(SeqnoRequest{
					AE: AEIPv6, Prefix: key.dest, SourcePrefix: key.source,
					RouterID: id, Seqno: asked, HopCount: 64,
				})}), at, neighborHoldNow())
			}
			for interval := range 3 {
				at := now.Add(time.Duration(interval) * speaker.update)
				want := initial + uint16(interval) + 1
				received := at
				if interval == 0 {
					received = at.Add(-speaker.update)
				}
				request(first, keys[0], want+5, received)
				request(second, keys[1], want+5, received)
				speaker.sendTriggered(at)
				if _, got := speaker.Origin(); got != want {
					t.Fatalf("interval %d raised to %d, want %d", interval, got, want)
				}
				for i := 1; i < 10; i++ {
					inside := at.Add(speaker.update * time.Duration(i) / 10)
					request([]*neighborState{first, second}[i%2], keys[i%2], want+1, inside)
					speaker.sendTriggered(inside)
					speaker.flushUpdatesAt(inside)
					if _, got := speaker.Origin(); got != want {
						t.Fatalf("request %d inside interval %d raised to %d, want %d", i, interval, got, want)
					}
				}
				packets.reset()
				request(first, keys[0], want, at.Add(speaker.update-time.Nanosecond))
				got := updatesIn(t, packets.sent(), dest)
				if len(got) != 1 || got[0].Seqno != want || got[0].Metric != 0 {
					t.Fatalf("satisfied request returned %+v, want one local update at %d", got, want)
				}
			}
			raises := 0
			for _, event := range seqnoEvents(bus, "cause") {
				if strings.HasPrefix(event, "babel.seqno.raised ") && strings.HasSuffix(event, " cause=request") {
					raises++
				}
			}
			if raises != 3 {
				t.Errorf("recorded %d request-driven raises, want 3", raises)
			}
		})
	}
}
