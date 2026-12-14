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

// a Hello the session refuses gives back what it changed of the shorter schedule after the interval grew, so a refused one that would have been the last on it leaves that schedule in place, is tried again a quarter of the shorter interval after the refusal, and the Hello that gets through ends it
// on the host's clock the two readings around the pass bound the retry however long the host stalls, and on a wall clock fixed through the pass the retry is exactly that quarter after the one reading
func TestRefusedLastHeldHelloLeavesTheShorterScheduleInPlace(t *testing.T) {
	const speakerHello, own = time.Minute, time.Second
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "host clock", true: "fixed clock"}[fixed], func(t *testing.T) {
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
			wall := wallNow
			t.Cleanup(func() { wallNow = wall })
			if fixed {
				at := time.Now()
				wallNow = func() time.Time { return at }
			}
			before := speaker.clock.now()
			passAt(speaker, next)
			after := speaker.clock.now()
			wallNow = wall
			speaker.mu.Lock()
			retry, sent := speaker.retryAt, speaker.neighbors["c"].sentHello
			speaker.mu.Unlock()
			if sent {
				t.Fatal("the session took the Hello, so this proves nothing")
			}
			if _, _, period := held(); period != own {
				t.Errorf("after the refused Hello c's Hellos go on a schedule of %s, want the %s the far end may hold it by", period, own)
			}
			// the retry is set from the speaker's clock as the session refuses
			if least, most := retry.Sub(after), retry.Sub(before); least > own/sendRetriesPerHello || most < own/sendRetriesPerHello {
				t.Errorf("the refused Hello is tried again %s to %s after the session refused it, want %s", least, most, own/sendRetriesPerHello)
			}
			if fixed && (!after.Equal(before) || retry.Sub(before) != own/sendRetriesPerHello) {
				t.Errorf("on a fixed wall clock the speaker's reads %s and then %s, and the refused Hello is tried again %s after the first, want %s after the one reading", before, after, retry.Sub(before), own/sendRetriesPerHello)
			}
			refusing.Store(false)
			pass(retry)
			if _, _, period := held(); period != 0 {
				t.Errorf("the Hello that got through left c on a schedule of %s, want the shorter one ended", period)
			}
			heldAfter(t, link.far, retry, speakerHello)
		})
	}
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
	now := atDeadlines(t, speaker, second, first.Add(deadTimeout(own)), lost)
	end := second.Add(2 * speakerHello)
	atDeadlines(t, speaker, now, end, pass)
	heldAfter(t, link.far, end, speakerHello)
}

// raises is the intervals a reload raises the speaker's from and to, the last near the least that outlasts the hold by the shorter one with a single Hello lost
var raises = []struct{ from, to time.Duration }{
	{4 * time.Second, time.Minute},
	{time.Second, 4 * time.Second},
	{time.Second, 2800 * time.Millisecond},
}

// beforeItsNext is when a change goes as late before the next Hello as the interval the last one named allows
func beforeItsNext(last time.Time, interval time.Duration) time.Time {
	return last.Add(sendPeriod(interval) - time.Millisecond)
}

// raised is cfg's reload that raises the speaker's interval to to, its update interval past the test's end, since passAt runs only a pass's Hello half
func raised(to time.Duration) Config {
	return Config{Hello: dur(to), Update: dur(10 * time.Minute)}
}

// a far end that loses the Hello of the reload that raises the speaker's interval still hears one on the shorter interval inside the hold it keeps by the last Hello naming that, as one whose neighbor's own interval grew does, so it never times this node out
func TestFarEndKeepsANeighborWhoseReloadsAnnouncementIsLost(t *testing.T) {
	for _, tc := range raises {
		t.Run(tc.from.String()+" to "+tc.to.String(), func(t *testing.T) {
			c := newHeldPeer(t, "c", nil)
			speaker, link, pass, last := increasing(t, tc.from, 0, c)
			change := beforeItsNext(last, tc.from)
			link.far.moveTo(change)
			reloadAt(speaker, raised(tc.to), change)
			link.drop(t)
			end := change.Add(2 * tc.to)
			atDeadlines(t, speaker, change, end, pass)
			heldAfter(t, link.far, end, tc.to)
		})
	}
}

// a far end hears a Hello inside the hold it keeps by the last one naming the shorter interval though the session refuses the reload's and every one after it until half that interval before the hold ends, since each refused one is tried again a quarter of the shorter interval later, see sendRetriesPerHello
func TestFarEndKeepsANeighborWhoseSessionRefusesTheReloadsAnnouncement(t *testing.T) {
	for _, tc := range raises {
		t.Run(tc.from.String()+" to "+tc.to.String(), func(t *testing.T) {
			var refusing atomic.Bool
			c := refusablePeer(t, "c", &refusing)
			speaker, link, pass, last := increasing(t, tc.from, 0, c)
			change := beforeItsNext(last, tc.from)
			refusing.Store(true)
			link.far.moveTo(change)
			reloadAt(speaker, raised(tc.to), change)
			// nothing the session refuses reaches the far end
			refused := func(at time.Time) {
				link.far.moveTo(at)
				passAt(speaker, at)
			}
			now := atDeadlines(t, speaker, change, last.Add(deadTimeout(tc.from)-tc.from/2), refused)
			refusing.Store(false)
			end := change.Add(2 * tc.to)
			atDeadlines(t, speaker, now, end, pass)
			heldAfter(t, link.far, end, tc.to)
		})
	}
}

// growth is a change that raises the interval of c's Hellos from short to long, on a speaker made with the speaker's interval and one of c's own
type growth struct {
	name         string
	speaker, own time.Duration
	change       func(*Speaker, time.Time)
}

// growths is each way the interval of c's Hellos grows from short to long: a reload that raises the speaker's, c given the speaker's longer one back, and c given a longer one of its own
func growths(short, long time.Duration) []growth {
	return []growth{
		{"reload", short, 0, func(s *Speaker, at time.Time) { reloadAt(s, raised(long), at) }},
		{"speaker's again", long, short, func(s *Speaker, at time.Time) { setAt(s, "c", 0, at) }},
		{"longer of its own", long, short, func(s *Speaker, at time.Time) { setAt(s, "c", long, at) }},
	}
}

// a pass sends its Hellos once it has built everything it owes, so on a busy host one leaves long after the time the pass ran at, and a far end holds it from then
// one that loses the announcement of a longer interval still hears a Hello inside the hold it keeps by the last one naming the shorter, whether the change comes once that one has left or while it waits behind the pass
func TestFarEndKeepsANeighborWhoseLastShorterHelloLeftLate(t *testing.T) {
	const short, long = 100 * time.Millisecond, time.Minute
	// how long after its pass the last Hello naming the shorter interval leaves, and the one before it, which leaves late too or the far end would not hold this node until then
	const left, leftBefore = 260 * time.Millisecond, 50 * time.Millisecond
	for _, when := range []struct {
		name  string
		after time.Duration
	}{{"left", left + 10*time.Millisecond}, {"waiting", left - time.Millisecond}} {
		for _, grows := range growths(short, long) {
			t.Run(grows.name+" "+when.name, func(t *testing.T) {
				c := newHeldPeer(t, "c", nil)
				speaker, link, pass, last := increasing(t, grows.speaker, grows.own, c)
				// runs the pass at at, and returns what has the one Hello it built leave
				built := func(at time.Time) (leaves func(time.Duration)) {
					passAt(speaker, at)
					sent := c.sent(t)
					if len(sent) != link.taken+1 {
						t.Fatalf("the pass built %d Hellos, want one", len(sent)-link.taken)
					}
					return func(after time.Duration) {
						link.far.moveTo(at.Add(after))
						link.far.receive(t, sent[link.taken])
						link.taken++
					}
				}
				before := last.Add(sendPeriod(short))
				built(before)(leftBefore)
				late := before.Add(sendPeriod(short))
				leaves := built(late)
				if when.after > left {
					leaves(left)
				}
				change := late.Add(when.after)
				link.far.moveTo(change)
				grows.change(speaker, change)
				if when.after < left {
					leaves(left)
				}
				link.drop(t)
				end := change.Add(2 * long)
				atDeadlines(t, speaker, change, end, pass)
				heldAfter(t, link.far, end, long)
			})
		}
	}
}

// a change reads its time with the speaker's lock held, so after any pass it waited for: the hold by the shorter interval is reckoned from that time, and one read before the wait would be ahead of the Hello that pass sent
func TestIntervalChangeIsTimedAfterThePassItWaitedFor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Speaker, *PeerHandle) error
	}{
		{"reload", func(s *Speaker, _ *PeerHandle) error { s.SetConfig(raised(time.Minute)); return nil }},
		{"own interval", func(_ *Speaker, h *PeerHandle) error { return h.SetHelloInterval(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			speaker, _, _, handle := twoNeighbors(t, time.Second)
			boot := neighborHoldNow
			t.Cleanup(func() { neighborHoldNow = boot })
			reads, unlocked := 0, 0
			neighborHoldNow = func() time.Duration {
				reads++
				if speaker.mu.TryLock() {
					speaker.mu.Unlock()
					unlocked++
				}
				return boot()
			}
			if err := tc.change(speaker, handle); err != nil {
				t.Fatal(err)
			}
			if reads == 0 {
				t.Fatal("the change read no clock, so this proves nothing")
			}
			if unlocked != 0 {
				t.Errorf("%d of the change's %d clock readings came without the speaker's lock, want none", unlocked, reads)
			}
		})
	}
}

// what a refused Hello changes of the shorter schedule is given back only while the far end may still hold this node by the shorter interval, so a session that goes on refusing is tried again a quarter of the longer one later once that hold has run out, whether it took the announcement or refused that too
func TestRefusingSessionIsTriedOnTheLongerIntervalOnceTheHoldRunsOut(t *testing.T) {
	const short, long = time.Second, time.Minute
	for _, grows := range growths(short, long) {
		for _, announced := range []bool{true, false} {
			t.Run(grows.name+map[bool]string{true: " announced", false: " refused"}[announced], func(t *testing.T) {
				var refusing atomic.Bool
				c := refusablePeer(t, "c", &refusing)
				speaker, link, pass, last := increasing(t, grows.speaker, grows.own, c)
				change := last.Add(sendPeriod(short) / 2)
				refusing.Store(!announced)
				link.far.moveTo(change)
				if !announced {
					// a growth refused just before names nothing to the far end, so the hold stays that of the shorter interval
					if grows.own != 0 {
						setAt(speaker, "c", long/2, change)
					} else {
						reloadAt(speaker, raised(long/2), change)
					}
				}
				grows.change(speaker, change)
				refusing.Store(true)
				// the retry that finds the hold run out comes within a quarter of the shorter interval of its end, and the next well past this
				now := atDeadlines(t, speaker, change, change.Add(deadTimeout(short)+short), func(at time.Time) {
					link.far.moveTo(at)
					passAt(speaker, at)
				})
				speaker.mu.Lock()
				retry, sent := speaker.retryAt, speaker.neighbors["c"].sentHello
				speaker.mu.Unlock()
				if sent {
					t.Fatal("the session took a Hello, so this proves nothing")
				}
				// the clock the retry is set from reads a moment off the time the test moved to
				if wait, want := retry.Sub(now), long/sendRetriesPerHello; (wait - want).Abs() > short {
					t.Errorf("%s after the change the refused Hello is tried again %s later, want %s", now.Sub(change), wait, want)
				}
				refusing.Store(false)
				link.far.heard = false // it timed this node out long ago, as any session that refuses this long has it do
				pass(retry)
				speaker.mu.Lock()
				next := speaker.deadlineLocked()
				speaker.mu.Unlock()
				if gap := next.Sub(retry); gap <= short {
					t.Errorf("the Hello after the first that got through goes %s later, on the shorter schedule", gap)
				}
			})
		}
	}
}
