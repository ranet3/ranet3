// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import (
	"math/rand/v2"
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

// Link keeps one link's schedule and the soft state learned on it.
type Link struct {
	next        time.Time
	burst       int
	silence     int
	isolation   bool
	quiet       bool
	sparseStep  int
	failures    int
	session     bool
	peers       map[identity.Identity]Peer
	backoffs    map[identity.Identity]backoff
	answers     map[netip.Addr][3]time.Time
	lastCleanup time.Time
}

type Peer struct {
	Address netip.Addr
	Port    uint16
	Last    time.Time
}

type backoff struct {
	failures int
	until    time.Time
	last     time.Time
}

// Start resets the link on a start or a path-changing network change.
func (l *Link) Start(now time.Time, random *rand.Rand) {
	*l = Link{burst: 3, peers: make(map[identity.Identity]Peer), backoffs: make(map[identity.Identity]backoff), answers: make(map[netip.Addr][3]time.Time)}
	l.next = now.Add(burstMin + time.Duration(random.Int64N(int64(burstMax-burstMin)+1)))
}

func (l *Link) Next() time.Time { return l.next }
func (l *Link) Sparse() bool    { return l.isolation || l.quiet }

// Send reports a due query and draws the next interval. The caller supplies
// the clock and random source, never a timer or a socket.
func (l *Link) Send(now time.Time, random *rand.Rand) bool {
	if l.next.IsZero() || now.Before(l.next) {
		return false
	}
	l.Expire(now)
	if l.burst != 0 {
		l.burst--
		switch l.burst {
		case 2:
			l.next = l.next.Add(time.Second)
		case 1:
			l.next = l.next.Add(2 * time.Second)
		default:
			l.next = now.Add(ordinaryMin + time.Duration(random.Int64N(int64(ordinaryMax-ordinaryMin)+1)))
		}
		return true
	}
	if !l.Sparse() {
		l.silence++
		if l.silence >= 6 {
			l.quiet = true
		}
	}
	if l.Sparse() {
		base := time.Duration(600<<min(l.sparseStep, 2)) * time.Second
		base = min(base, SparseCap)
		if !l.isolation {
			base = min(base, QuietLinkCap)
		}
		l.sparseStep++
		l.next = now.Add(base*8/10 + time.Duration(random.Int64N(int64(base*4/10)+1)))
	} else {
		l.next = now.Add(ordinaryMin + time.Duration(random.Int64N(int64(ordinaryMax-ordinaryMin)+1)))
	}
	return true
}

// Heard records a verified message. An isolated link remains sparse until a
// session succeeds or the path changes.
func (l *Link) Heard(now time.Time, id identity.Identity, m Message, random *rand.Rand) {
	l.silence = 0
	if l.quiet {
		l.quiet = false
		if !l.isolation {
			l.sparseStep = 0
			l.next = now.Add(ordinaryMin + time.Duration(random.Int64N(int64(ordinaryMax-ordinaryMin)+1)))
		}
	}
	if l.peers == nil {
		l.peers = make(map[identity.Identity]Peer)
	}
	l.peers[id] = Peer{Address: m.Source, Port: m.Port, Last: now}
}

// Expire removes expired soft state when the next clock-driven action occurs.
func (l *Link) Expire(now time.Time) {
	if !l.lastCleanup.IsZero() && now.Sub(l.lastCleanup) < 10*time.Second {
		return
	}
	for id, entry := range l.peers {
		if now.Sub(entry.Last) > EntryLife {
			delete(l.peers, id)
		}
	}
	for id, b := range l.backoffs {
		if now.Sub(b.last) >= BackoffLife {
			delete(l.backoffs, id)
		}
	}
	for addr, times := range l.answers {
		fresh := false
		for _, at := range times {
			if !at.IsZero() && now.Sub(at) < 10*time.Second {
				fresh = true
			}
		}
		if !fresh {
			delete(l.answers, addr)
		}
	}
	l.lastCleanup = now
}

func (l *Link) Peer(now time.Time, id identity.Identity) (Peer, bool) {
	entry, ok := l.peers[id]
	if ok && now.Sub(entry.Last) <= EntryLife {
		return entry, true
	}
	delete(l.peers, id)
	return Peer{}, false
}

func (l *Link) DialEnded(id identity.Identity) { delete(l.peers, id) }

func (l *Link) CanDial(now time.Time, id identity.Identity) bool {
	b, ok := l.backoffs[id]
	if !ok {
		return true
	}
	if now.Sub(b.last) >= BackoffLife {
		delete(l.backoffs, id)
		return true
	}
	return !now.Before(b.until)
}

// FailedDial starts the hold-off at the end of a failed dial, not its start.
func (l *Link) FailedDial(now time.Time, id identity.Identity, random *rand.Rand) time.Time {
	if l.backoffs == nil {
		l.backoffs = make(map[identity.Identity]backoff)
	}
	l.CanDial(now, id)
	b := l.backoffs[id]
	b.failures++
	pause := time.Duration(62<<min(b.failures-1, 5)) * time.Second
	b.until = now.Add(min(pause, HoldoffCap))
	b.last = now
	l.backoffs[id] = b
	delete(l.peers, id)
	l.failures++
	if !l.session && l.failures >= 3 && !l.isolation {
		l.isolation = true
		l.sparseStep = 1
		base := 600 * time.Second
		l.next = now.Add(base*8/10 + time.Duration(random.Int64N(int64(base*4/10)+1)))
	}
	return b.until
}

func (l *Link) Session(now time.Time, id identity.Identity, random *rand.Rand) {
	delete(l.backoffs, id)
	l.session = true
	l.failures = 0
	l.silence = 0
	if l.Sparse() {
		l.isolation, l.quiet = false, false
		l.sparseStep = 0
		l.next = now.Add(ordinaryMin + time.Duration(random.Int64N(int64(ordinaryMax-ordinaryMin)+1)))
	}
}

// AnswerAllowed limits answers per link and querier even when the link is sparse.
func (l *Link) AnswerAllowed(now time.Time, querier netip.Addr) bool {
	if l.answers == nil {
		l.answers = make(map[netip.Addr][3]time.Time)
	}
	l.Expire(now)
	times := l.answers[querier]
	oldest := 0
	for i := 1; i < len(times); i++ {
		if times[i].Before(times[oldest]) {
			oldest = i
		}
	}
	if !times[oldest].IsZero() && now.Sub(times[oldest]) < 10*time.Second {
		return false
	}
	times[oldest] = now
	l.answers[querier] = times
	return true
}
