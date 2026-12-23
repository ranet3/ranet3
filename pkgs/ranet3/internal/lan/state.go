// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import (
	"math/rand/v2"
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

// Link is owned by one caller at a time. Its maps and schedule are not synchronized.
// Link keeps one link's schedule and the soft state learned on it.
type Link struct {
	next        time.Time
	burst       int
	silence     int
	peers       map[identity.Identity]Peer
	answers     map[netip.Addr][answerLimit]time.Time
	lastCleanup time.Time
	arrivals    bucket
}

type Peer struct {
	Address netip.Addr
	Port    uint16
	Last    time.Time
}

// Start resets the link on a start or a path-changing network change.
func (l *Link) Start(now time.Time, random *rand.Rand) {
	*l = Link{burst: burstCount, peers: make(map[identity.Identity]Peer), answers: make(map[netip.Addr][answerLimit]time.Time)}
	l.next = now.Add(burstMin + time.Duration(random.Int64N(int64(burstMax-burstMin)+1)))
}

// Arrived charges one datagram that came in on the link and reports whether the link takes it in, at most ArrivalRate a second
func (l *Link) Arrived(now time.Time) bool {
	if !l.arrivals.available(now, ArrivalRate) {
		return false
	}
	l.arrivals.balance--
	return true
}

func (l *Link) Next() time.Time { return l.next }

// Sparse reports whether the link heard nothing through silentIntervals ordinary intervals in a row
func (l *Link) Sparse() bool { return l.silence >= silentIntervals }

func (l *Link) draw(now time.Time, random *rand.Rand) {
	low, high := ordinaryMin, ordinaryMax
	if l.Sparse() {
		low, high = sparseMin, sparseMax
	}
	l.next = now.Add(low + time.Duration(random.Int64N(int64(high-low)+1)))
}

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
			l.next = now.Add(burstFirstGap)
		case 1:
			l.next = now.Add(burstSecondGap)
		default:
			l.draw(now, random)
		}
		return true
	}
	if !l.Sparse() {
		l.silence++
	}
	l.draw(now, random)
	return true
}

// Heard records a verified message, which puts a sparse link back on its ordinary schedule.
func (l *Link) Heard(now time.Time, id identity.Identity, m Message, random *rand.Rand) {
	sparse := l.Sparse()
	l.silence = 0
	if sparse {
		l.draw(now, random)
	}
	if l.peers == nil {
		l.peers = make(map[identity.Identity]Peer)
	}
	l.peers[id] = Peer{Address: m.Source, Port: m.Port, Last: now}
}

// Expire removes expired soft state when the next clock-driven action occurs.
func (l *Link) Expire(now time.Time) {
	if !l.lastCleanup.IsZero() && now.Sub(l.lastCleanup) < softCleanup {
		return
	}
	for id, entry := range l.peers {
		if now.Sub(entry.Last) > EntryLife {
			delete(l.peers, id)
		}
	}
	for addr, times := range l.answers {
		fresh := false
		for _, at := range times {
			if !at.IsZero() && now.Sub(at) < answerWindow {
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

// Entries returns a separate map of entries alive at now without changing the schedule.
func (l *Link) Entries(now time.Time) map[identity.Identity]Peer {
	live := make(map[identity.Identity]Peer)
	for id, entry := range l.peers {
		if now.Sub(entry.Last) <= EntryLife {
			live[id] = entry
		}
	}
	return live
}

// Drop removes an entry whose record no longer admits discovery or holds another key.
func (l *Link) Drop(id identity.Identity) {
	delete(l.peers, id)
}

// AnswerAllowed limits answers per link and querier even when the link is sparse.
func (l *Link) AnswerAllowed(now time.Time, querier netip.Addr) bool {
	if l.answers == nil {
		l.answers = make(map[netip.Addr][answerLimit]time.Time)
	}
	l.Expire(now)
	times := l.answers[querier]
	oldest := 0
	for i := 1; i < len(times); i++ {
		if times[i].Before(times[oldest]) {
			oldest = i
		}
	}
	if !times[oldest].IsZero() && now.Sub(times[oldest]) < answerWindow {
		return false
	}
	times[oldest] = now
	l.answers[querier] = times
	return true
}
