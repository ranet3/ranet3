// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"encoding/hex"
	"log/slog"
	"time"
)

// Origin carries this node's own routes from one process to the next
// Limit is a seqno that no seqno the speaker has sent passes, in the order of RFC 8966 section 3.2.1
type Origin struct {
	RouterID [8]byte
	Limit    uint16
}

// why this node's own seqno rose, as babel.seqno.raised names it
const (
	raisedByRequest = "request"
	raisedByStart   = "start"
)

// owedRaise is a raise of this node's own seqno not yet made, none where cause is empty
// peer is the neighbor whose request it answers first, empty for a start
// asked holds the prefixes requests have named since it was owed, each marked for a triggered update once, and SetOriginated takes out those this node no longer originates
type owedRaise struct {
	cause, peer string
	attrs       []slog.Attr
	asked       map[routeKey]struct{}
}

// SetOrigin starts this node's own routes from what the process before it left, before Run sends anything
// a zero router id keeps the one New drew
// from holds a limit a crash would find, and a caller that cannot tell passes none, so the node takes a new router id
// persist saves a limit and returns once a crash would find it, and runs outside the speaker's lock, one call at a time
// the first save is made here, and once it returns the seqno starts one past from.Limit
// where it fails the seqno starts at from.Limit, which no seqno of the process before passes, and the raise stays owed until a save succeeds
// a router id no file holds starts one past from.Limit either way, since a restart that finds no limit for it draws another
// drawn says why the router id is a new one, empty where from carries the one the last process advertised
func (s *Speaker) SetOrigin(from Origin, persist func(Origin) error, drawn string) {
	first := from.Limit + 1 + seqnoLimitAhead
	s.mu.Lock()
	s.originSeqno, s.seqnoLimit, s.persist = from.Limit, from.Limit, persist
	s.saving = persist != nil
	if from.RouterID == ([8]byte{}) {
		// the one limit a restart can find for this router id
		s.seqnoLimit = first
	} else {
		s.routerID = from.RouterID
	}
	id := s.routerID
	s.mu.Unlock()

	var err error
	if persist != nil {
		err = persist(Origin{RouterID: id, Limit: first})
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.now()
	if persist != nil {
		s.saving, s.nextSave = false, now.Add(sendPeriod(s.update))
		s.limitSavedLocked(first, err)
	}
	attrs := []slog.Attr{slog.String("router_id", hex.EncodeToString(id[:]))}
	if drawn != "" {
		attrs = append(attrs, slog.String("drawn", drawn))
	}
	s.raiseOwed = owedRaise{cause: raisedByStart, attrs: attrs}
	s.raiseOwedLocked(now)
}

// Origin is this node's router id with the limit its seqno stays within until another is saved, and the seqno its routes carry now
func (s *Speaker) Origin() (Origin, uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Origin{RouterID: s.routerID, Limit: s.seqnoLimit}, s.originSeqno
}

// startRunLocked raises the seqno at every run but the speaker's first, which New or SetOrigin began
// a run after a down and an up then sends seqnos past every one the runs before it sent, once the limit allows the raise
func (s *Speaker) startRunLocked() {
	if s.ran {
		s.raiseOwed = owedRaise{cause: raisedByStart}
		s.raiseOwedLocked(s.clock.now())
	}
	s.ran = true
}

// startTimersLocked makes the speaker's Hello and update due at once, as Run
// does when it starts. Run makes its first pass once it takes the lock again,
// so a Hello can go between the two, and that pass, as late as the scheduler
// makes it, sends what is due.
func (s *Speaker) startTimersLocked() {
	s.nextHello, s.nextUpdate = s.clock.now(), s.clock.now()
}

// seqnoRequestedLocked records a request naming this node and reports whether it needs a newer local seqno.
// Requests inside the raise limit are discarded, as the protocol deviations page describes.
func (s *Speaker) seqnoRequestedLocked(n *neighborState, key routeKey, asked uint16, now time.Time) bool {
	seqno := s.originSeqno
	_, local := s.originate[key]
	requested := local && seqnoGT(asked, seqno)
	raise := requested && (s.lastRequestRaise.IsZero() || now.Sub(s.lastRequestRaise) >= s.update)
	s.events.Emit("babel.seqno.requested", n.peer.ID, slog.String("route", describeRoute(key)),
		slog.Int("asked", int(asked)), slog.Int("seqno", int(seqno)), slog.Bool("raised", raise))
	if raise {
		if s.raiseOwed.cause == "" {
			s.raiseOwed = owedRaise{cause: raisedByRequest, peer: n.peer.ID}
		}
		// a request repeated while the raise waits, for a save or for a neighbor's triggerPace, leaves no new work, so it wakes no pass over the whole table
		if _, again := s.raiseOwed.asked[key]; !again {
			if s.raiseOwed.asked == nil {
				s.raiseOwed.asked = make(map[routeKey]struct{})
			}
			s.raiseOwed.asked[key] = struct{}{}
			s.routes.dirty[key] = struct{}{}
		}
	}
	return requested
}

// raiseOwedLocked makes the one raise owed, to every request since the last or to a start, before a triggered update or a dump is built
// it moves the seqno every prefix this node originates carries on by one, and never past seqnoLimit, since a restart resumes one past the limit on disk and a seqno past that would come back older than one the mesh holds
// at the limit the raise stays owed and the routes go out at the seqno they have, until a save returns
// the update interval a request raise keeps the next one from starts once the raise is made
func (s *Speaker) raiseOwedLocked(now time.Time) {
	owed := s.raiseOwed
	if owed.cause == "" {
		return
	}
	if s.atLimitLocked() {
		s.saveLimitLocked(now)
		return
	}
	if owed.cause == raisedByRequest {
		s.lastRequestRaise = now
	}
	s.raiseOwed = owedRaise{}
	from := s.originSeqno
	s.originSeqno++
	attrs := append(owed.attrs, slog.String("cause", owed.cause), slog.Int("from", int(from)), slog.Int("to", int(s.originSeqno)))
	if s.persist != nil {
		attrs = append(attrs, slog.Int("limit", int(s.seqnoLimit)))
		if s.limitUnsaved || s.seqnoLimit-s.originSeqno < seqnoSaveAhead {
			s.saveLimitLocked(now)
		}
	}
	s.events.Emit("babel.seqno.raised", owed.peer, attrs...)
}

// atLimitLocked reports a seqno that has reached the limit in force, past which no raise is made before a save
func (s *Speaker) atLimitLocked() bool {
	return s.persist != nil && !seqnoGT(s.seqnoLimit, s.originSeqno)
}

// saveAwaitedLocked reports a raise that waits at the limit while no save runs
// the run loop then wakes at nextSave and tries the save, whatever neighbors send and whether or not an update is due
func (s *Speaker) saveAwaitedLocked() bool {
	return s.raiseOwed.cause != "" && !s.saving && s.atLimitLocked()
}

// saveLimitLocked saves a limit seqnoLimitAhead past the seqno in use on a goroutine of its own, so a slow disk holds neither s.mu nor the caller
// one save runs at a time, and the next starts no sooner than a periodic update after it did
func (s *Speaker) saveLimitLocked(now time.Time) {
	if s.saving || now.Before(s.nextSave) {
		return
	}
	s.saving, s.nextSave = true, now.Add(sendPeriod(s.update))
	persist, origin := s.persist, Origin{RouterID: s.routerID, Limit: s.originSeqno + seqnoLimitAhead}
	go func() {
		err := persist(origin)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.saving = false
		s.limitSavedLocked(origin.Limit, err)
		if s.raiseOwed.cause == "" {
			return
		}
		if err == nil {
			// the whole dump, since the requests the raise answers were for prefixes no longer marked
			s.updatePending = true
		}
		// after a save that failed, the pass sets the run loop's timer to nextSave, see saveAwaitedLocked
		s.wake()
	}()
}

// limitSavedLocked takes the outcome of a save of limit
// a failed one may still have reached the disk, so the limit in force stays the older one, which a restart then resumes at or past
func (s *Speaker) limitSavedLocked(limit uint16, err error) {
	s.limitUnsaved = err != nil
	if err == nil {
		s.seqnoLimit = limit
		return
	}
	s.log.say(slog.LevelWarn, "babel seqno limit not saved, so this node raises its seqno no further than the limit before it",
		"limit", limit, "seqno", s.originSeqno, "err", err)
	s.events.Emit("babel.state.unsaved", "", slog.Int("limit", int(limit)), slog.Int("seqno", int(s.originSeqno)),
		slog.String("err", err.Error()))
}
