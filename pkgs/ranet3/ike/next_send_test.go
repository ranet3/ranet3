// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// NextScheduledSend reports the next send of a liveness check while it has gone out fewer than maxRetransmits times, and nothing once its fifth send went, in its final wait, or with no request outstanding
func TestNextScheduledSendReportsARequestWithSendsLeft(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := probedSession(t)
		s.retransmitAfter = requestTimeout
		start := time.Now()
		ended := runSession(t, s)
		// asked while Run waits, the session wakes it and has its answer at once
		synctest.Wait()
		if at, ok := s.NextScheduledSend(time.Now().Add(time.Minute)); ok {
			t.Errorf("with no request outstanding the session reports a send at %s", at)
		}
		if time.Since(start) != 0 {
			t.Errorf("the answer took %s, want none", time.Since(start))
		}
		s.Probe()
		readRequest(t, s, peer)
		first := time.Now()
		schedule := checkSends(requestTimeout, maxRetransmits)
		// each ask comes as soon as the peer read a send, and Run answers it once it waits for the next
		for send := 1; send < maxRetransmits; send++ {
			if at, ok := s.NextScheduledSend(time.Now().Add(time.Minute)); !ok || at.Sub(first) != schedule[send] {
				t.Errorf("after %d sends the session reports the next at %s, %v, want %s", send, at.Sub(first), ok, schedule[send])
			}
			time.Sleep(time.Until(first.Add(schedule[send])))
			readRequest(t, s, peer)
		}
		if at, ok := s.NextScheduledSend(time.Now().Add(time.Minute)); ok {
			t.Errorf("in the final wait after %d sends the session reports a send at %s", maxRetransmits, at.Sub(first))
		}
		<-ended
	})(t)
}

// a request the peer's ESP keeps going past its fifth send reports no next send, its 5 sends unanswered
func TestNextScheduledSendReportsNothingPastABusyRequestsFifthSend(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, run := silentPeerSession(t, nil)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		sends := countUnansweredChildRekey(t, s, peer, run, ticker.C, s.NoteTraffic, func(sends int) {
			at, ok := s.NextScheduledSend(time.Now().Add(time.Minute))
			if want := sends < maxRetransmits; ok != want {
				t.Errorf("after %d sends of a busy request the session reports a next send %v at %s, want %v", sends, ok, at, want)
			}
		})
		if sends != maxRetransmitsWhileBusy {
			t.Errorf("the busy request went out %d times, want %d", sends, maxRetransmitsWhileBusy)
		}
	})(t)
}

// asked between a send and Run's next pass, the session reports the send after it, so a close waits for that send and not the one just made
func TestNextScheduledSendAskedJustAfterASendReportsTheNextOne(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := probedSession(t)
		s.retransmitAfter = requestTimeout
		// Run reads its clock at the top of each pass, so once armed it holds the pass after the next send there
		var armed atomic.Bool
		held, release := make(chan struct{}), make(chan struct{})
		s.clock = func() time.Time {
			if armed.CompareAndSwap(true, false) {
				held <- struct{}{}
				<-release
			}
			return time.Now()
		}
		ended := runSession(t, s)
		s.Probe()
		readRequest(t, s, peer)
		first := time.Now()
		schedule := checkSends(requestTimeout, maxRetransmits)
		synctest.Wait()
		armed.Store(true)
		time.Sleep(time.Until(first.Add(schedule[1])))
		<-held
		readRequest(t, s, peer)
		type answer struct {
			at time.Time
			ok bool
		}
		asked := make(chan answer, 1)
		go func() {
			at, ok := s.NextScheduledSend(time.Now().Add(time.Minute))
			asked <- answer{at, ok}
		}()
		synctest.Wait()
		release <- struct{}{}
		got := <-asked
		if !got.ok || got.at.Sub(first) != schedule[2] {
			t.Errorf("asked after the second send at %s, the session reports the next at %s, %v, want %s, so a close would wait to %s and not %s",
				schedule[1], got.at.Sub(first), got.ok, schedule[2], got.at.Sub(first)+time.Second, schedule[2]+time.Second)
		}
		<-ended
	})(t)
}

// a session whose Run never ran or has ended reports no next send, at once, and so does an ask Run's end leaves unanswered
func TestNextScheduledSendReportsNoneWithoutRun(t *testing.T) {
	ask := func(t *testing.T, s *Session) {
		t.Helper()
		start := time.Now()
		if at, ok := s.NextScheduledSend(start.Add(time.Minute)); ok || time.Since(start) != 0 {
			t.Errorf("the session reports a next send %v at %s after %s, want none at once", ok, at, time.Since(start))
		}
	}
	t.Run("never ran", bubble.Run(func(t *testing.T) {
		s, _, _ := probedSession(t)
		ask(t, s)
	}))
	t.Run("ended", bubble.Run(func(t *testing.T) {
		s, _, _ := probedSession(t)
		ended := runSession(t, s)
		synctest.Wait()
		s.Mux().Close()
		<-ended
		ask(t, s)
	}))
	t.Run("not answered by its bound", bubble.Run(func(t *testing.T) {
		s, _, _ := probedSession(t)
		s.serving.Store(true)
		start := time.Now()
		type answer struct {
			at    time.Time
			ok    bool
			after time.Duration
		}
		asked := make(chan answer, 1)
		go func() {
			at, ok := s.NextScheduledSend(start.Add(5 * time.Second))
			asked <- answer{at, ok, time.Since(start)}
		}()
		// an ask no bound ends waits on until Run's end answers it, a minute on
		time.Sleep(time.Minute)
		s.endNextSends()
		if got := <-asked; got.ok || got.after != 5*time.Second {
			t.Errorf("unanswered, the session reports a next send %v at %s after %s, want none at its bound of 5s", got.ok, got.at, got.after)
		}
	}))
	t.Run("asked as it ends", bubble.Run(func(t *testing.T) {
		s, _, _ := probedSession(t)
		// as Run does from its start, the session answers asks while serving
		s.serving.Store(true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ask(t, s)
		}()
		synctest.Wait()
		s.endNextSends()
		<-done
	}))
}

// a Delete of the IKE SA a rekey replaced reports its end, the deadline after its last send, before its second send and after it
// a peer that took it answers no resend, so its sends show nothing of the peer, and only its end frees the window for the session's own Delete
// so a close behind it waits for that end and deleteAnswerMargin more, in which its own Delete goes
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
func TestNextScheduledSendReportsTheEndOfADeleteOfAReplacedIKESA(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		u := newUnansweredReplacedDelete(t, func(*Session) {})
		<-u.deleting
		first := time.Now()
		end := first.Add(teardownBudget(u.s))
		for _, asked := range []time.Duration{u.s.retransmitAfter / 2, u.s.retransmitAfter + time.Second} {
			time.Sleep(time.Until(first.Add(asked)))
			if at, ok := u.s.NextScheduledSend(time.Now().Add(time.Minute)); !ok || !at.Equal(end) {
				t.Errorf("asked %s into the Delete of the replaced IKE SA, the session reports %s, %v, want its end at %s", asked, at.Sub(first), ok, end.Sub(first))
			}
		}
		if err := answeredWithin(t, u.rekeyDone, "the IKE SA rekey"); err != nil {
			t.Fatalf("the rekey failed: %v", err)
		}
		stillRunning(t, u.run)
	})(t)
}

// the session's own Delete, on its current IKE SA, reports its second send before it goes and none after it
// so a close whose Delete goes unanswered, its second send still to come at the grace's end, waits to that send and deleteAnswerMargin more
func TestNextScheduledSendReportsTheSecondSendOfTheSessionsOwnDelete(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, run := silentPeerSession(t, nil)
		deleted := make(chan error, 1)
		go func() { deleted <- s.DeleteIKE() }()
		<-peer.Mux().IKE()
		first := time.Now()
		time.Sleep(s.retransmitAfter / 2)
		if at, ok := s.NextScheduledSend(time.Now().Add(time.Minute)); !ok || at.Sub(first) != s.retransmitAfter {
			t.Errorf("before its second send the Delete reports %s, %v, want its second send at %s", at.Sub(first), ok, s.retransmitAfter)
		}
		<-peer.Mux().IKE()
		time.Sleep(time.Second)
		if at, ok := s.NextScheduledSend(time.Now().Add(time.Minute)); ok {
			t.Errorf("after its second send the Delete reports a send at %s, want none", at.Sub(first))
		}
		if err := <-deleted; err == nil {
			t.Error("the Delete no peer answered returned no error")
		}
		<-run
	})(t)
}
