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
		if at, ok := s.NextScheduledSend(start.Add(5 * time.Second)); ok || time.Since(start) != 5*time.Second {
			t.Errorf("unanswered, the session reports a next send %v at %s after %s, want none at its bound of 5s", ok, at, time.Since(start))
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
