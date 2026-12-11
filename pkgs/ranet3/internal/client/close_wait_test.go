// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// a close's Delete that waits behind a request with sends left goes once that request's next send is answered
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// so the close waits past deleteGrace for that send and deleteAnswerMargin more, at most deleteWaitCap, and not at all for a request whose fifth send went unanswered
func TestCloseWaitsForTheNextSendOfARequestWithSendsLeft(t *testing.T) {
	for _, test := range []struct {
		name string
		// next is the request's next send from the close's start, zero for none, and answered when the Delete returns, zero for never
		next, answered time.Duration
		took           time.Duration
	}{
		{"the answer frees the window and the Delete goes", 4 * time.Second, 4*time.Second + 100*time.Millisecond, 4*time.Second + 100*time.Millisecond},
		{"the answer does not come", 4 * time.Second, 0, 4*time.Second + deleteAnswerMargin},
		{"the cap reached", deleteGrace + 30*time.Second, 0, deleteGrace + deleteWaitCap},
		{"the final wait, closing at once", 0, 0, deleteGrace},
		{"the Delete answered within the grace", 4 * time.Second, time.Second, time.Second},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			// the bubble ends once every Delete it started returned
			var dels sync.WaitGroup
			defer dels.Wait()
			release := make(chan struct{})
			defer close(release)
			dels.Add(1)
			del := func() error {
				defer dels.Done()
				if test.answered == 0 {
					<-release
					return nil
				}
				time.Sleep(test.answered)
				return nil
			}
			next := func(time.Time) (time.Time, bool) { return start.Add(test.next), test.next != 0 }
			waitDelete(del, nil, next)
			if took := time.Since(start); took != test.took {
				t.Errorf("the close waited %s, want %s", took, test.took)
			}
		}))
	}
}

// a shutdown closes its sessions in parallel, so the longest wait for a Delete bounds it, deleteGrace and deleteWaitCap at most
func TestShutdownWaitsForTheLongestDeleteAlone(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		set := newSessionSet()
		start := time.Now()
		var dels sync.WaitGroup
		defer dels.Wait()
		release := make(chan struct{})
		defer close(release)
		// each session's request outstanding goes out again at these offsets from the close, zero for one in its final wait
		next := map[*ike.Session]time.Duration{}
		for i, at := range []time.Duration{deleteGrace + 30*time.Second, 5 * time.Second, 0} {
			sess := &ike.Session{}
			next[sess] = at
			set.live[string(rune('a'+i))] = &liveSession{session: sess}
		}
		set.close = func(sess *ike.Session) {
			dels.Add(1)
			waitDelete(func() error { defer dels.Done(); <-release; return nil }, nil, func(time.Time) (time.Time, bool) { return start.Add(next[sess]), next[sess] != 0 })
		}
		set.closeAll()
		if took := time.Since(start); took != deleteGrace+deleteWaitCap {
			t.Errorf("the shutdown took %s, want %s", took, deleteGrace+deleteWaitCap)
		}
	})(t)
}

// a session whose Run does not answer before the close's bound, the cap past the grace, leaves the close at that bound
func TestCloseEndsAtItsBoundWhereTheSessionDoesNotAnswer(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		start := time.Now()
		var dels sync.WaitGroup
		defer dels.Wait()
		release := make(chan struct{})
		defer close(release)
		dels.Add(1)
		waitDelete(func() error { defer dels.Done(); <-release; return nil }, nil, func(until time.Time) (time.Time, bool) {
			time.Sleep(time.Until(until))
			return time.Time{}, false
		})
		if took := time.Since(start); took != deleteGrace+deleteWaitCap {
			t.Errorf("the close waited %s, want %s", took, deleteGrace+deleteWaitCap)
		}
	})(t)
}
