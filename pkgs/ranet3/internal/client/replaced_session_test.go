// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// refuseAll is a trust that admits no node
var refuseAll = trustFunc(func(identity.Identity) (ed25519.PublicKey, error) { return nil, errors.New("no such node") })

// a session being replaced is judged by a reload's sweep as a live one is, and a refused one ends at once rather than at its close's grace
// one the trust still admits keeps its grace, and a stop or down returns only once its close has
// the replaced session's peer leaves its liveness check unanswered, so its close takes the whole grace
func TestSessionBeingReplacedIsJudgedAndWaitedFor(t *testing.T) {
	const path = "example/quiet:0@0"
	for _, test := range []struct {
		name string
		act  func(set *sessionSet)
		took time.Duration
		// ended is whether the replaced session has ended as act returns, and refused whether its revocation is recorded beside the newer session's
		ended, refused bool
	}{
		{"a sweep that refuses it", func(set *sessionSet) {
			set.publishAndRevoke(nil, func() { set.trust = refuseAll })
		}, 0, true, true},
		{"a sweep that admits it", func(set *sessionSet) { set.revoke() }, 0, false, false},
		{"a stop or down", func(set *sessionSet) { set.closeAll() }, deleteGrace / 2, true, false},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			set, replaced, newer := closingClient(t).sessions, quietSession(t), &ike.Session{}
			// the newer session has no transport, so its own close is nothing
			sparing := func(end func(*ike.Session)) func(*ike.Session) {
				return func(sess *ike.Session) {
					if sess != newer {
						end(sess)
					}
				}
			}
			set.close, set.leave = sparing(set.close), sparing(set.leave)
			set.endpoint = func(*ike.Session) string { return "198.51.100.7:4500" }
			if _, adopted := set.adoptPreferred(t, path, replaced, true, nil); !adopted {
				t.Fatal("the quiet session was not adopted")
			}
			replaced.Probe()
			time.Sleep(secondSend + sinceSend)
			var adopting sync.WaitGroup
			defer adopting.Wait()
			adopting.Go(func() {
				if _, adopted := set.adoptPreferred(t, path, newer, true, nil); !adopted {
					t.Error("the newer session did not replace the quiet one")
				}
			})
			time.Sleep(deleteGrace / 2)
			if replaced.Mux().IsClosed() {
				t.Fatal("the close of the replaced session ended inside its grace, so this proves nothing")
			}

			start := time.Now()
			test.act(set)
			if took := time.Since(start); took != test.took {
				t.Errorf("it took %s, want %s", took, test.took)
			}
			if ended := replaced.Mux().IsClosed(); ended != test.ended {
				t.Errorf("the replaced session has ended %v as it returns, want %v", ended, test.ended)
			}
			want := 0
			if test.refused {
				want = 2
			}
			if got := recorded(set.events, "ike.session.revoked"); len(got) != want {
				t.Errorf("it recorded the revocations %v, want %d", got, want)
			}
		}))
	}
}

// a sweep that refuses a session that left the live ones before it, whichever way, returns only once its close has returned and its receive has handed off its last delivery
// it does so where it begins once the close has returned as well, and in whichever order the two end, as either alone would hide that nothing waits for the other
// and the set holds the session no longer than serveSession runs it
func TestSweepWaitsForASessionThatLeftBeforeIt(t *testing.T) {
	const path = "example/adopted:0@0"
	for _, test := range []struct {
		name  string
		leave func(set *sessionSet, sess *ike.Session)
	}{
		{"a newer session", func(set *sessionSet, _ *ike.Session) { set.adoptPreferred(t, path, &ike.Session{}, true, nil) }},
		{"a newer session with the peer's INITIAL_CONTACT", func(set *sessionSet, _ *ike.Session) {
			set.drop = set.close
			set.adoptFor(path, &ike.Session{}, false, false, time.Now().Add(time.Minute), identity.Identity{}, adoptedPeer, testVerifier(adoptedKey), testDriver(t, path), nil, nil, nil)
		}},
		{"a redial", func(set *sessionSet, _ *ike.Session) { set.closeMatching("", true) }},
		{"a dropped dialer", func(set *sessionSet, sess *ike.Session) { set.closeHeld(path, sess) }},
	} {
		waits := func(t *testing.T, afterClose, receiveFirst bool) {
			set, _ := revokingSet()
			set.trust = adoptedTrust{refuseAll}
			left := &ike.Session{}
			entered, release, receiveDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
			set.close = func(sess *ike.Session) {
				if sess == left {
					close(entered)
					<-release
				}
			}
			unwind, adopted := set.adoptFor(path, left, true, false, time.Time{}, identity.Identity{}, adoptedPeer, testVerifier(adoptedKey), testDriver(t, path), nil, receiveDone, nil)
			if !adopted {
				t.Fatal("the session was not adopted")
			}
			var running sync.WaitGroup
			defer running.Wait()
			received, closed := sync.OnceFunc(func() { close(receiveDone) }), sync.OnceFunc(func() { close(release) })
			defer received()
			defer closed()
			gone := make(chan struct{})
			running.Go(func() {
				defer close(gone)
				test.leave(set, left)
			})
			select {
			case <-entered:
			case <-time.After(convergeBudget):
				t.Fatal("the session's close never began")
			}
			if afterClose {
				closed()
				<-gone
			}

			answered := make(chan struct{})
			running.Go(func() {
				defer close(answered)
				set.publishAndRevoke(nil, func() { set.trust = refuseAll })
			})
			ends := []struct {
				name string
				end  func()
			}{{"close", closed}, {"receive", received}}
			if receiveFirst {
				slices.Reverse(ends)
			}
			for _, still := range ends {
				settle(t)
				select {
				case <-answered:
					t.Fatalf("the sweep returned with the session's %s still to end", still.name)
				default:
				}
				still.end()
			}
			select {
			case <-answered:
			case <-time.After(convergeBudget):
				t.Fatal("the sweep did not return once the session had ended")
			}
			unwind()
			set.mu.Lock()
			defer set.mu.Unlock()
			for live := range set.closing {
				if live.session == left {
					t.Error("the set still holds the session once it has unwound")
				}
			}
		}
		t.Run(test.name, func(t *testing.T) { waits(t, false, false) })
		t.Run(test.name+" whose receive ends first", func(t *testing.T) { waits(t, false, true) })
		t.Run(test.name+" before the sweep", func(t *testing.T) { waits(t, true, false) })
	}
}

// a sweep has the peer of each session it refuses off the mesh as it returns, ahead of the closes it hands back
// that holds for a live session and for one whose close a redial began before and has not ended
func TestSweepTakesAClosingSessionsPeerOffTheMesh(t *testing.T) {
	set, _ := revokingSet()
	set.trust = adoptedTrust{refuseAll}
	closing, live := &ike.Session{}, &ike.Session{}
	entered, release := make(chan struct{}), make(chan struct{})
	set.close = func(sess *ike.Session) {
		if sess == closing {
			close(entered)
			<-release
		}
	}
	var closingLeft, liveLeft atomic.Bool
	if _, adopted := set.adoptPreferred(t, "example/adopted:0@0", closing, true, func() func() { return func() { closingLeft.Store(true) } }); !adopted {
		t.Fatal("the session a redial closes was not adopted")
	}
	if _, adopted := set.adoptPreferred(t, "example/adopted:1@0", live, true, func() func() { return func() { liveLeft.Store(true) } }); !adopted {
		t.Fatal("the session that stays live was not adopted")
	}
	var redial sync.WaitGroup
	redial.Go(func() { set.closeMatching("example/adopted:0", false) })
	<-entered
	before := [2]bool{closingLeft.Load(), liveLeft.Load()}
	closes := set.sweep(nil, func() { set.trust = refuseAll })
	after := [2]bool{closingLeft.Load(), liveLeft.Load()}
	close(release)
	closes()
	redial.Wait()
	if before != [2]bool{} || after != [2]bool{true, true} {
		t.Errorf("the peers of the closing and the live session had left the mesh %v before the sweep and %v behind it, want both to leave with the sweep", before, after)
	}
}

// a reload whose trust document leaves a peer out returns with every session of that peer ended, one whose close was still under way as it began included
// the old session is replaced twice before its close ends, as by the dials of both ends, so the session that holds the path as the reload begins is not the one whose adoption closes it
// the old session's close here runs until something else ends the session, so no dial of the test has to fit in a grace
func TestReloadEndsEverySessionBeingReplaced(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so the sessions this test dials are the ones that replace alpha's
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	relay := newLossRelay(t, alpha, bravo, 0)
	set := alpha.client.sessions
	var old atomic.Pointer[ike.Session]
	closeAt := set.close
	set.close = func(sess *ike.Session) {
		if sess == old.Load() {
			<-sess.Mux().Done()
		}
		closeAt(sess)
	}
	ctx, _ := run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	old.Store(set.snapshot()[0].session)
	// bravo's Delete of the session it replaces as well would end alpha's
	relay.mu.Lock()
	relay.armed, relay.mute = true, true
	relay.mu.Unlock()
	ended := []*ike.Session{old.Load()}
	for range 2 {
		sess, local, remote, key := dialOnce(t, ctx, alpha, set.contact)
		served := make(chan struct{})
		go func() {
			defer close(served)
			_ = alpha.client.serveSession(ctx, sess, sess.Child(), local, remote, key, true)
		}()
		t.Cleanup(func() {
			// the first of these waits in adopt for the old session's close
			_ = old.Load().Mux().Close()
			_ = sess.Mux().Close()
			<-served
		})
		waitFor(t, convergeBudget, "the new session to hold the path", func() bool {
			live := set.snapshot()
			return len(live) == 1 && live[0].session == sess
		})
		ended = append(ended, sess)
	}

	document := alpha.client.serving.Load().held.Verified.Payload.Document
	document.Nodes = slices.DeleteFunc(slices.Clone(document.Nodes), func(node trustdoc.Node) bool { return node.Name == "example/"+bravo.name })
	signedSuccessor(t, alpha.cfg.Auth.Trust, alpha.client.serving.Load().held, document)
	if old.Load().Mux().IsClosed() {
		t.Fatal("the old session ended before the reload, so this proves nothing")
	}
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a trust document without bravo was refused: %v", err)
	}
	for i, sess := range ended {
		if !sess.Mux().IsClosed() {
			t.Errorf("the reload returned with session %d of the %d to the peer still open", i+1, len(ended))
		}
	}
}
