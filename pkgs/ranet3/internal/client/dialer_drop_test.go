// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// droppingMesh runs alpha dialing bravo, which answers and never dials, until each end holds the one session
// and writes alpha's config without dial.to, so a reload from it stops the dialer while bravo stays in the trust document
func droppingMesh(t *testing.T, closeAt func(*ike.Session)) (alpha, bravo *loopbackNode) {
	t.Helper()
	alpha, bravo = newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	if closeAt != nil {
		alpha.client.sessions.close = closeAt
	}
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	next := *alpha.cfg
	next.Dial.To = nil
	writeConfig(t, alpha.configPath, &next)
	return alpha, bravo
}

// a reload whose config no longer dials bravo stops alpha's dialer, and the session it served closes with a Delete bravo hears
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// without it bravo holds the session until its own liveness check gives up, 72 to 82 seconds later
func TestReloadDroppingADialerDeletesItsSession(t *testing.T) {
	alpha, bravo := droppingMesh(t, nil)
	reloaded := make(chan error, 1)
	go func() { reloaded <- alpha.client.ReloadFrom(alpha.configPath) }()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatalf("the reload without dial.to was refused: %v", err)
		}
	case <-time.After(convergeBudget):
		t.Fatal("the reload did not return once the session of the dialer it stopped had closed")
	}
	if paths := dialerPaths(alpha.client); len(paths) != 0 {
		t.Fatalf("the reload left the dialers %v, so this proves nothing", paths)
	}
	waitFor(t, convergeBudget, "bravo to hear the Delete of alpha's session", recordedWith(bravo, "ike.session.ended", "the peer deleted the IKE SA"))
}

// a dialer dropped while its new session waits for the close of the one it replaced has the new session close beside that one, not behind it
func TestDroppedDialerClosesASessionStillReplacingAnother(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so the session this test dials is the one that replaces alpha's
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	// nor does alpha's own dialer dial again, which would replace the session under test
	alpha.client.dialRetry = longDialRetry
	set := alpha.client.sessions
	var old atomic.Pointer[ike.Session]
	entered, release := make(chan struct{}), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	closeAt := set.close
	set.close = func(sess *ike.Session) {
		if sess == old.Load() {
			close(entered)
			<-release
		}
		closeAt(sess)
	}
	relay := newLossRelay(t, alpha, bravo, 0)
	ctx, _ := run(t, alpha, bravo)
	t.Cleanup(letGo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(set.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	old.Store(set.snapshot()[0].session)
	// bravo's Delete of the session it replaces as well would end alpha's before the new one replaces it
	relay.mu.Lock()
	relay.armed, relay.mute = true, true
	relay.mu.Unlock()
	sess, local, remote, key := dialOnce(t, ctx, alpha, set.contact)
	dialer, drop := context.WithCancel(ctx)
	defer drop()
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = alpha.client.serveSession(dialer, sess, sess.Child(), local, remote, key, true)
	}()
	select {
	case <-entered:
	case <-time.After(convergeBudget):
		t.Fatal("the new session replaced nothing")
	}

	drop()
	waitFor(t, convergeBudget, "the new session to close while the close of the one it replaced runs", sess.Mux().IsClosed)
	waitFor(t, convergeBudget, "bravo to hear the new session's Delete", recordedWith(bravo, "ike.session.ended", "the peer deleted the IKE SA"))
	letGo()
	select {
	case <-served:
	case <-time.After(convergeBudget):
		t.Fatal("the new session did not end once both closes had")
	}
}

// a reload that stops a dialer and turns link.listen off closes the dialer's session beside the answered one, so it waits for the two no longer than for one
func TestReloadClosesDialedAndAnsweredSessionsSideBySide(t *testing.T) {
	a, hub, d := &listenNode{name: "a", listen: true}, &listenNode{name: "h", listen: true}, &listenNode{name: "d", listen: true}
	a.dials, hub.dials = []*listenNode{hub}, []*listenNode{d}
	listenMesh(t, a, hub, d)
	a.client.dialRetry, hub.client.dialRetry = longDialRetry, longDialRetry
	both := make(chan struct{})
	var closing atomic.Int32
	closeAt := hub.client.sessions.close
	hub.client.sessions.close = func(sess *ike.Session) {
		if closing.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(convergeBudget):
			t.Error("the close of one session ended before the other's began")
		}
		closeAt(sess)
	}
	runListen(t, a, hub, d)
	waitFor(t, convergeBudget, "hub's session with each peer", func() bool { return held(hub, a) != nil && held(hub, d) != nil })

	// a node that does not listen has to dial, and the dialer for a stands down behind the session a opened
	hub.dials = []*listenNode{a}
	if err := hub.client.ReloadFrom(writeListenPath(t, hub, false)); err != nil {
		t.Fatalf("dialing a in place of d with link.listen off was refused: %v", err)
	}
	if got := closing.Load(); got != 2 {
		t.Errorf("the reload closed %d sessions, want the dialed one and the answered one", got)
	}
}

func TestReloadTurningListenOffDeletesAnsweredSession(t *testing.T) {
	dialer, responder := newLoopbackMesh(t)
	outbound := *dialer.cfg
	outbound.Link.Listen = false
	setServingConfig(dialer.client, &outbound)
	closing, release := make(chan *ike.Session, 1), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(release) })
	responder.client.sessions.close = func(sess *ike.Session) {
		closing <- sess
		<-release
		closeSession(sess)
	}
	run(t, dialer, responder)
	t.Cleanup(letGo)
	waitFor(t, convergeBudget, "both ends to hold the answered session", func() bool {
		held := responder.client.Sessions()
		return len(held) == 1 && held[0].Role == "responder" && len(dialer.client.sessions.paths()) == 1
	})
	next := *responder.cfg
	next.Link.Listen = false
	writeConfig(t, responder.configPath, &next)
	reloaded := make(chan error, 1)
	go func() { reloaded <- responder.client.ReloadFrom(responder.configPath) }()
	var sess *ike.Session
	select {
	case sess = <-closing:
	case <-time.After(convergeBudget):
		t.Fatal("the reload closed no session")
	}
	// a receive loop that ended with the responder has closed the mux by then
	settle(t)
	if sess.Mux().IsClosed() {
		t.Error("the answered session closed before its Delete")
	}
	letGo()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(convergeBudget):
		t.Fatal("the reload did not return once the close had")
	}
	waitFor(t, convergeBudget, "the dialer to hear the responder's Delete", recordedWith(dialer, "ike.session.ended", "the peer deleted the IKE SA"))
}

// a reload that stops a dialer returns only once the close of its session has returned, so nothing of that close outlives the dialer
// the close here ends the session's mux first and then holds, as closeSession releases the ESP SPIs after the mux
func TestReloadDroppingADialerWaitsForItsSessionsClose(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var enter, free sync.Once
	defer free.Do(func() { close(release) })
	alpha, _ := droppingMesh(t, func(sess *ike.Session) {
		_ = sess.Mux().Close()
		enter.Do(func() { close(entered) })
		<-release
		closeSession(sess)
	})
	reloaded := make(chan error, 1)
	go func() { reloaded <- alpha.client.ReloadFrom(alpha.configPath) }()
	select {
	case <-entered:
	case <-time.After(convergeBudget):
		t.Fatal("the reload closed no session of the dialer it stopped")
	}
	settle(t)
	select {
	case err := <-reloaded:
		t.Fatalf("the reload returned while the close of its stopped dialer's session was still running: %v", err)
	default:
	}
	free.Do(func() { close(release) })
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(convergeBudget):
		t.Fatal("the reload did not return once the close had")
	}
}

// the drop of a dialer ends a session whose mux is open, and one that ended by itself just before keeps its own end
func TestDropReportsOnlyTheEndItGave(t *testing.T) {
	const path = "example/dropped:0@0"
	for _, ended := range []bool{false, true} {
		c, sess := closingClient(t), &ike.Session{}
		c.sessions.close = func(*ike.Session) {}
		c.sessions.ended = func(*ike.Session) bool { return ended }
		if _, adopted := c.sessions.adoptPreferred(t, path, sess, true, nil); !adopted {
			t.Fatal("the session was not adopted")
		}
		dialer, drop := context.WithCancel(c.ctx)
		drop()
		if got := c.tellDropped(dialer, path, sess); got == ended {
			t.Errorf("the drop of a session that had ended %t reported its end as its own %t", ended, got)
		}
	}
}

// the session of a dropped dialer has its peer off the mesh before its close begins, which can take the whole grace, so no route leads through that peer meanwhile
// a session the peer dialed that took the path before the drop is not the dialer's, and it stays open and on the mesh
func TestDroppedDialersPeerLeavesTheMeshAheadOfItsClose(t *testing.T) {
	local := identity.MustParse("example/local:0")
	path := identity.Path(adoptedPeer, local)
	for _, test := range []struct {
		name string
		// answered is whether a session the peer dialed takes the path before the drop
		answered bool
		// left is how many peers the mesh holds as the dialed session closes and once the drop returns
		left int
	}{{"the dialed session holds the path", false, 0}, {"a session the peer dialed holds the path", true, 1}} {
		t.Run(test.name, func(t *testing.T) {
			c, dialed, answered := testClient(t), &ike.Session{}, &ike.Session{}
			set, onMesh := c.sessions, func() int { return len(c.speaker.Stats().Neighbors) }
			set.trust = adoptedTrust{refuseAll}
			set.ended = func(*ike.Session) bool { return false }
			var closed []*ike.Session
			set.close = func(sess *ike.Session) {
				if closed = append(closed, sess); onMesh() != test.left {
					t.Errorf("the mesh holds %d peers as the close begins, want %d", onMesh(), test.left)
				}
			}
			attach := func() func() { return c.speaker.AddPeer(sinkPeer(t, path), adoptedPeer).Close }
			if _, adopted := set.adopt(path, dialed, local, adoptedPeer, testVerifier(adoptedKey), true, testDriver(t, path), nil, nil, attach); !adopted || onMesh() != 1 {
				t.Fatalf("setup: the dialed session was adopted %t, with %d peers on the mesh", adopted, onMesh())
			}
			if test.answered {
				if _, adopted := set.adopt(path, answered, local, adoptedPeer, testVerifier(adoptedKey), false, testDriver(t, path), nil, nil, attach); !adopted {
					t.Fatal("setup: the session the peer dialed did not take the path")
				}
			}
			if ended := set.closeHeld(path, dialed); ended == test.answered {
				t.Errorf("the drop ended the dialed session %t, want %t", ended, !test.answered)
			}
			if len(closed) != 1 || closed[0] != dialed || onMesh() != test.left {
				t.Errorf("behind the drop %d sessions have closed and the mesh holds %d peers, want the dialed session alone and %d", len(closed), onMesh(), test.left)
			}
		})
	}
}

// a handshake that ends behind the drop of its dialer or responder puts no peer on the mesh, since leaveDropped has looked at the set by then
// it takes the path from no other session, and its own peer is told
func TestHandshakeThatEndsBehindItsDropStaysOffTheMesh(t *testing.T) {
	local := identity.MustParse("example/local:0")
	path := identity.Path(adoptedPeer, local)
	for name, beside := range map[string]bool{"alone": false, "beside a session that holds the path": true} {
		t.Run(name, func(t *testing.T) {
			c, late, held := testClient(t), &ike.Session{}, &ike.Session{}
			set := c.sessions
			set.trust = adoptedTrust{refuseAll}
			set.ended = func(*ike.Session) bool { return false }
			var closed []*ike.Session
			set.close = func(sess *ike.Session) { closed = append(closed, sess) }
			attached := 0
			attach := func() func() {
				attached++
				return c.speaker.AddPeer(sinkPeer(t, path), adoptedPeer).Close
			}
			want := 0
			if beside {
				if _, adopted := set.adoptPreferred(t, path, held, false, attach); !adopted {
					t.Fatal("setup: the session that holds the path was not adopted")
				}
				want = 1
			}
			serves, drop := context.WithCancel(c.ctx)
			drop()
			set.leaveDropped()
			if _, adopted := set.adopt(path, late, local, adoptedPeer, testVerifier(adoptedKey), true, testDriver(t, path), serves.Done(), nil, attach); adopted {
				t.Error("the session of a dropped dialer was adopted")
			}
			if left := len(c.speaker.Stats().Neighbors); attached != want || left != want {
				t.Errorf("%d peers went on the mesh and it holds %d, want %d", attached, left, want)
			}
			if len(closed) != 1 || closed[0] != late {
				t.Errorf("%d sessions were closed, want the late one alone", len(closed))
			}
			if live := set.live[path]; beside && (live == nil || live.session != held) {
				t.Error("the session that held the path lost it")
			}
		})
	}
}

// leaveOut writes the signed trust document node reads next, the one it holds without peers
func leaveOut(t *testing.T, node *listenNode, peers ...*listenNode) {
	t.Helper()
	held := node.client.serving.Load().held
	document := held.Verified.Payload.Document
	document.Nodes = slices.DeleteFunc(slices.Clone(document.Nodes), func(listed trustdoc.Node) bool {
		return slices.ContainsFunc(peers, func(peer *listenNode) bool { return listed.Name == peer.org+"/"+peer.name })
	})
	signedSuccessor(t, node.trustPath, held, document)
}

// a reload that turns link.listen off and refuses one of two answered peers records each session's end as what ended it
// the one the sweep closed is none of those the responder's end closed, which responder.changed counts
func TestReloadRecordsWhatEndedEachAnsweredSession(t *testing.T) {
	kept, refused := &listenNode{name: "k", listen: true}, &listenNode{name: "r", listen: true}
	// absent never runs, and a node that does not listen has to dial
	hub, absent := &listenNode{name: "h", listen: true}, &listenNode{name: "x", listen: true}
	kept.dials, refused.dials, hub.dials = []*listenNode{hub}, []*listenNode{hub}, []*listenNode{absent}
	listenMesh(t, kept, refused, hub, absent)
	kept.client.dialRetry, refused.client.dialRetry = longDialRetry, longDialRetry
	runListen(t, kept, refused, hub)
	waitFor(t, convergeBudget, "hub's answered session with each peer", func() bool {
		return len(sessionEvents(hub, kept, "ike.session.established")) == 1 && len(sessionEvents(hub, refused, "ike.session.established")) == 1
	})

	leaveOut(t, hub, refused)
	if err := hub.client.ReloadFrom(writeListenPath(t, hub, false)); err != nil {
		t.Fatal(err)
	}
	if got := recorded(hub.events, "responder.changed"); len(got) != 1 || got[0].Attrs["closed"] != "1" {
		t.Errorf("the reload recorded %v, want one session closed with the responder", got)
	}
	for _, test := range []struct {
		peer      *listenNode
		responder bool
	}{{kept, true}, {refused, false}} {
		ended := sessionEvents(hub, test.peer, "ike.session.ended")
		if len(ended) != 1 || (ended[0].Attrs["err"] == context.Canceled.Error()) != test.responder {
			t.Errorf("the session with %s ended as %v, want the responder's end %t", test.peer.name, ended, test.responder)
		}
	}
}

// a reload that turns link.listen off lets no session in from the moment it stores the file, though it then waits for a close, that of a dialer it stops or of a peer it refuses
// one that leaves link.listen on answers meanwhile, under the trust document it stored, so a peer that document leaves out stays out
func TestReloadWaitingForACloseAnswersAsItsNewConfigurationSays(t *testing.T) {
	for _, test := range []struct {
		name string
		// refuses is whether the new trust document leaves out the peer whose close the reload waits for, which the reload stops dialing otherwise
		refuses, listen bool
	}{
		{"link.listen off with a dialer stopped", false, false},
		{"link.listen off with a peer refused", true, false},
		{"link.listen on with a peer refused", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			closing, hub := &listenNode{name: "c", listen: true}, &listenNode{name: "h", listen: true}
			// trusted and left dial hub only once the reload waits, left being a peer the new document leaves out, and absent never runs
			trusted, left, absent := &listenNode{name: "t", listen: true}, &listenNode{name: "l", listen: true}, &listenNode{name: "x", listen: true}
			hub.dials, trusted.dials, left.dials = []*listenNode{closing}, []*listenNode{hub}, []*listenNode{hub}
			listenMesh(t, closing, hub, trusted, left, absent)
			var waited atomic.Pointer[ike.Session]
			entered, release := make(chan struct{}), make(chan struct{})
			closeAt := hub.client.sessions.close
			hub.client.sessions.close = func(sess *ike.Session) {
				if sess == waited.Load() {
					close(entered)
					<-release
				}
				closeAt(sess)
			}
			runListen(t, closing, hub)
			letGo := sync.OnceFunc(func() { close(release) })
			t.Cleanup(letGo)
			waitFor(t, convergeBudget, "hub's session with the peer it dials", func() bool { return held(hub, closing) != nil })
			waited.Store(held(hub, closing))

			if test.refuses {
				leaveOut(t, hub, left, closing)
			} else {
				leaveOut(t, hub, left)
				hub.dials = []*listenNode{absent}
			}
			path := writeListenPath(t, hub, test.listen)
			hub.client.dialersMu.Lock()
			responder := hub.client.responder
			hub.client.dialersMu.Unlock()
			reloaded := make(chan error, 1)
			go func() { reloaded <- hub.client.ReloadFrom(path) }()
			select {
			case <-entered:
			case err := <-reloaded:
				t.Fatalf("the reload returned %v without closing the session, so this proves nothing", err)
			case <-time.After(convergeBudget):
				t.Fatal("the reload closed no session")
			}
			runListen(t, trusted, left)
			entry := func(peer *listenNode) bool { return len(sessionEvents(hub, peer, "ike.session.established")) > 0 }
			if test.listen {
				waitFor(t, convergeBudget, "hub to answer the trusted peer while the reload waits", func() bool { return entry(trusted) })
				waitFor(t, convergeBudget, "hub to refuse the peer left out while the reload waits", func() bool { return len(sessionEvents(left, hub, "dial.failed")) > 0 })
			} else {
				// a responder that has ended answers no handshake, and one that has not answers the trusted peer's
				waitFor(t, convergeBudget, "the responder to end or to let the trusted peer in while the reload waits", func() bool {
					select {
					case <-responder.done:
						return true
					default:
						return entry(trusted)
					}
				})
			}
			select {
			case err := <-reloaded:
				t.Fatalf("the reload returned %v with the close still running", err)
			default:
			}
			letGo()
			select {
			case err := <-reloaded:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(convergeBudget):
				t.Fatal("the reload did not return once the close had")
			}
			if entry(trusted) != test.listen {
				t.Errorf("hub let the trusted peer in %t, want %t as link.listen says", entry(trusted), test.listen)
			}
			if entry(left) {
				t.Error("hub let in a peer the document it stored leaves out")
			}
		})
	}
}
