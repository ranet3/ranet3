// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// orderBudget is far above what a turn takes on a busy machine. Only a test that fails waits for all of it.
const orderBudget = 10 * time.Second

// handedChange is the change of the table handed over last. A running reload holds the lock p.stamp takes.
func (p *aheadCase) handedChange() uint64 {
	p.leaf.mu.Lock()
	defer p.leaf.mu.Unlock()
	return p.leaf.tables[len(p.leaf.tables)-1].ExitChange()
}

// takesExit settles the table the running reload handed over and gives the tun time to take its exit. It reports whether the tun refused a
// default until then and whether it stopped refusing one.
func (p *aheadCase) takesExit() (refused, taken bool) {
	refused = p.c.Mesh.Steering().RefusesDefault()
	p.settle(p.handedChange(), nil)
	for deadline := time.Now().Add(orderBudget); !taken && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		taken = !p.c.Mesh.Steering().RefusesDefault()
	}
	return refused, taken
}

// droppedOnReload has the next reload stop a dialer of p that ends only once inside has returned.
func (p *aheadCase) droppedOnReload(inside func()) {
	ended := make(chan struct{})
	p.c.dialersMu.Lock()
	defer p.c.dialersMu.Unlock()
	p.c.dialers = map[string]*dialer{"example/gone": {done: ended, cancel: func() {
		go func() {
			defer close(ended)
			inside()
		}()
	}}}
}

// revokedOnReload has p hold a session the next reload's sweep refuses, whose close lasts as long as inside runs. detach runs as its peer
// leaves the mesh.
func (p *aheadCase) revokedOnReload(t *testing.T, inside, detach func()) {
	t.Helper()
	set, left := p.c.sessions, &ike.Session{}
	set.close = func(sess *ike.Session) {
		if sess == left {
			inside()
		}
	}
	set.endpoint = func(*ike.Session) string { return "198.51.100.7:4500" }
	if _, adopted := set.adoptPreferred(t, "example/adopted:0@0", left, true, func() func() { return detach }); !adopted {
		t.Fatal("setup: the session was not adopted")
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	set.trust = refuseAll
}

// A reload that can no longer be refused waits for the sessions and dialers it ends and for a responder it stops. The tun takes a new exit
// once a pass has settled it, and not only once those waits are over.
func TestReloadTakesTheExitAheadOfItsWaits(t *testing.T) {
	for _, tc := range []struct {
		name string
		// begin has the next reload wait until inside has returned, and returns what that reload changes beside the exit
		begin func(t *testing.T, p *aheadCase, inside func()) func(*config.Config)
	}{
		{"a dropped dialer", func(_ *testing.T, p *aheadCase, inside func()) func(*config.Config) {
			p.droppedOnReload(inside)
			return func(*config.Config) {}
		}},
		{"a revoked session", func(t *testing.T, p *aheadCase, inside func()) func(*config.Config) {
			p.revokedOnReload(t, inside, func() {})
			return func(*config.Config) {}
		}},
		{"a responder turned off", func(_ *testing.T, p *aheadCase, inside func()) func(*config.Config) {
			answering := *p.c.config()
			answering.Link.Listen = true
			setServingConfig(p.c, &answering)
			run := &responderRun{done: make(chan struct{})}
			// the reload cancels it as it publishes and again as it waits for it
			run.cancel = sync.OnceFunc(func() {
				go func() {
					defer close(run.done)
					inside()
				}()
			})
			p.c.dialersMu.Lock()
			defer p.c.dialersMu.Unlock()
			p.c.responder = run
			return func(next *config.Config) { next.Link.Listen = false }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
			p.publish()
			p.follow(t)
			waited, refused, taken := false, false, false
			change := tc.begin(t, p, func() {
				waited = true
				refused, taken = p.takesExit()
			})
			p.reload(t, func(next *config.Config) {
				publishFar(next)
				change(next)
			})
			if !waited || !refused {
				t.Fatalf("setup: the reload waited %t, and the tun refused a default ahead of the pass %t, want both", waited, refused)
			}
			if !taken {
				t.Error("the tun refused a default for as long as the reload waited, with the new exit settled")
			}
		})
	}
}

// The close of a session the reload refuses can take its whole grace. Its peer is off the mesh from before that, so nothing the host sends by
// the new exit goes to a peer the trust document no longer admits.
func TestReloadTakesARevokedPeerOffTheMeshAheadOfItsClose(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	var left atomic.Bool
	waited, ahead := false, false
	p.revokedOnReload(t, func() { waited, ahead = true, left.Load() }, func() { left.Store(true) })
	p.reload(t, publishFar)
	if !waited {
		t.Fatal("setup: the reload closed no session")
	}
	if !ahead {
		t.Error("the session's close began with its peer still on the mesh")
	}
}

const servedPath = "example/served:0@0"

// servesPeer has p hold a session that a dialer or the responder serves until cancel, with its peer on the mesh. leaving runs right ahead of
// the peer's end there.
func (p *aheadCase) servesPeer(t *testing.T, leaving func()) (live *liveSession, served context.Context, cancel func()) {
	t.Helper()
	set, sess, peer, key := p.c.sessions, &ike.Session{}, identity.MustParse("example/served:0"), seeded(8)
	set.trust = admittingUnder(key, peer)
	set.close = func(*ike.Session) {}
	served, cancel = context.WithCancel(p.c.ctx)
	t.Cleanup(cancel)
	attach := func() func() {
		handle := p.c.speaker.AddPeer(sinkPeer(t, servedPath), peer)
		return func() {
			leaving()
			handle.Close()
		}
	}
	if _, adopted := set.adopt(servedPath, sess, identity.MustParse("example/local:0"), peer, testVerifier(key), true, testDriver(t, servedPath), served.Done(), nil, attach); !adopted {
		t.Fatal("setup: the session was not adopted")
	}
	t.Cleanup(func() { set.closeHeld(servedPath, sess) })
	if n := p.peersOnMesh(); n != 1 {
		t.Fatalf("setup: the mesh holds %d peers ahead of the reload, want 1", n)
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	return set.live[servedPath], served, cancel
}

func (p *aheadCase) peersOnMesh() int { return len(p.c.speaker.Stats().Neighbors) }

// endsDialer has the next reload drop a dialer by cancel and wait for ended, and returns what that reload changes beside the exit.
func endsDialer(p *aheadCase, cancel func(), ended chan struct{}) func(*config.Config) {
	p.c.dialers = map[string]*dialer{servedPath: {cancel: cancel, done: ended}}
	return func(*config.Config) {}
}

// endsResponder is endsDialer for the responder.
func endsResponder(p *aheadCase, cancel func(), ended chan struct{}) func(*config.Config) {
	answering := *p.c.config()
	answering.Link.Listen = true
	setServingConfig(p.c, &answering)
	p.c.responder = &responderRun{cancel: cancel, done: ended}
	return func(next *config.Config) { next.Link.Listen = false }
}

// A reload that drops a dialer or turns the responder off can wait for the close of another session first. The peer of what it dropped is off
// the mesh from before the tun takes the new exit, also where the goroutine that closes its session gets no turn until then, or got one only to
// take the session off its path.
func TestReloadTakesADroppedPeerOffTheMeshAheadOfItsExit(t *testing.T) {
	for _, tc := range []struct {
		name string
		ends func(p *aheadCase, cancel func(), ended chan struct{}) func(*config.Config)
		// closing says that the session is off its path as the reload looks for it
		closing bool
	}{
		{"a dropped dialer", endsDialer, false},
		{"a dropped dialer whose session is closing", endsDialer, true},
		{"a responder turned off", endsResponder, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
			p.publish()
			live, served, stop := p.servesPeer(t, func() {})
			set := p.c.sessions
			admits := set.trust
			taken, left := false, -1
			turn, ended := make(chan struct{}), make(chan struct{})
			p.revokedOnReload(t, func() {
				_, taken = p.takesExit()
				left = p.peersOnMesh()
				close(turn)
			}, func() {})
			set.trust = admits
			cancel := stop
			if tc.closing {
				cancel = func() {
					set.mu.Lock()
					set.retire(servedPath, live)
					set.mu.Unlock()
					stop()
				}
			}
			context.AfterFunc(served, func() {
				defer close(ended)
				<-turn
				if tc.closing {
					live.leaveMesh()
					set.finish(live, set.close)
					return
				}
				p.c.tellDropped(served, servedPath, live.session)
			})
			change := tc.ends(p, cancel, ended)
			p.reload(t, func(next *config.Config) {
				publishFar(next)
				change(next)
			})
			if !taken {
				t.Fatal("setup: the tun did not take the new exit inside the wait")
			}
			if left != 0 {
				t.Errorf("the tun took the new exit with %d peers on the mesh, want the dropped one gone", left)
			}
		})
	}
}

// The pass on the new exit can end while the reload still waits for the antispoof filter, and the first turn behind that wait has the tun take
// the exit. The peer of what the reload drops is off the mesh ahead of that turn as well.
func TestReloadTakesADroppedPeerOffTheMeshAheadOfAnExitSettledBefore(t *testing.T) {
	for name, ends := range map[string]func(p *aheadCase, cancel func(), ended chan struct{}) func(*config.Config){
		"a dropped dialer":       endsDialer,
		"a responder turned off": endsResponder,
	} {
		t.Run(name, func(t *testing.T) {
			p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
			p.publish()
			settled, left, taken := false, false, false
			live, served, cancel := p.servesPeer(t, func() {
				// a turn beside this one has given the tun its exit by then
				for deadline := time.Now().Add(publishQuiet); !taken && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
					taken = !p.c.Mesh.Steering().RefusesDefault()
				}
				left = true
			})
			ended := make(chan struct{})
			context.AfterFunc(served, func() {
				defer close(ended)
				p.c.tellDropped(served, servedPath, live.session)
			})
			change := ends(p, cancel, ended)
			p.c.SetBorder(duringFilter{&borderRecord{border: *p.c.config().Border()}, func() {
				if !settled {
					p.settle(p.handedChange(), nil)
					settled = true
				}
			}})
			p.reload(t, func(next *config.Config) {
				publishFar(next)
				next.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("192.0.2.128/25")}
				change(next)
			})
			if !settled || !left {
				t.Fatalf("setup: the pass ended inside the filter's wait %t, and the peer left the mesh %t, want both", settled, left)
			}
			if taken {
				t.Error("the tun took the new exit with the dropped peer still on the mesh")
			}
			p.want(t, "as the reload answers", publishWant{sids: 2, mtu: 1320})
		})
	}
}

// The dialer of an added peer starts ahead of the reload's waits, so the speaker charges a peer by the new cap.babel from before them as well.
func TestReloadChargesByTheNewBabelAheadOfItsWaits(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	p.servesPeer(t, func() {})
	admits, charged := p.c.sessions.trust, -1
	p.revokedOnReload(t, func() { charged = int(p.c.speaker.Stats().Neighbors[0].Extra) }, func() {})
	p.c.sessions.trust = admits
	p.reload(t, func(next *config.Config) {
		charging := next.Babel()
		charging.Cost.Extra = babel.ExtraCost{Org: map[string]uint16{"example": 500}}
		next.Cap.Babel = &charging
	})
	if charged < 0 {
		t.Fatal("setup: the reload closed no session")
	}
	if charged != 500 {
		t.Errorf("as the reload began its waits the speaker charged the peer %d, want 500", charged)
	}
}

// An exit that leaves the tun more bytes than the one before has the tun grow with it, and that waits for the pass alone too.
func TestReloadGrowsTheTUNForTheExitAheadOfItsWaits(t *testing.T) {
	p := aheadFrom(t, publishExitOf("far", "none", "near", "far"))
	p.publish()
	waiting, grown := false, false
	p.droppedOnReload(func() {
		waiting = p.c.tunWaits.Load() != nil
		p.settle(p.handedChange(), nil)
		for deadline := time.Now().Add(orderBudget); !grown && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			grown = p.c.tunWaits.Load() == nil
		}
	})
	p.reload(t, publishNear)
	if !waiting {
		t.Fatal("setup: the reload left the tun no growth to wait for")
	}
	if !grown {
		t.Error("the tun kept its smaller mtu for as long as the reload waited, with the new exit settled")
	}
	p.want(t, "behind the reload", publishWant{sids: 1, mtu: 1336})
	if got := p.published(); len(got) != 1 || got[0]["mtu"] != "1336" {
		t.Errorf("the change was recorded as %v, want once with 1336 bytes", got)
	}
}

// A pass and the last wait can both end while the reload still looks at the report before that pass. Whichever of the two it turns to then,
// it answers with the exit in the tun.
func TestReloadAnswersWithTheExitItsWaitsSettled(t *testing.T) {
	// which one it turns to is chance
	for range 10 {
		p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
		p.publish()
		handed, read, settled := false, make(chan struct{}), make(chan struct{})
		p.at[1] = func() error { handed = true; return nil }
		adapter := p.c.reconcilerNow()
		adapter.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			report, last, changed, finished := p.reports()
			if handed {
				handed = false
				close(read)
				<-settled
				// behind the dialer nothing of the waits takes time
				time.Sleep(10 * time.Millisecond)
			}
			return report, last, changed, finished
		}
		p.c.SetReconciler(adapter)
		p.droppedOnReload(func() {
			select {
			case <-read:
			case <-time.After(orderBudget):
				t.Error("setup: the reload read no report beside its wait")
			}
			p.settle(p.handedChange(), nil)
			close(settled)
		})
		p.reload(t, publishFar)
		p.want(t, "as the reload answers", publishWant{sids: 2, mtu: 1320})
	}
}

// The record of an accepted trust document acknowledges whom it leaves out, so it comes behind the close of each session the reload refuses,
// though the exit goes in ahead of that.
func TestReloadRecordsTheTrustDocumentBehindTheClosesItAsksFor(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	accepted := func() int { return len(recorded(p.c.events, "trust.accepted")) }
	before, inside := accepted(), -1
	p.revokedOnReload(t, func() { inside = accepted() }, func() {})
	held := p.c.serving.Load().held
	signedSuccessor(t, p.c.config().Auth.Trust, held, held.Verified.Payload.Document)
	p.reload(t, publishFar)
	if inside < 0 {
		t.Fatal("setup: the reload closed no session")
	}
	if after := accepted(); inside != before || after != before+1 {
		t.Errorf("the document was recorded as accepted %d times ahead of the close's end and %d by the reload's, want 0 and 1", inside-before, after-before)
	}
}

// A pass that ends only behind the reload gives the tun its exit without the reload.
func TestExitSettledBehindTheWaitsOfItsReloadIsPublished(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	p.follow(t)
	waited := false
	p.droppedOnReload(func() { waited = true })
	p.reload(t, publishFar)
	if !waited {
		t.Fatal("setup: the reload waited for no dialer")
	}
	p.want(t, "behind the reload", publishWant{sids: publishRefuses, mtu: 1320, owed: true})
	p.decided(t, p.settle(p.stamp(), nil))
	p.want(t, "behind the pass", publishWant{sids: 2, mtu: 1320})
}

// Once the tun follows the new exit the reload sleeps until its waits are over, so no later pass wakes it.
func TestReloadSleepsOnceTheTUNFollowsItsExit(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	taken, woken := false, false
	p.droppedOnReload(func() {
		if _, taken = p.takesExit(); !taken {
			return
		}
		select {
		case <-p.settle(p.handedChange(), nil):
			woken = true
		case <-time.After(publishQuiet):
		}
	})
	p.reload(t, publishFar)
	if !taken {
		t.Fatal("setup: the tun did not take the new exit inside the wait")
	}
	if woken {
		t.Error("a pass behind the one that settled the exit woke the reload")
	}
}

// A stop withdraws the exit, so a pass that settles the new one once the stop has begun gives the tun nothing, neither inside the reload's
// waits nor behind them.
func TestStopInsideTheWaitsOfAReloadKeepsItsExitOutOfTheTUN(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	read := false
	p.droppedOnReload(func() {
		p.c.MarkStopping()
		select {
		case <-p.settle(p.handedChange(), nil):
			read = true
		case <-time.After(orderBudget):
		}
	})
	p.reload(t, publishFar)
	if !read {
		t.Fatal("setup: the reload read no report inside its wait")
	}
	p.want(t, "with a stop begun inside the wait", publishWant{sids: publishRefuses, mtu: 1320, owed: true})
	if got := p.published(); len(got) != 0 {
		t.Errorf("with a stop begun the node recorded %v", got)
	}
}
