// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// the Delete of a node leaving the mesh that waits behind a request with sends left goes once that request's next send is answered
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// so it waits past deleteGrace for that send and deleteAnswerMargin more where both fit in deleteWaitCap, and not at all for a later send or for a request whose fifth send went unanswered
func TestCloseWaitsForTheNextSendOfARequestWithSendsLeft(t *testing.T) {
	for _, test := range []struct {
		name string
		// next is the request's next send from the close's start, zero for none, and answered when the Delete returns, zero for never
		next, answered time.Duration
		took           time.Duration
	}{
		{"the answer frees the window and the Delete goes", 4 * time.Second, 4*time.Second + 100*time.Millisecond, 4*time.Second + 100*time.Millisecond},
		{"the answer does not come", 4 * time.Second, 0, 4*time.Second + deleteAnswerMargin},
		// a close that begins as the Delete of a replaced IKE SA first goes out is told its end, 6 seconds on, as TestNextScheduledSendReportsTheEndOfADeleteOfAReplacedIKESA gives
		{"the end of a replaced IKE SA's Delete", replacedDeleteEnd, 0, replacedDeleteEnd + deleteAnswerMargin},
		{"the latest send the cap holds", deleteGrace + deleteWaitCap - deleteAnswerMargin, 0, deleteGrace + deleteWaitCap},
		{"a send past the cap", deleteGrace + deleteWaitCap - deleteAnswerMargin + time.Nanosecond, 0, deleteGrace},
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
			waitDelete(del, nil, next, nil)
			if took := time.Since(start); took != test.took {
				t.Errorf("the close waited %s, want %s", took, test.took)
			}
		}))
	}
}

// a send Run makes late, its ask answered some time past the moment the send was due, leaves its answer deleteAnswerMargin from then on, and the cap ends the wait where that comes first
func TestCloseLeavesTheAnswerOfALateSendItsMargin(t *testing.T) {
	for _, test := range []struct {
		name string
		// late is how long past the grace's end, when the send was due, the ask is answered, and answered when the Delete returns, zero for never
		late, answered, took time.Duration
	}{
		{"answered inside the margin", 1100 * time.Millisecond, 4 * time.Second, 4 * time.Second},
		{"unanswered", 1100 * time.Millisecond, 0, deleteGrace + 1100*time.Millisecond + deleteAnswerMargin},
		{"the cap inside the margin", deleteWaitCap - deleteAnswerMargin/2, 0, deleteGrace + deleteWaitCap},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			var dels sync.WaitGroup
			defer dels.Wait()
			release := make(chan struct{})
			defer close(release)
			dels.Add(1)
			waitDelete(func() error {
				defer dels.Done()
				if test.answered == 0 {
					<-release
					return nil
				}
				time.Sleep(test.answered)
				return nil
			}, nil, func(time.Time) (time.Time, bool) {
				time.Sleep(test.late)
				return start.Add(deleteGrace), true
			}, nil)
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
		for i, at := range []time.Duration{deleteGrace + deleteWaitCap - deleteAnswerMargin, 5 * time.Second, 0} {
			sess := &ike.Session{}
			next[sess] = at
			set.live[string(rune('a'+i))] = &liveSession{session: sess}
		}
		set.leave = func(sess *ike.Session) {
			dels.Add(1)
			waitDelete(func() error { defer dels.Done(); <-release; return nil }, nil, func(time.Time) (time.Time, bool) { return start.Add(next[sess]), next[sess] != 0 }, nil)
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
		}, nil)
		if took := time.Since(start); took != deleteGrace+deleteWaitCap {
			t.Errorf("the close waited %s, want %s", took, deleteGrace+deleteWaitCap)
		}
	})(t)
}

func TestCloseEndsWhileTheScheduleReaderIsStillWaiting(t *testing.T) {
	const (
		reply    = deleteGrace + time.Second
		muxClose = reply + time.Second
		limit    = deleteGrace + deleteWaitCap
		late     = limit + time.Second
	)
	failed := errors.New("delete failed")
	for _, test := range []struct {
		name     string
		answer   time.Duration
		err      error
		closeMux bool
		took     time.Duration
	}{
		{"no answer", 0, nil, false, limit},
		{"the Delete succeeds", reply, nil, false, reply},
		{"the Delete fails and the mux closes", reply, failed, true, muxClose},
		{"the Delete fails and the mux stays open", reply, failed, false, limit},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			var workers sync.WaitGroup
			defer workers.Wait()
			closed := make(chan struct{})
			if test.closeMux {
				workers.Go(func() {
					time.Sleep(muxClose)
					close(closed)
				})
			} else {
				defer close(closed)
			}
			workers.Add(1)
			del := func() error {
				defer workers.Done()
				if test.answer == 0 {
					<-closed
				} else {
					time.Sleep(test.answer)
				}
				return test.err
			}
			asked := make(chan time.Time, 1)
			returned := make(chan struct{})
			next := func(until time.Time) (time.Time, bool) {
				select {
				case asked <- until:
					defer close(returned)
					time.Sleep(time.Until(start.Add(late)))
				default:
					t.Error("asked for the schedule more than once")
				}
				return time.Time{}, false
			}
			waitDelete(del, closed, next, nil)
			if took := time.Since(start); took != test.took {
				t.Errorf("the close waited %s, want %s", took, test.took)
			}
			if len(asked) == 0 {
				t.Error("never asked for the schedule")
				return
			}
			<-returned
			if until := <-asked; !until.Equal(start.Add(limit)) {
				t.Errorf("the schedule deadline was %s after the close began, want %s", until.Sub(start), limit)
			}
		}))
	}
}

// a stop that begins while a node leaving the mesh closes a session ends that close's wait past the grace: at the grace where
// the stop began inside it, and at once past it, whether the session has said when its next send goes or not
func TestCloseOfANodeLeavingTheMeshEndsAtTheGraceOnceTheStopBegins(t *testing.T) {
	for _, test := range []struct {
		name string
		// cut is when the stop begins from the close's start, negative for never, and silent has the session's Run answer
		// only at the close's bound
		cut    time.Duration
		silent bool
		took   time.Duration
	}{
		{"no stop", -1, false, deleteGrace + deleteWaitCap},
		{"a stop as the close begins", 0, false, deleteGrace},
		{"a stop inside the grace", deleteGrace / 2, false, deleteGrace},
		{"a stop in the wait for the next send", deleteGrace + time.Second, false, deleteGrace + time.Second},
		{"a stop before the session says when its next send goes", deleteGrace + time.Second, true, deleteGrace + time.Second},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			var dels sync.WaitGroup
			defer dels.Wait()
			release := make(chan struct{})
			defer close(release)
			cut := make(chan struct{})
			if test.cut >= 0 {
				dels.Go(func() {
					time.Sleep(test.cut)
					close(cut)
				})
			}
			// the Delete, and the ask the close makes once its grace has run out, which the bubble's clock runs for only while
			// the test waits
			dels.Add(2)
			waitDelete(func() error { defer dels.Done(); <-release; return nil }, nil, func(until time.Time) (time.Time, bool) {
				defer dels.Done()
				if test.silent {
					time.Sleep(time.Until(until))
				}
				// the latest send the cap holds
				return start.Add(deleteGrace + deleteWaitCap - deleteAnswerMargin), true
			}, cut)
			if took := time.Since(start); took != test.took {
				t.Errorf("the close waited %s, want %s", took, test.took)
			}
		}))
	}
}

const (
	// secondSend, thirdSend and fourthSend are when a request unanswered since it started goes out again, its fifth send 16 seconds after the fourth
	secondSend, thirdSend, fourthSend = 2 * time.Second, 6 * time.Second, 14 * time.Second
	// sinceSend is how long past a send a test closes
	sinceSend = 100 * time.Millisecond
	// replacedDeleteEnd is how long past its first send the Delete of a replaced IKE SA ends, its 2 sends unanswered
	replacedDeleteEnd = 6 * time.Second
	// canceledAuth is how long a dial canceled in its IKE_AUTH waits for the answer, ike's canceledAuthWait
	canceledAuth = 2 * time.Second
)

// quietSession is a running session whose peer went quiet once its handshake was done, so no request it sends is answered
// a bubble that makes it runs its requests' schedule on the bubble's clock
func quietSession(t testing.TB) *ike.Session {
	t.Helper()
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	peerHub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signers := []trustdoc.DeviceSigner{testSigner(private)}
	local, remote := identity.MustParse("example/local:0"), identity.MustParse("example/quiet:0")
	responder, err := ike.NewResponder(ike.ResponderConfig{Hub: peerHub, Local: map[identity.Identity]ike.Family{remote: ike.IPv4}, LocalPrivateKeys: signers, Trust: quietTrust{testVerifier(public)}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		_ = peerHub.Close()
		_ = hub.Close()
		running.Wait()
	})
	// the first request must be queued even if Serve has not been scheduled yet, since sending it again takes the bubble's clock
	peerHub.Listen()
	running.Go(func() { _ = responder.Serve(ctx, func(*ike.Session, ike.Accepted) {}) })
	sess, err := ike.InitiateContext(ctx, ike.PeerConfig{
		Local: local, LocalPrivateKeys: signers, Remote: remote, RemotePublicKeys: []trustdoc.DeviceVerifier{testVerifier(public)},
		RemoteAddr: net.IPv4(127, 0, 0, 1), RemotePort: peerHub.LocalAddr().(*net.UDPAddr).Port, Hub: hub,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = peerHub.Close()
	running.Go(func() { _ = sess.Run(ctx) })
	return sess
}

// quietTrust gives every IPv4 endpoint the one key
type quietTrust struct{ key trustdoc.DeviceVerifier }

func (q quietTrust) Keys(identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	return []trustdoc.DeviceVerifier{q.key}, ike.IPv4, nil
}

// closingClient is a client that holds sessions and runs nothing else. The end of a pending reload asks its mesh for the entries the
// tun steers by.
func closingClient(t *testing.T) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &Client{Mesh: netstack.NewRoutesOnly(), ctx: ctx, events: events.New(), sessions: newSessionSet(), dialers: make(map[string]*dialer)}
	c.sessions.events = c.events
	return c
}

// a close that somebody waits behind ends at deleteGrace, though the session's liveness check is unanswered with its third send 4 seconds after its second
// a node that leaves the mesh waits for that send and deleteAnswerMargin more, and ends at the grace as well where the next send is the fifth, 16 seconds after the fourth
func TestOnlyANodeLeavingTheMeshWaitsPastTheGraceForADelete(t *testing.T) {
	const path = "example/quiet:0@0"
	for _, test := range []struct {
		name string
		// sent is when the check went out last before the close
		sent  time.Duration
		close func(t *testing.T, c *Client, sess *ike.Session)
		took  time.Duration
	}{
		{"a replacement", secondSend, func(t *testing.T, c *Client, _ *ike.Session) {
			if _, adopted := c.sessions.adoptPreferred(t, path, &ike.Session{}, true, nil); !adopted {
				t.Error("the new session did not replace the quiet one")
			}
		}, deleteGrace},
		{"a reload's sweep", secondSend, func(_ *testing.T, c *Client, _ *ike.Session) {
			c.sessions.trust = trustFunc(func(identity.Identity) (ed25519.PublicKey, error) { return nil, errors.New("no such node") })
			c.sessions.revoke()
		}, deleteGrace},
		{"a redial", secondSend, func(t *testing.T, c *Client, _ *ike.Session) {
			if _, err := c.Redial(context.Background(), "", true); err != nil {
				t.Error(err)
			}
		}, deleteGrace},
		{"a dropped dialer", secondSend, func(_ *testing.T, c *Client, sess *ike.Session) {
			dial, drop := context.WithCancel(c.ctx)
			drop()
			c.tellDropped(dial, path, sess)
		}, deleteGrace},
		{"a stop or down", secondSend, func(_ *testing.T, c *Client, _ *ike.Session) { c.sessions.closeAll() }, thirdSend - secondSend - sinceSend + deleteAnswerMargin},
		{"a stop or down with the next send past the cap", fourthSend, func(_ *testing.T, c *Client, _ *ike.Session) { c.sessions.closeAll() }, deleteGrace},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			c, sess := closingClient(t), quietSession(t)
			if _, adopted := c.sessions.adoptPreferred(t, path, sess, true, nil); !adopted {
				t.Fatal("the quiet session was not adopted")
			}
			sess.Probe()
			time.Sleep(test.sent + sinceSend)
			start := time.Now()
			test.close(t, c, sess)
			if took := time.Since(start); took != test.took {
				t.Errorf("the close took %s, want %s", took, test.took)
			}
			if !sess.Mux().IsClosed() {
				t.Error("the close returned with the quiet session's mux open")
			}
		}))
	}
}

// cancelInAuth has c run a dial whose IKE_AUTH its peer leaves unanswered, as one more of c's dialers, and returns once the peer holds the request
func cancelInAuth(t *testing.T, c *Client) {
	t.Helper()
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	peerHub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signers := []trustdoc.DeviceSigner{testSigner(private)}
	local, remote := identity.MustParse("example/local:0"), identity.MustParse("example/undecided:0")
	trust := undecidedTrust{quietTrust{testVerifier(public)}, make(chan struct{}, 1), make(chan struct{})}
	responder, err := ike.NewResponder(ike.ResponderConfig{Hub: peerHub, Local: map[identity.Identity]ike.Family{remote: ike.IPv4}, LocalPrivateKeys: signers, Trust: trust})
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(context.Background())
	dial, cancel := context.WithCancel(c.ctx)
	running := &dialer{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	c.dialers[fmt.Sprintf("example/undecided:0@%d", len(c.dialers))] = running
	var peer sync.WaitGroup
	t.Cleanup(func() {
		stop()
		cancel()
		close(trust.decide)
		<-running.done
		_ = peerHub.Close()
		_ = hub.Close()
		peer.Wait()
	})
	// the first request must be queued even if Serve has not been scheduled yet, since sending it again takes the bubble's clock
	peerHub.Listen()
	peer.Go(func() { _ = responder.Serve(serving, func(*ike.Session, ike.Accepted) {}) })
	go func() {
		defer close(running.done)
		_, _ = ike.InitiateContext(dial, ike.PeerConfig{
			Local: local, LocalPrivateKeys: signers, Remote: remote, RemotePublicKeys: []trustdoc.DeviceVerifier{testVerifier(public)},
			RemoteAddr: net.IPv4(127, 0, 0, 1), RemotePort: peerHub.LocalAddr().(*net.UDPAddr).Port, Hub: hub,
		})
	}()
	<-trust.asked
}

// undecidedTrust is quietTrust answering only once decide closes, and asked gets a value as it is first asked
type undecidedTrust struct {
	quietTrust
	asked, decide chan struct{}
}

func (u undecidedTrust) Keys(id identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	select {
	case u.asked <- struct{}{}:
	default:
	}
	<-u.decide
	return u.quietTrust.Keys(id)
}

func TestHandshakeTakesNoneOfTheBubblesClock(t *testing.T) {
	// one P is where the first request most often comes before the responder's goroutine has run
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for range 100 {
		bubble.Run(func(t *testing.T) {
			c := closingClient(t)
			start := time.Now()
			quietSession(t)
			quiet := time.Since(start)
			cancelInAuth(t, c)
			if canceled := time.Since(start) - quiet; quiet != 0 || canceled != 0 {
				t.Fatalf("the quiet session's handshake took %s and the canceled dial's %s of the bubble's clock, want none", quiet, canceled)
			}
		})(t)
	}
}

// yieldBudget is the real time a caller has to register. A table of stops ends at its first failure, so that waits of this
// length do not add up past go test's timeout.
const yieldBudget = 5 * time.Second

// yieldBounds gives channels that each close yieldBudget of real time after they are taken. They and their timers are made
// outside every bubble, whose clock stands while a goroutine of it waits for a mutex.
var yieldBounds = make(chan (<-chan struct{}))

func init() {
	go func() {
		for {
			bound := make(chan struct{})
			yieldBounds <- bound
			time.AfterFunc(yieldBudget, func() { close(bound) })
		}
	}()
}

// waitForYield waits for lockAhead's call of waitCut as it registers, and holding reloadMu keeps the registration there.
func waitForYield(c *Client) error {
	registered := make(chan struct{})
	c.waitMu.Lock()
	if c.yields > 0 {
		close(registered)
	} else {
		cut := c.waitCut
		c.waitCut = func() {
			c.waitCut = cut
			if cut != nil {
				cut()
			}
			close(registered)
		}
	}
	c.waitMu.Unlock()
	select {
	case <-registered:
	case <-<-yieldBounds:
	}
	c.waitMu.Lock()
	defer c.waitMu.Unlock()
	if c.yields != 1 {
		return fmt.Errorf("saw %d registrations, want one", c.yields)
	}
	return nil
}

func TestWaitForYieldRequiresOneRegistration(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var c Client
		c.reloadMu.Lock()
		locked := make(chan struct{})
		go func() {
			defer close(locked)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
		}()
		unregistered := waitForYield(&c)
		c.waitMu.Lock()
		c.yields = 2
		c.waitMu.Unlock()
		multiple := waitForYield(&c)
		c.reloadMu.Unlock()
		<-locked
		if unregistered == nil {
			t.Error("observed a registration of a caller that took reloadMu without one")
		}
		if multiple == nil {
			t.Error("accepted two registrations, want exactly one")
		}
	})(t)
}

// lateCaller is the real time a caller of lockAhead takes to run, as one the host leaves off its CPUs does
const lateCaller = 100 * time.Millisecond

func TestWaitForYieldOutwaitsALateCaller(t *testing.T) {
	// made outside the bubble, so the caller's wait for it holds the bubble's clock still
	run := make(chan struct{})
	time.AfterFunc(lateCaller, func() { close(run) })
	bubble.Run(func(t *testing.T) {
		var c Client
		c.reloadMu.Lock()
		cuts := 0
		c.waitCut = func() { cuts++ }
		start := time.Now()
		locked := make(chan struct{})
		go func() {
			defer close(locked)
			<-run
			c.lockAhead()
			c.reloadMu.Unlock()
		}()
		err := waitForYield(&c)
		took := time.Since(start)
		c.reloadMu.Unlock()
		if err != nil {
			t.Errorf("could not observe the late caller (%v)", err)
		}
		if took != 0 {
			t.Errorf("the wait moved the bubble's clock by %s", took)
		}
		<-locked
		if cuts != 1 {
			t.Errorf("the caller ended the pass wait it found %d times, want once", cuts)
		}
	})(t)
}

// these cases cover at most one filter request per reload
// the stop waits for the verb it finds under way, closes the sessions left and waits for a dial canceled in its IKE_AUTH, all inside unitStop
// behind a verb it closes them at the grace alone, and with nobody before it, it waits for a next send the cap holds
// each session has a liveness check its quiet peer leaves unanswered, the first's next send the latest the cap holds as the verb begins, and the second's check starts up to 14 seconds after the first's, so its next send falls at any point of the stop
// the userspace exit's wait for its handshakes begins at the signal, beside all of it
// a reload that waits for a pass of the reconciler adds nothing: the stop ends that wait, and a reload left pending ends with the stop
// A Down that acquires reloadMu between MarkStopping and BeginStop closes at the grace alone.
// a down the stop finds closing its sessions ends each close at its grace from then on, so what is left of a reload the
// reconciler confirmed behind that down fits as well
// what is left of a reload the reconciler confirmed begins once the stop has, and leaves the dialers to the stop, so it fits
// behind a redial the stop finds under way too
func TestStopAndTheVerbBeforeItEndInsideTheUnitsStopTime(t *testing.T) {
	const (
		ordinary = deleteGrace + deleteWaitCap + canceledAuth
		// behindReload is the filter of the reload, the sessions it no longer admits beside the dial it cancels, and the stop's own closes and dials
		behindReload = borderReloadTimeout + max(deleteGrace, canceledAuth) + deleteGrace + canceledAuth
		// insideDown is the down's close at its grace, the dial it cancels and the filter of the reload behind it, which
		// finds no session and no dial left
		insideDown = deleteGrace + canceledAuth + borderReloadTimeout
		// confirmedAtStop is the filter of the reload, the sessions it no longer admits, and the stop's own closes and dials
		confirmedAtStop = borderReloadTimeout + deleteGrace + deleteGrace + canceledAuth
		// insideRedial is the redial's close ahead of that
		insideRedial = deleteGrace + confirmedAtStop
	)
	unjudged := func() *reloadRun { return &reloadRun{path: "ranet3.toml", asked: time.Now()} }
	// steps runs a reload under reloadMu from its antispoof filter on, as one asked and one left pending both do
	// what is left of one the reconciler confirmed begins behind the stop where the stop has begun, as conclude reads it
	steps := func(c *Client) {
		run := &reloadRun{behindStop: c.stopBegun.Load()}
		// the changed filter reads back as its bound runs out
		time.Sleep(borderReloadTimeout)
		closes := c.sessions.sweep(nil, func() {
			c.sessions.trust = trustFunc(func(identity.Identity) (ed25519.PublicKey, error) { return nil, errors.New("no such node") })
		})
		awaitDropped := c.resyncPeers(run)
		closes()
		awaitDropped()
	}
	behindRedial := func(t *testing.T, rest func(*Client), apart time.Duration) time.Duration {
		return stopAheadOfRest(t, true, rest, apart)
	}
	behindNobody := func(t *testing.T, rest func(*Client), apart time.Duration) time.Duration {
		return stopAheadOfRest(t, false, rest, apart)
	}
	for _, test := range []struct {
		name string
		// verb does what the verb does while it holds reloadMu, nil where the stop finds none
		verb func(c *Client)
		// dials is whether the verb cancels a dial in its IKE_AUTH, and leaves whether it closes every session and dial itself
		dials, leaves bool
		// down has a down ask for the node while the verb holds it, ahead of the stop
		down bool
		most time.Duration
		// waits leaves the node as the stop finds it where a reload waits for the reconciler, which never answers
		waits func(c *Client)
		// inside, where set, has the stop begin before verb does, with verb as the rest of a reload the reconciler confirmed:
		// apart into the close of a down or a redial that holds the node, or with nobody holding it, and the time counts
		// from the stop's begin
		inside func(t *testing.T, rest func(*Client), apart time.Duration) time.Duration
	}{
		{"nobody", nil, false, false, false, ordinary, nil, nil},
		{"a redial", func(c *Client) { c.sessions.closeMatching("example/first", false) }, false, false, false, deleteGrace + deleteGrace + canceledAuth, nil, nil},
		{"a down", func(c *Client) {
			since := time.Now()
			c.downSince.Store(&since)
			c.leave()
		}, true, true, false, ordinary, nil, nil},
		{"a reload", steps, true, false, false, behindReload, nil, nil},
		// the down reads that the stop has begun, so what it closes takes no longer than the stop's own closes would have
		{"a reload left pending in its remaining steps and a down queued behind it", steps, true, false, true, behindReload, nil, nil},
		// the reconciler confirmed the pending reload while the down held the node, so its remaining steps run behind the down
		{"a down under way and the remaining steps of a reload confirmed behind it", steps, true, true, false, insideDown, nil, stopInsideDown},
		// those steps begin once the stop has, so they stop no dialer, and the stop's own closes follow them
		{"the remaining steps of a reload confirmed as the stop begins", steps, true, false, false, confirmedAtStop, nil, behindNobody},
		// the reconciler confirmed the pending reload while the redial held the node, so its remaining steps run behind the redial
		{"a redial under way and the remaining steps of a reload confirmed behind it", steps, true, false, false, insideRedial, nil, behindRedial},
		// the reload holds reloadMu in its wait, so the stop waited for a verb and closes at the grace alone
		{"a reload in its wait for a pass", nil, false, false, false, deleteGrace + canceledAuth, func(c *Client) {
			waiting := make(chan struct{})
			go func() {
				c.reloadMu.Lock()
				defer c.reloadMu.Unlock()
				wait, done, _ := c.passBudget(time.Now())
				close(waiting)
				<-wait.Done()
				done()
				c.hold(unjudged(), make(chan error))
			}()
			<-waiting
		}, nil},
		{"a reload left pending", nil, false, false, false, ordinary, func(c *Client) {
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			c.hold(unjudged(), make(chan error))
		}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.most >= unitStop {
				t.Fatalf("a stop behind %s takes up to %s, not under the %s of the service units", test.name, test.most, unitStop)
			}
			var longest time.Duration
			for apart := time.Duration(0); apart <= fourthSend; apart += time.Second {
				if !t.Run(fmt.Sprint(apart), bubble.Run(func(t *testing.T) {
					var took time.Duration
					if test.inside != nil {
						took = test.inside(t, test.verb, apart)
					} else {
						took = stopBehind(t, test.verb, test.waits, test.dials, test.leaves, test.down, apart)
					}
					if took > test.most {
						t.Errorf("the stop and what it found took %s, want %s at most", took, test.most)
					}
					longest = max(longest, took)
				})) {
					break
				}
			}
			if !t.Failed() && longest != test.most {
				t.Errorf("the longest took %s, want one that reaches the bound of %s", longest, test.most)
			}
		})
	}
}

// stopBehind measures the verb and the stop together. In the Down case the test
// orders MarkStopping, Down's closes and BeginStop so the bubble clock can run.
func stopBehind(t *testing.T, verb, waits func(*Client), dials, leaves, down bool, apart time.Duration) time.Duration {
	t.Helper()
	c, first := closingClient(t), quietSession(t)
	setServingConfig(c, &config.Config{})
	if verb != nil {
		if _, adopted := c.sessions.adoptPreferred(t, "example/first:0@0", first, true, nil); !adopted {
			t.Fatal("the first session was not adopted")
		}
	}
	if dials {
		cancelInAuth(t, c)
	}
	first.Probe()
	ran := make(chan time.Duration, 1)
	start := time.Now().Add(fourthSend - (deleteGrace + deleteWaitCap - deleteAnswerMargin))
	go func() {
		time.Sleep(time.Until(start))
		if verb != nil {
			c.reloadMu.Lock()
			verb(c)
		}
		ran <- time.Since(start)
	}()
	time.Sleep(apart)
	second := quietSession(t)
	second.Probe()
	took := <-ran
	if !leaves {
		cancelInAuth(t, c)
		if _, adopted := c.sessions.adoptPreferred(t, "example/second:0@0", second, true, nil); !adopted {
			t.Fatal("the second session was not adopted")
		}
	}
	if waits != nil {
		waits(c)
	}
	went := make(chan error, 1)
	var downWait error
	if down {
		c.stateDir = t.TempDir()
		go func() {
			_, err := c.Down(context.Background())
			went <- err
		}()
		downWait = waitForYield(c)
	}
	stop := time.Now()
	limit := time.NewTimer(unitStop)
	defer limit.Stop()
	begun := make(chan struct{})
	c.MarkStopping()
	if down {
		c.reloadMu.Unlock()
		if downWait != nil {
			t.Errorf("could not observe Down behind the reload (%v)", downWait)
		}
		select {
		case err := <-went:
			if err != nil || c.downSince.Load() == nil {
				t.Errorf("the down before BeginStop answered %v with the node down %t, want success with the node down", err, c.downSince.Load() != nil)
			}
		case <-limit.C:
			t.Fatalf("Down did not return within %s of MarkStopping", unitStop)
		}
	}
	go func() {
		defer close(begun)
		c.BeginStop()
	}()
	if verb != nil && !down {
		err := waitForYield(c)
		c.reloadMu.Unlock()
		if err != nil {
			t.Errorf("could not observe BeginStop behind the verb (%v)", err)
		}
	}
	select {
	case <-begun:
	case <-<-yieldBounds:
		// the bubble ends only once the reload's wait has, which BeginStop did not interrupt
		c.waitMu.Lock()
		if c.waitCut != nil {
			c.waitCut()
		}
		c.waitMu.Unlock()
		<-begun
		t.Fatalf("BeginStop did not return within %s of real time", yieldBudget)
	}
	if waits != nil {
		c.reloadMu.Lock()
		pending, status := c.pending != nil, c.lateReload.Load()
		c.reloadMu.Unlock()
		if pending || status == nil || status.State != control.ReloadRefused {
			t.Errorf("the stop left a reload pending %t and the status %+v, want the reload ended with the stop", pending, status)
		}
	}
	c.stopDialers()
	if closed, want := c.leave(), !leaves && !down; (len(closed) == 1) != want {
		t.Errorf("the stop closed %v, want the second session %v", closed, want)
	}
	return took + time.Since(stop)
}

// stopInsideDown is how long, from the stop's begin, a down takes that the stop finds closing its sessions, together with
// rest, which runs behind the down as what is left of a reload the reconciler confirmed while the down held the node, and
// with the stop's own closes
// the stop begins apart into the down, whose session has its next send the latest the cap holds as the down begins
func stopInsideDown(t *testing.T, rest func(*Client), apart time.Duration) time.Duration {
	t.Helper()
	c, first := closingClient(t), quietSession(t)
	setServingConfig(c, &config.Config{})
	if _, adopted := c.sessions.adoptPreferred(t, "example/first:0@0", first, true, nil); !adopted {
		t.Fatal("the first session was not adopted")
	}
	cancelInAuth(t, c)
	first.Probe()
	time.Sleep(fourthSend - (deleteGrace + deleteWaitCap - deleteAnswerMargin))
	c.reloadMu.Lock()
	went := make(chan struct{})
	go func() {
		defer close(went)
		since := time.Now()
		c.downSince.Store(&since)
		c.leave()
	}()
	time.Sleep(apart)
	stop := time.Now()
	// the bubble's clock stands while BeginStop waits for the lock, and the down's closes need it to run, so the stop does here
	// what BeginStop does ahead of that wait, as TestStopHurriesADownItFindsUnderWayBeforeItWaitsForTheNode holds it to
	c.MarkStopping()
	c.sessions.hurry()
	<-went
	// Model the confirmed reload resuming before BeginStop.
	rest(c)
	c.reloadMu.Unlock()
	c.BeginStop()
	c.stopDialers()
	if closed := c.leave(); len(closed) != 0 {
		t.Errorf("the stop closed %v behind a down, want none left", closed)
	}
	return time.Since(stop)
}

// stopAheadOfRest is how long, from the stop's begin, the stop takes together with rest, what is left of a reload the
// reconciler confirmed, which begins once the stop has
// with redial a redial holds the node as the stop begins, apart into its close, and the reconciler confirmed the reload
// meanwhile, so rest runs behind the redial
// rest finds a session to refuse and a dial in its IKE_AUTH, and the stop's own closes find one session and one dial more
func stopAheadOfRest(t *testing.T, redial bool, rest func(*Client), apart time.Duration) time.Duration {
	t.Helper()
	c := closingClient(t)
	setServingConfig(c, &config.Config{})
	for _, path := range []string{"example/first:0@0", "example/second:0@0"} {
		sess := quietSession(t)
		if _, adopted := c.sessions.adoptPreferred(t, path, sess, true, nil); !adopted {
			t.Fatalf("the session at %s was not adopted", path)
		}
		sess.Probe()
	}
	cancelInAuth(t, c)
	c.reloadMu.Lock()
	went := make(chan struct{})
	go func() {
		defer close(went)
		if redial {
			c.sessions.closeMatching("example/first", false)
		}
	}()
	time.Sleep(apart)
	stop := time.Now()
	// the bubble's clock stands while BeginStop waits for the lock, and the redial's close needs it to run, so the stop does here
	// what BeginStop does ahead of that wait
	c.MarkStopping()
	c.sessions.hurry()
	<-went
	// Model the confirmed reload resuming before BeginStop.
	rest(c)
	took := time.Since(stop)
	// the session the reload still admits and the dial the stop finds beside the first are made behind the sweep, which
	// would have refused the session, and their handshakes are no part of the stop
	last := quietSession(t)
	if _, adopted := c.sessions.adoptPreferred(t, "example/third:0@0", last, true, nil); !adopted {
		t.Fatal("the session the reload still admits was not adopted")
	}
	last.Probe()
	cancelInAuth(t, c)
	resumed := time.Now()
	c.reloadMu.Unlock()
	c.BeginStop()
	c.stopDialers()
	if closed := c.leave(); len(closed) != 1 {
		t.Errorf("the stop closed %v, want the one session the reload still admits", closed)
	}
	return took + time.Since(resumed)
}

// a stop hurries the closes before it waits for the node: a close of a down it finds in the wait of a node leaving the mesh
// ends there, a close that down begins afterwards ends at the grace, and so do the stop's own
func TestStopHurriesADownItFindsUnderWayBeforeItWaitsForTheNode(t *testing.T) {
	c := closingClient(t)
	var ended []string
	c.sessions.close = func(*ike.Session) { ended = append(ended, "at the grace") }
	leaving := make(chan struct{})
	c.sessions.leave = func(*ike.Session) {
		close(leaving)
		// the wait past the grace, which the stop alone ends here
		<-c.sessions.hurrying
		ended = append(ended, "cut short")
	}
	closing := func() {
		c.sessions.live["example/quiet:0@0"] = &liveSession{session: &ike.Session{}}
		c.sessions.closeAll()
	}
	c.reloadMu.Lock()
	held := true
	// a stop that hurries nothing leaves the down's close in its wait, which ends with the test
	t.Cleanup(func() {
		c.sessions.hurry()
		if held {
			c.reloadMu.Unlock()
		}
	})
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		closing()
	}()
	awaited(t, "the down's close to reach its wait", leaving)
	begun := make(chan struct{})
	go func() {
		defer close(begun)
		c.BeginStop()
	}()
	awaited(t, "the stop to end the down's close while the down holds the node", closed)
	closing()
	c.reloadMu.Unlock()
	held = false
	awaited(t, "the stop to return once the down has", begun)
	closing()
	if want := []string{"cut short", "at the grace", "at the grace"}; !slices.Equal(ended, want) {
		t.Errorf("the down's two closes and the stop's ended %q, want %q", ended, want)
	}
}

// a down queued for the node gets it with the stop begun and the stop's own wait for the node still to come, and closes its
// sessions at the grace: the cancel that ends the daemon's run marks the stop at once, and BeginStop follows on a goroutine
// the verb the down waited for took its own time, and the wait of a node leaving the mesh on top of it would pass the stop's bound
func TestDownThatGetsTheNodeOnceTheStopHasBegunClosesAtTheGrace(t *testing.T) {
	c := closingClient(t)
	c.stateDir = t.TempDir()
	setServingConfig(c, &config.Config{})
	var ended []string
	c.sessions.close = func(*ike.Session) { ended = append(ended, "at the grace") }
	c.sessions.leave = func(*ike.Session) { ended = append(ended, "leaving") }
	c.sessions.live["example/quiet:0@0"] = &liveSession{session: &ike.Session{}}
	c.reloadMu.Lock()
	went := make(chan error, 1)
	go func() {
		_, err := c.Down(context.Background())
		went <- err
	}()
	registration := waitForYield(c)
	c.MarkStopping()
	c.reloadMu.Unlock()
	if registration != nil {
		t.Errorf("could not observe Down before MarkStopping (%v)", registration)
	}
	if err := awaited(t, "the down's answer", went); err != nil || c.downSince.Load() == nil {
		t.Fatalf("the down answered %v with the node down %t", err, c.downSince.Load() != nil)
	}
	within(t, "the stop behind the down", c.BeginStop)
	if want := []string{"at the grace"}; !slices.Equal(ended, want) {
		t.Errorf("the down that got the node behind a stop begun ended its session %q, want %q", ended, want)
	}
}
