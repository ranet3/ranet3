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
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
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
		for i, at := range []time.Duration{deleteGrace + deleteWaitCap - deleteAnswerMargin, 5 * time.Second, 0} {
			sess := &ike.Session{}
			next[sess] = at
			set.live[string(rune('a'+i))] = &liveSession{session: sess}
		}
		set.leave = func(sess *ike.Session) {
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

const (
	// secondSend, thirdSend and fourthSend are when a request unanswered since it started goes out again, its fifth send 16 seconds after the fourth
	secondSend, thirdSend, fourthSend = 2 * time.Second, 6 * time.Second, 14 * time.Second
	// sinceSend is how long past a send a test closes
	sinceSend = 100 * time.Millisecond
	// replacedDeleteEnd is how long past its first send the Delete of a replaced IKE SA ends, its 2 sends unanswered
	replacedDeleteEnd = 6 * time.Second
	// canceledAuth is how long a dial canceled in its IKE_AUTH waits for the answer, ike's canceledAuthWait
	canceledAuth = 2 * time.Second
	// exitJoin is how long the userspace exit waits for its handshakes, egress/userspace's pendingHandshakeWait
	exitJoin = 2 * time.Second
	// earlierStop is the time the service units gave a stop before they gave 30 seconds, which a way back to such a unit leaves
	earlierStop = 15 * time.Second
)

// quietSession is a running session whose peer went quiet once its handshake was done, so no request it sends is answered
// a bubble that makes it runs its requests' schedule on the bubble's clock
func quietSession(t *testing.T) *ike.Session {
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

// closingClient is a client that holds sessions and runs nothing else
func closingClient(t *testing.T) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := &Client{ctx: ctx, events: events.New(), sessions: newSessionSet(), dialers: make(map[string]*dialer)}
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

// cancelInAuth has c run a dial whose IKE_AUTH its peer leaves unanswered, as one of c's dialers, and returns once the peer holds the request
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
	c.dialers["example/undecided:0@0"] = running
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

// the worst ordinary stop finds a redial closing a session, waits for it, closes the rest and waits for a dial canceled in its IKE_AUTH
// each session has a liveness check its quiet peer leaves unanswered, the redialed one's next send the latest the cap holds, and the other's check starts up to 14 seconds after it, so its next send falls at any point of the stop
// with the wait of the userspace exit counted behind all of it, though that one runs beside the closes, the sum stays inside the 15 seconds the service units gave before they gave 30
func TestRedialAndTheStopBehindItEndInsideTheEarlierStopTime(t *testing.T) {
	const most = deleteGrace + deleteGrace + deleteWaitCap + canceledAuth
	if most+exitJoin >= earlierStop {
		t.Fatalf("a redial and the stop behind it take up to %s, not under the %s of the earlier service units", most+exitJoin, earlierStop)
	}
	var longest time.Duration
	for apart := time.Duration(0); apart <= fourthSend; apart += time.Second {
		t.Run(fmt.Sprint(apart), bubble.Run(func(t *testing.T) {
			c, first := closingClient(t), quietSession(t)
			setServingConfig(c, &config.Config{})
			if _, adopted := c.sessions.adoptPreferred(t, "example/first:0@0", first, true, nil); !adopted {
				t.Fatal("the first session was not adopted")
			}
			first.Probe()
			redialed := make(chan time.Duration, 1)
			start := time.Now().Add(fourthSend - (deleteGrace + deleteWaitCap - deleteAnswerMargin))
			go func() {
				time.Sleep(time.Until(start))
				if _, err := c.Redial(context.Background(), "example/first", false); err != nil {
					t.Error(err)
				}
				redialed <- time.Since(start)
			}()
			time.Sleep(apart)
			second := quietSession(t)
			if _, adopted := c.sessions.adoptPreferred(t, "example/second:0@0", second, true, nil); !adopted {
				t.Fatal("the second session was not adopted")
			}
			second.Probe()
			took := <-redialed
			cancelInAuth(t, c)
			stop := time.Now()
			c.BeginStop()
			c.stopDialers()
			if closed := c.leave(); len(closed) != 1 {
				t.Errorf("the stop closed %v, want the second session alone", closed)
			}
			took += time.Since(stop)
			if took > most {
				t.Errorf("the redial and the stop behind it took %s, want %s at most", took, most)
			}
			longest = max(longest, took)
		}))
	}
	if !t.Failed() && longest != most {
		t.Errorf("the longest redial and stop behind it took %s, want one that reaches the %s they are bound by", longest, most)
	}
}
