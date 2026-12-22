// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	// registerWait bounds how long a session waits for its registration, which holds is asked for each registerPoll
	// a packet can take 56 seconds to stop circling between two nodes that disagree on the owner of its destination
	registerWait = time.Minute
	registerPoll = time.Second
	// routeWait is how long after its registration a session can stay without a route
	// a lost first update comes again with the periodic one after 15 seconds by default
	routeWait = 20 * time.Second
	// directHello has a silent loss of the link found in 7 seconds, whatever interval the configuration has for other sessions
	directHello = 2 * time.Second
	// a session ends after idleReadings in a row, one each payloadEvery, found no payload, which is up to one payloadEvery past ten minutes without any
	payloadEvery = time.Minute
	idleReadings = 10
)

// directSession is the part of a direct session its liveSession holds
type directSession struct {
	attempt *directAttempt
	peer    *netstack.Peer
	// neighbor is nil until the session is registered, and the set's mu guards it
	neighbor directHandle
	// down is whether its link was down at the last look, under the set's mu
	down bool
	// carries is whether payload its peer sends reaches the mesh, from its registration until a trust document forbids it
	carries atomic.Bool
	// received is whether the session brought such a packet since the last look, and used whether one passed at all, in either direction
	received, used atomic.Bool
}

// directSpeaker has the calls direct sessions make on the speaker
type directSpeaker interface {
	// HostRouteExcludingHandoff returns the host route to addr that needs no direct session, which is there while one is preferred as well
	HostRouteExcludingHandoff(addr netip.Addr) (babel.RouteStat, bool)
	// SetDirectOwners has the speaker take the addresses each node owns from x, and drops what routes that takes away before it returns
	SetDirectOwners(local identity.Identity, x *trustdoc.Index)
	// AddDirectPeer makes peer a neighbor that brings routes to the addresses remote's node owns alone
	AddDirectPeer(peer *netstack.Peer, remote identity.Identity) directHandle
}

// directHandle has the calls on such a neighbor
type directHandle interface {
	// Close may come more than once
	Close()
	// SetHelloInterval sends a Hello on the caller's goroutine
	SetHelloInterval(interval time.Duration) error
	// HoldsOwnedRoute reports whether the neighbor's session brought a route to an address its node owns that is finite and has not expired, in use or not
	HoldsOwnedRoute() bool
	// Unselect takes its routes out of use at once, after babel.LinkDown until the link proves itself again, and after babel.SessionForbidden until the session ends
	// it may come after Close and touches nothing then
	Unselect(loss babel.LinkLoss)
	// MarkLinkUp has the neighbor's routes wait for a new sign of life on the link and not for its last loss
	MarkLinkUp()
}

// babelSpeaker is the speaker of a node as its direct sessions call it
type babelSpeaker struct{ *babel.Speaker }

func (s babelSpeaker) AddDirectPeer(peer *netstack.Peer, remote identity.Identity) directHandle {
	return s.Speaker.AddDirectPeer(peer, remote)
}

// directPath names the direct sessions of local with peer, whichever endpoints and family each has, so no configured session goes by it
func directPath(peer, local identity.Identity) string {
	return identity.Path(peer.Node(), local.Node())
}

// serve runs sess, which a led to, until it ends, and calls settle once the set took or refused it
func (d *direct) serve(ctx context.Context, a *directAttempt, sess *ike.Session, local, peer identity.Identity, dialed bool, settle func()) {
	path := directPath(peer, local)
	// both ends prefer it, so the newest one of the two nodes stays, on whichever link
	direct := &directSession{attempt: a}
	live := &liveSession{session: sess, preferred: true, dialed: dialed, peer: peer, local: local, key: sess.PeerKey(), direct: direct}
	err := d.client.serve(ctx, sess, sess.Child(), served{
		path: path, dialed: dialed,
		adopt: func(pmtu *pathDriver, dropped, receiveDone <-chan struct{}, attach func() func()) (func(), bool) {
			defer settle()
			live.pmtu, live.dropped, live.receiveDone = pmtu, dropped, receiveDone
			return d.client.sessions.take(path, live, time.Time{}, attach)
		},
		register: func(peer *netstack.Peer) func() {
			direct.peer, d.peers[peer] = peer, direct
			d.register(live)
			// take returns only once the session before this one closed, and neither the exchange nor the wait for a route waits for that
			settle()
			d.working.Go(func() { d.watch(path, live) })
			return func() {
				if direct.neighbor != nil {
					direct.neighbor.Close()
				}
			}
		},
	})
	set := d.client.sessions
	set.mu.Lock()
	delete(d.peers, direct.peer)
	set.mu.Unlock()
	if !errors.Is(err, errSessionEstablished) && ctx.Err() == nil {
		slog.Log(ctx, endLevel(err), fmt.Sprintf("peer %s: %v", path, err))
	}
}

// register makes the peer of live a neighbor of the speaker unless something holds that back, and reports whether it is one
// the set's mu is held
func (d *direct) register(live *liveSession) bool {
	direct := live.direct
	if direct.neighbor == nil && (d.holds == nil || !d.holds(live.peer.Node())) {
		// carries lets the first packet through, so this comes ahead of it
		direct.peer.SetDirect()
		direct.neighbor = d.speaker.AddDirectPeer(direct.peer, live.peer)
		if direct.down {
			direct.neighbor.Unselect(babel.LinkDown)
		} else {
			direct.neighbor.MarkLinkUp()
		}
		direct.carries.Store(true)
	}
	return direct.neighbor != nil
}

// watch registers live, which holds path, and ends it where it waits for that too long, has no route in time or carries nothing for ten minutes
func (d *direct) watch(path string, live *liveSession) {
	set, direct, over := d.client.sessions, live.direct, live.session.Mux().Done()
	after := func(wait time.Duration) bool {
		select {
		case <-over:
			return false
		case <-time.After(wait):
			return true
		}
	}
	for waited := time.Duration(0); ; waited += registerPoll {
		set.mu.Lock()
		// one that lost the path leaves the neighbor to the session that took it
		registered := set.live[path] == live && d.register(live)
		set.mu.Unlock()
		if registered {
			break
		}
		if waited == registerWait {
			d.drop(path, live, handoff.Dropped)
			return
		}
		if !after(registerPoll) {
			return
		}
	}
	if err := direct.neighbor.SetHelloInterval(directHello); err != nil {
		slog.Warn(fmt.Sprintf("peer %s: %v", path, err))
	}
	if !after(routeWait) {
		return
	}
	if !direct.neighbor.HoldsOwnedRoute() {
		slog.Info(fmt.Sprintf("peer %s: no route over the link after %s, closing the session", path, routeWait))
		d.drop(path, live, handoff.Unused)
		return
	}
	for idle, wait := 0, payloadEvery-routeWait; idle < idleReadings; wait = payloadEvery {
		if !after(wait) {
			return
		}
		if idle++; d.carried(direct) {
			idle = 0
		}
	}
	slog.Info(fmt.Sprintf("peer %s: nothing used the link for %s, closing the session", path, idleReadings*payloadEvery))
	set.mu.Lock()
	how := d.alone(live)
	set.mu.Unlock()
	d.drop(path, live, how)
}

// receives is the direct session of peer, and nil where peer has another one
func (d *direct) receives(peer *netstack.Peer) *directSession {
	if d == nil {
		return nil
	}
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	return d.peers[peer]
}

// carried reports whether payload passed since its last call
func (d *direct) carried(direct *directSession) bool {
	sent := d.takePayload != nil && d.takePayload(direct.peer)
	carried := direct.received.Swap(false) || sent
	if carried {
		direct.used.Store(true)
	}
	return carried
}

// alone is how live ended where nothing but itself or its peer ended it
// one that still waited for its registration could carry nothing, so its end says nothing of the link
// the set's mu is held
func (d *direct) alone(live *liveSession) handoff.Ending {
	switch {
	case live.direct.neighbor == nil:
		return handoff.Dropped
	case d.carried(live.direct) || live.direct.used.Load():
		return handoff.Used
	}
	return handoff.Unused
}

// drop closes live where it still holds path, and has the table count its end as how
func (d *direct) drop(path string, live *liveSession, how handoff.Ending) {
	set := d.client.sessions
	set.mu.Lock()
	d.ended(live, how)
	set.mu.Unlock()
	set.closeHeld(path, live.session)
}

var (
	errConfiguredHeld = errors.New("a configured session with its node is held")
	errAttemptOver    = errors.New("its attempt is over")
	// errUnregistered is why payload of a direct session is dropped that is no neighbor yet or that a trust document forbids
	errUnregistered = errors.New("a direct session that may not carry payload")
)

// admit ends the attempt that led to live as the set is to take live, and says why it may not
// the set's mu is held
func (d *direct) admit(live *liveSession) error {
	a := live.direct.attempt
	if a.why != notStopped {
		return errAttemptOver
	}
	if d.client.sessions.configured(live.peer.Node()) {
		d.stop(a, byConfigured)
		return errConfiguredHeld
	}
	if a.held = d.table.Adopt(a.Attempt, false, d.now()); a.held == nil {
		return errAttemptOver
	}
	return nil
}

// ended has the table count the end of live
// the set's mu is held
func (d *direct) ended(live *liveSession, how handoff.Ending) {
	if live.direct != nil {
		d.table.End(live.direct.attempt.held, how, d.now())
	}
}

// silences has each session that x forbids carry nothing more in either direction, ahead of the publication of x, since neither a receive nor the choice of a route asks for the set's lock
// one whose close is under way is among them, whose packets come until its mux closes
// the set's mu is held
func (d *direct) silences(x *trustdoc.Index) {
	if d == nil || x == nil {
		return
	}
	set := d.client.sessions
	for _, live := range slices.Concat(slices.Collect(maps.Keys(set.closing)), slices.Collect(maps.Values(set.live))) {
		if live.direct == nil {
			continue
		}
		if a := live.direct.attempt; d.stands(x, live.session, live.peer.Node(), a.own, a.other) != nil {
			d.revokes(live)
		}
	}
}

// revokes has live, which a trust document or the lists in force forbid, carry nothing more in either direction, and tells the speaker once
// the set's mu is held
func (d *direct) revokes(live *liveSession) {
	if live.direct != nil && live.direct.carries.Swap(false) {
		live.direct.neighbor.Unselect(babel.SessionForbidden)
	}
}

// parts ends the registration of live, which the set no longer holds, so that nothing takes a route over it while its close waits for the peer
func (d *direct) parts(live *liveSession) {
	if live.direct != nil && live.direct.neighbor != nil {
		live.direct.neighbor.Close()
	}
}

// yield takes the direct session with node from the set and stops the attempt with it, since a configured session came, and returns that session for its close
// the set's mu is held
func (d *direct) yield(node identity.Identity) *liveSession {
	set := d.client.sessions
	path := directPath(node, d.self())
	live := set.live[path]
	if live != nil {
		set.retire(path, live)
	}
	for _, a := range d.attempts {
		if a.Node == node && a.Answer == handoff.Addresses && a.held == nil {
			d.stop(a, byConfigured)
		}
	}
	return live
}
