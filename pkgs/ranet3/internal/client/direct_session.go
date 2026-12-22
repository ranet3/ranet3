// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// directSession is the part of a direct session its liveSession holds
type directSession struct {
	attempt *directAttempt
}

// directSpeaker has the calls direct sessions make on the speaker
type directSpeaker interface {
	// HostRouteExcludingHandoff returns the host route to addr that needs no direct session, which is there while one is preferred as well
	HostRouteExcludingHandoff(addr netip.Addr) (babel.RouteStat, bool)
	// AddDirectPeer makes peer a neighbor that brings routes to the addresses remote's node owns alone
	AddDirectPeer(peer *netstack.Peer, remote identity.Identity) directHandle
}

// directHandle has the calls on such a neighbor, which its caller makes one at a time
type directHandle interface {
	// Close may come more than once
	Close()
	// MarkLinkUp has the neighbor's routes wait for a new sign of life on the link and not for its last loss
	MarkLinkUp()
}

// directPath names the direct sessions of local with peer, whichever endpoints and family each has, so no configured session goes by it
func directPath(peer, local identity.Identity) string {
	return identity.Path(peer.Node(), local.Node())
}

// serve runs sess, which a led to, until it ends, and calls settle once the set took or refused it
func (d *direct) serve(ctx context.Context, a *directAttempt, sess *ike.Session, local, peer identity.Identity, dialed bool, settle func()) {
	path := directPath(peer, local)
	// both ends prefer it, so the newest one of the two nodes stays, on whichever link
	live := &liveSession{session: sess, preferred: true, dialed: dialed, peer: peer, local: local, key: sess.PeerKey(), direct: &directSession{attempt: a}}
	err := d.client.serve(ctx, sess, sess.Child(), served{
		path: path, dialed: dialed,
		adopt: func(pmtu *pathDriver, dropped, receiveDone <-chan struct{}, attach func() func()) (func(), bool) {
			defer settle()
			live.pmtu, live.dropped, live.receiveDone = pmtu, dropped, receiveDone
			return d.client.sessions.take(path, live, time.Time{}, attach)
		},
		register: func(peer *netstack.Peer) func() {
			handle := d.speaker.AddDirectPeer(peer, live.peer)
			handle.MarkLinkUp()
			// take returns only once the session before this one closed, and the exchange does not wait for that
			settle()
			return handle.Close
		},
	})
	if !errors.Is(err, errSessionEstablished) && ctx.Err() == nil {
		slog.Log(ctx, endLevel(err), fmt.Sprintf("peer %s: %v", path, err))
	}
}

var (
	errConfiguredHeld = errors.New("a configured session with its node is held")
	errAttemptOver    = errors.New("its attempt is over")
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
