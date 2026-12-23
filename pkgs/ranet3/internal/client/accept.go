// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// acceptPeers answers peers that dial us until ctx ends or the hub's socket is gone
// the count is the answered sessions ctx ended while the node kept running, each closed with a Delete
func (c *Client) acceptPeers(ctx context.Context) (int, error) {
	cfg := c.config()
	crypto := cfg.Crypto()
	responder, err := ike.NewResponder(ike.ResponderConfig{
		Hub:              c.hub,
		Local:            cfg.LocalFamilies(),
		LocalPrivateKeys: c.privateKeys,
		Trust:            liveTrust{c},
		Aliases:          func() ike.Aliases { return c.config().Auth.Aliases },
		RekeyTiming:      crypto.Timing(),
		Suites:           c.suites,
		Events:           c.ikeEvent,
		CookieAnswers:    &c.cookieAnswers,
		TaggedRequests:   c.sessions.direct.taggedRequests(),
		InitialContact:   c.sessions.contact,
	})
	if err != nil {
		return 0, err
	}
	var serving sync.WaitGroup
	var closed atomic.Int64
	err = responder.Serve(ctx, func(sess *ike.Session, accepted ike.Accepted) {
		// a handshake that finished after link.listen went off or the responder was stopped is told the SA is gone
		if ctx.Err() != nil || !c.subsystemRunning(control.SubsystemResponder) {
			// under serving
			// the Delete waits out its own grace
			serving.Go(func() { closeSession(sess) })
			return
		}
		serving.Go(func() {
			err := c.serveSession(ctx, sess, sess.Child(), accepted.Local, accepted.Peer, accepted.Key, false)
			// serveSession ends a session its ctx ended with a Delete
			// it does the same for a dialer a reload dropped
			if errors.Is(err, context.Canceled) && c.ctx.Err() == nil {
				closed.Add(1)
			}
			// a dialer of this node's that stood down behind the session dials again at once under the lists in force
			if errors.Is(err, ike.ErrPRFUnlisted) || errors.Is(err, ike.ErrPQUnmet) || errors.Is(err, ike.ErrAuthUnmet) {
				c.wakeDialers(c.matchingDialers(identity.Path(accepted.Peer, accepted.Local), false))
			}
			// losing to a session the other end also prefers is ordinary on a full mesh
			if err != nil && !errors.Is(err, errSessionEstablished) && ctx.Err() == nil {
				slog.Log(ctx, endLevel(err), fmt.Sprintf("peer %s: %v", identity.Path(accepted.Peer, accepted.Local), err))
			}
		})
	})
	serving.Wait()
	if ctx.Err() != nil {
		return int(closed.Load()), ctx.Err()
	}
	return int(closed.Load()), err
}

// liveTrust is the trust document in force, read on each question so the next handshake after a reload answers to the document it stored
// any node in it may dial us, as in ranet's own reconcile, and the config's peers list says only who we dial
type liveTrust struct{ c *Client }

func (t liveTrust) Keys(id identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	return indexTrust{t.c.index()}.Keys(id)
}

// indexTrust is one version of the trust document
type indexTrust struct{ x *trustdoc.Index }

func (t indexTrust) Keys(id identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	keys, err := t.x.Keys(id)
	if err != nil || id == id.Node() {
		return keys, 0, err
	}
	targets := t.x.Targets(id)
	if len(targets) == 0 {
		return nil, 0, fmt.Errorf("trust: endpoint %s has no target", id)
	}
	return keys, config.Family(targets[0].Family), nil
}
