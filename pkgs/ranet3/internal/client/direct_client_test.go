// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// a node that goes down ends its direct sessions and answers no exchange, and one that is back up asks and answers again
func TestDirectSessionsFollowDownAndUp(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		moves, other := m.nodes[0], m.nodes[1]
		logHandoff(t, moves.Client, other.Client)
		for _, n := range m.nodes {
			n.discovery = newDiscovery(n.Client)
			n.direct.transmit = func(_ netip.Addr, raw []byte) error { m.carry([][]byte{raw}); return nil }
			n.syncMesh()
			t.Cleanup(func() { n.stopDialers(); n.leave() })
		}
		synctest.Wait()
		moves.wants(other.in6())
		paired(t, moves, other)

		down := time.Now()
		moves.downSince.Store(&down)
		moves.leave()
		synctest.Wait()
		if moves.directWith(other.id) != nil || other.directWith(moves.id) != nil || moves.directRun != nil || moves.underWay() != 0 {
			t.Error("a direct session, an attempt or the loop of a node that went down is left")
		}
		answers := func() (count int) {
			for _, message := range m.sent() {
				if message.by == moves && message.answer {
					count++
				}
			}
			return count
		}
		answered := answers()
		for range 3 {
			other.wants(moves.in6())
			time.Sleep(time.Minute)
			synctest.Wait()
		}
		if got := answers(); got != answered || other.directWith(moves.id) != nil {
			t.Errorf("a node that is down gave %d answers", got-answered)
		}

		moves.sessions.open()
		moves.downSince.Store(nil)
		moves.syncMesh()
		moves.hold(t, relayPath, func(sealed [][]byte) error { m.carry(sealed); return nil })
		synctest.Wait()
		if got := answers(); got != answered {
			t.Errorf("a node that is up again answers %d requests that came before", got-answered)
		}
		time.Sleep(time.Hour)
		for _, asks := range []*directNode{other, moves} {
			asks.wants(m.nodes[0].in6(), m.nodes[1].in6())
			paired(t, moves, other)
			moves.direct.networkChanged()
			moves.sessions.closeHeld(directPath(other.id, moves.id), moves.directWith(other.id).session)
			synctest.Wait()
			if other.directWith(moves.id) != nil {
				t.Fatal("the other end keeps a session that was closed")
			}
			time.Sleep(time.Hour)
		}
	})(t)
}

// a reload hands the speaker the owners its new document names while the older one is still in force
func TestReloadHandsTheSpeakerTheNewOwners(t *testing.T) {
	alpha, _ := newLoopbackMesh(t)
	c := alpha.client
	before, held := c.index(), c.serving.Load().held
	document := held.Verified.Payload.Document
	document.Overlay = []string{"192.0.2.0/24"}
	signedSuccessor(t, alpha.cfg.Auth.Trust, held, document)
	speaker := &fakeSpeaker{}
	var inForce *trustdoc.Index
	c.sessions.direct.speaker = ownersSeen{speaker, func() { inForce = c.index() }}
	if err := c.ReloadFrom(alpha.configPath); err != nil {
		t.Fatal(err)
	}
	if after := c.index(); after == before || speaker.owners != after || inForce != before {
		t.Errorf("the speaker goes by the new document: %t, and got it ahead of the reload: %t", speaker.owners == after, inForce == before)
	}
}

// ownersSeen runs seen as the speaker is given owners
type ownersSeen struct {
	*fakeSpeaker
	seen func()
}

func (s ownersSeen) SetDirectOwners(local identity.Identity, x *trustdoc.Index) {
	s.seen()
	s.fakeSpeaker.SetDirectOwners(local, x)
}

// a dial that has no session of its own is not connected by a direct one with its node
func TestPeersPassOverDirectSessions(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		_, near, far := directPair(t, 0)
		wanted := dial{peer: far.id, localID: near.id.At("0")}
		live := near.directWith(far.id)
		if live.local != wanted.localID || live.peer.Node() != wanted.peer {
			t.Fatalf("the direct session is of %s with %s", live.local, live.peer)
		}
		if connected(near.sessions.snapshot(), wanted) {
			t.Error("the dial counts as connected")
		}
	})(t)
}

// demand is for an address the trust document gives another node, alone or in a range
func TestDemandIsForAddressesOfOtherNodes(t *testing.T) {
	m := newDirectMesh(t, nodeSpecs(2)...)
	near, far := m.nodes[0], m.nodes[1]
	for address, want := range map[string]bool{near.overlay[0]: false, far.overlay[0]: true, far.overlay[1]: true, "2001:db8::77": false, "192.0.2.1": false} {
		if got := near.elsewhere(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s is an address of another node: %t, want %t", address, got, want)
		}
	}
}

// logHandoff has a test that fails show what the nodes know of their attempts and direct sessions
func logHandoff(t *testing.T, nodes ...*Client) {
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, c := range nodes {
			t.Logf("%s has %+v", c.config().Node, c.DebugHandoff())
			for _, kind := range []string{"handoff.attempt.started", "handoff.attempt.ended", "handoff.session.ended"} {
				for _, event := range recorded(c.events, kind) {
					t.Logf("%s recorded %s with %s at %s: %v", c.config().Node, kind, event.Peer, event.At.Format(time.StampMilli), event.Attrs)
				}
			}
		}
	})
}
