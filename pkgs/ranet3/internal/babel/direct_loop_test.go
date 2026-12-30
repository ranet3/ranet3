// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// loopPair is two nodes joined by a configured session and a direct link beside it. The first also learns the host of
// the second from a third node, as when the host's allocation has moved there.
type loopPair struct {
	t     *testing.T
	now   time.Time
	nodes [2]*Speaker
	// peers and handles hold each node's configured session first and its direct link second
	peers   [2][2]*testPeer
	handles [2][2]*PeerHandle
	third   *neighborState
	host    routeKey
	// lost takes a packet the second node sent over the direct link
	lost func(tlvs []RawTLV) bool
}

func newLoopPair(t *testing.T, direct bool) *loopPair {
	t.Helper()
	p := &loopPair{t: t, now: time.Now(), host: clockReadKey(1)}
	oldWall, oldHold, oldLead := wallNow, neighborHoldNow, startLead
	startLead = 24 * time.Hour
	start := p.now
	wallNow = func() time.Time { return p.now }
	neighborHoldNow = func() time.Duration { return 2*time.Hour + p.now.Sub(start) }
	t.Cleanup(func() { wallNow, neighborHoldNow, startLead = oldWall, oldHold, oldLead })
	for i, name := range []string{"first", "second"} {
		s, err := New(Config{}, Routes{}, Runtime{RouterID: routerID(name), Events: events.New()}, netstack.NewRoutesOnly())
		if err != nil {
			t.Fatal(err)
		}
		s.SetDirectOwners(directIdentity(i), signedOwners(t, 1))
		p.nodes[i] = s
		p.peers[i] = [2]*testPeer{newHeldPeer(t, "configured", nil), newHeldPeer(t, "direct", nil)}
		p.handles[i][0] = s.AddPeer(p.peers[i][0].Peer, identity.Identity{})
		if direct {
			p.handles[i][1] = s.AddDirectPeer(p.peers[i][1].Peer, directIdentity(1-i).At("0"), 0)
		}
		for _, h := range p.handles[i] {
			if h != nil {
				t.Cleanup(h.Close)
			}
		}
	}
	p.handles[1][0].state.extra = 200 // the first node prefers the direct link
	first := p.nodes[0]
	h := first.AddPeer(newHeldPeer(t, "third", nil).Peer, identity.Identity{})
	t.Cleanup(h.Close)
	p.third = h.state
	makeNeighborReachable(p.third)
	p.third.addr, p.third.helloInterval, p.third.reportedCost = first.linkLocal, time.Hour, 300
	p.third.ihuHoldExpiry, p.third.ihuExpiry = neighborHoldNow()+time.Hour, p.now.Add(time.Hour)
	first.handlePacket(p.third, EncodePacket(updateTLVs(p.host, advertisement{routerID: routerID("third"), seqno: 1, metric: 300}, directInterval)))
	return p
}

// step runs one pass of each node, hands over everything it sent and what that caused, a millisecond each way, and ends a second after it began
func (p *loopPair) step() {
	p.t.Helper()
	end := p.now.Add(time.Second)
	defer func() { p.now = end }()
	for _, s := range p.nodes {
		now, clock := s.clock.read()
		s.mu.Lock()
		restore := s.routes.at(clock)
		s.applyLostLocked()
		s.sweepExpiredLocked(now)
		actions := s.scheduledHellosLocked(now)
		if !now.Before(s.nextUpdate) || s.updatePending {
			actions = append(actions, s.updateActions(now)...)
			s.updatePending = false
			if !now.Before(s.nextUpdate) {
				s.nextUpdate = now.Add(sendPeriod(s.update))
			}
		} else {
			actions = append(actions, s.triggeredActions(now)...)
		}
		actions = append(actions, s.starvedActions(now)...)
		actions = append(actions, s.refreshActions()...)
		actions = append(actions, s.retryStarvedLocked(now)...)
		actions = append(actions, s.starvedDirectActions(now)...)
		send := s.emitLocked(append(actions, s.retryDirectLocked(now)...))
		restore()
		s.mu.Unlock()
		send()
	}
	for moved := true; moved; {
		moved = false
		p.now = p.now.Add(time.Millisecond)
		for i := range p.nodes {
			for j, peer := range p.peers[i] {
				peer.settle(p.t)
				for raw := peer.take(); raw != nil; raw = peer.take() {
					moved = true
					tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
					if err != nil {
						p.t.Fatal(err)
					}
					if i == 1 && j == 1 && p.lost != nil && p.lost(tlvs) {
						continue
					}
					if !p.nodes[1-i].Receive(p.peers[1-i][j].Peer, raw) {
						p.t.Fatal("a node left a packet of the other alone")
					}
				}
			}
		}
	}
}

// hop is the session a node forwards the host over, nothing for one that delivers or drops it
func (p *loopPair) hop(i int) string {
	peer, verdict, _ := p.nodes[i].mesh.Routes.Resolve(netip.Addr{}, p.host.dest.Addr())
	if verdict != netstack.RoutePeer {
		return ""
	}
	return peer.ID
}

// loops reports whether each node hands the host to the other
func (p *loopPair) loops() bool {
	first := p.hop(0)
	return (first == "configured" || first == "direct") && p.hop(1) == "configured"
}

// TestDirectWithdrawalLoopIsBounded has a node stop announcing its host while a third node announces it.
// The withdrawal over the configured session arrives, the one over the direct link does not, and the neighbor goes on
// forwarding to a node that now forwards back.
func TestDirectWithdrawalLoopIsBounded(t *testing.T) {
	const update = 16 * time.Second
	carries := func(tlvs []RawTLV, kind TLVType) bool {
		for _, tlv := range tlvs {
			if tlv.Type == kind {
				return true
			}
		}
		return false
	}
	once := func() func([]RawTLV) bool {
		done := false
		return func(tlvs []RawTLV) bool {
			lost := !done && carries(tlvs, TLVUpdate)
			done = done || lost
			return lost
		}
	}
	for _, c := range []struct {
		name   string
		direct bool
		lost   func([]RawTLV) bool
		// after runs 5 seconds after the withdrawal
		after func(*loopPair)
		// least and most bound how long after the last update of the host the loop is seen
		least, most time.Duration
	}{
		{name: "no direct link"},
		{name: "nothing lost", direct: true},
		{name: "one retraction lost", direct: true, lost: once(), least: update, most: update*5/2 + time.Second},
		{name: "every update lost", direct: true, lost: func(tlvs []RawTLV) bool { return carries(tlvs, TLVUpdate) },
			least: update * 3, most: update*7/2 + time.Second},
		{name: "a silent link", direct: true, lost: func([]RawTLV) bool { return true }, least: 4 * time.Second, most: 15 * time.Second},
		{name: "a new allocation", direct: true, lost: func(tlvs []RawTLV) bool { return carries(tlvs, TLVUpdate) },
			after: func(p *loopPair) { p.nodes[0].SetDirectOwners(directIdentity(0), signedOwners(p.t, 2)) }, least: 4 * time.Second, most: 6 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newLoopPair(t, c.direct)
			second := p.nodes[1]
			second.Originate(p.host.dest)
			for range 20 {
				p.step()
			}
			want := "configured"
			if c.direct {
				want = "direct"
			}
			if p.hop(0) != want || p.hop(1) != "" {
				t.Fatalf("the nodes forward the host to %q and %q, want %s and local delivery", p.hop(0), p.hop(1), want)
			}
			// The next periodic update restarts every timer, and the withdrawal follows it at once.
			second.mu.Lock()
			second.nextUpdate = p.now
			second.mu.Unlock()
			updated := p.now
			p.step()
			p.lost = c.lost
			second.SetOriginated(nil)

			var seen time.Duration
			for i := range 90 {
				p.step()
				if p.loops() {
					seen = p.now.Sub(updated)
				}
				if i == 4 && c.after != nil {
					c.after(p)
				}
			}
			if seen < c.least || seen > c.most {
				t.Errorf("the loop was last seen %v after the last update, want %v to %v", seen, c.least, c.most)
			}
			if p.hop(0) != "third" || p.hop(1) != "configured" {
				t.Errorf("the nodes forward the host to %q and %q in the end, want the third node through the first", p.hop(0), p.hop(1))
			}
		})
	}
}
