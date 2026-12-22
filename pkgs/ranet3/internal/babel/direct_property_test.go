// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"bytes"
	"maps"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// The keys that make way in a full table are kept in a set of their own, which has to follow every route and offer that comes or
// goes. One left behind would stay for good, and one missing keeps the place from an ordinary prefix.
func TestDirectOnlyKeysFollowEveryRoute(t *testing.T) {
	now := directClock(t)
	start := *now
	pbt.Check(t, func(ht *hegel.T) {
		*now = start
		s, h, transit := directSpeaker(ht)
		s.mu.Lock()
		defer s.mu.Unlock()
		unlocked := func(f func()) {
			s.mu.Unlock()
			f()
			s.mu.Lock()
		}
		join := func(id string, add func(*netstack.Peer, identity.Identity) *PeerHandle) *PeerHandle {
			var joined *PeerHandle
			unlocked(func() { joined = add(newHeldPeer(ht, id, nil).Peer, directIdentity(1).At("0")) })
			makeNeighborReachable(joined.state)
			joined.state.addr = s.linkLocal
			return joined
		}
		other := join("other", s.AddPeer)
		defer func() { unlocked(func() { h.Close(); other.Close() }) }()
		for step := range 40 {
			key := clockReadKey(1 + 2*hegel.Draw(ht, pbt.Spanning(0, 1)))
			metric := []uint16{0, 0, MetricInfinity}[hegel.Draw(ht, pbt.Spanning(0, 2))]
			action := hegel.Draw(ht, pbt.Spanning(0, 11))
			switch action {
			case 0, 1:
				directUpdate(s, h.state, key, metric, *now)
			case 2:
				directUpdate(s, transit, key, max(metric, 96), *now)
			case 3:
				directUpdate(s, other.state, key, max(metric, 96), *now)
			case 4:
				unlocked(h.Close)
				h = join("direct", func(p *netstack.Peer, remote identity.Identity) *PeerHandle {
					return s.addPeer(p, remote, &directLink{})
				})
			case 5:
				unlocked(other.Close)
				other = join("other", s.AddPeer)
			case 6:
				first := hegel.Draw(ht, pbt.Spanning(1, 2))
				unlocked(func() { s.SetDirectOwners(directIdentity(0), signedOwners(ht, first)) })
			case 7:
				var assigned []netip.Addr
				if hegel.Draw(ht, hegel.Booleans()) {
					assigned = append(assigned, key.dest.Addr())
				}
				unlocked(func() { s.SetAssigned(assigned) })
			case 8:
				s.routes.retractNeighbor(h.state, *now)
			case 9:
				s.routes.retractNeighbor(other.state, *now)
			case 10:
				*now = now.Add(time.Duration(hegel.Draw(ht, pbt.Spanning(1, 4))) * directInterval)
				// The change that comes next can find routes and offers that have run out.
				if hegel.Draw(ht, hegel.Booleans()) {
					s.sweepExpiredLocked(*now)
				}
			case 11:
				// The offers of a key this node gives up have run out before it does.
				unlocked(func() { s.SetAssigned([]netip.Addr{key.dest.Addr()}) })
				directUpdate(s, h.state, key, 0, *now)
				*now = now.Add(4 * directInterval)
				unlocked(func() { s.SetAssigned(nil) })
			}
			held := maps.Clone(s.routes.offers)
			for key, entry := range s.routes.entries {
				if held[key] != nil || len(entry.routes) == 0 {
					ht.Fatalf("step %d, action %d: %v is held twice or without a route", step, action, key.dest)
				}
				held[key] = entry.routes
			}
			want := make(map[routeKey]struct{})
			for key, routes := range held {
				if routes[transit] == nil && routes[other.state] == nil {
					want[key] = struct{}{}
				}
			}
			if !maps.Equal(want, s.routes.directOnly) {
				ht.Fatalf("step %d, action %d: keys known over direct links alone are %v, want %v", step, action, s.routes.directOnly, want)
			}
		}
	})
}

func TestDirectAdvertisementsMatchSpeakerWithoutDirectLink(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		s, h, first := directSpeaker(ht)
		ref, absent, other := directSpeaker(ht)
		absent.Close()
		s.noTransit = hegel.Draw(ht, hegel.Booleans())
		ref.noTransit = s.noTransit
		neighbors := [][2]*neighborState{{first, other}}
		count := hegel.Draw(ht, pbt.Spanning(2, 4))
		for i := 1; i < count; i++ {
			var pair [2]*neighborState
			for j, speaker := range []*Speaker{s, ref} {
				r := speaker.AddPeer(newHeldPeer(ht, strconv.Itoa(i), nil).Peer, identity.Identity{})
				ht.Cleanup(r.Close)
				makeNeighborReachable(r.state)
				r.state.reportedCost = first.reportedCost
				pair[j] = r.state
			}
			neighbors = append(neighbors, pair)
		}
		keys := []routeKey{clockReadKey(1), clockReadKey(3), clockReadKey(4)}
		now := s.clock.now()
		old := wallNow
		wallNow = func() time.Time { return now }
		defer func() { wallNow = old }()
		observers := [2]neighborState{{advertised: make(map[routeKey]struct{})}, {advertised: make(map[routeKey]struct{})}}
		check := func(step int) {
			s.sweepExpiredLocked(now)
			ref.sweepExpiredLocked(now)
			for _, key := range keys {
				got, found := s.HostRouteExcludingHandoff(key.dest.Addr())
				want, ok := ref.HostRouteExcludingHandoff(key.dest.Addr())
				if found != ok || got != want {
					ht.Fatalf("step %d: transit choice %+v, want %+v", step, got, want)
				}
				_, changed := s.routes.dirty[key]
				_, expected := ref.routes.dirty[key]
				left, _ := s.advertiseTo(&observers[0], key, false, now)
				right, _ := ref.advertiseTo(&observers[1], key, false, now)
				if !bytes.Equal(EncodePacket(left), EncodePacket(right)) || len(right) > 0 && changed != expected {
					ht.Fatalf("step %d: different transit advertisements or triggers", step)
				}
				for _, pair := range neighbors {
					a, b := s.routes.route(pair[0], key), ref.routes.route(pair[1], key)
					if (a == nil) != (b == nil) || a != nil && s.routes.feasible(key, a.advertised(), pair[0].peer.ID) != ref.routes.feasible(key, b.advertised(), pair[1].peer.ID) {
						ht.Fatalf("step %d: direct session changed transit feasibility", step)
					}
				}
			}
			// An advertisement that passes the direct route selects again at once, which the side without one does in its next pass.
			s.sweepExpiredLocked(now)
			ref.sweepExpiredLocked(now)
			if !maps.EqualFunc(s.routes.sources, ref.routes.sources, func(a, b *sourceEntry) bool { return *a == *b }) {
				ht.Fatalf("step %d: direct session changed the source table", step)
			}
			for _, speaker := range []*Speaker{s, ref} {
				speaker.routes.takeDirty()
				speaker.starvedActions(now)
				speaker.retryStarvedLocked(now)
			}
			now = now.Add(time.Second)
		}
		ordinary := func(i int, key routeKey, adv advertisement) {
			for j, speaker := range []*Speaker{s, ref} {
				speaker.handlePacketLocked(neighbors[i][j], speaker.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
			}
		}
		// The second route is cheaper by less than the margin while direct forwarding hides the incumbent.
		ordinary(0, keys[0], advertisement{routerID: [8]byte{1}, seqno: 1, metric: 96})
		directUpdate(s, h.state, keys[0], 0, now)
		wantHop(ht, s, keys[0], h.state)
		ordinary(1, keys[0], advertisement{routerID: [8]byte{2}, seqno: 1, metric: 95})
		check(0)
		for step := 1; step <= 32; step++ {
			key := keys[hegel.Draw(ht, pbt.Spanning(0, len(keys)-1))]
			peer := hegel.Draw(ht, pbt.Spanning(0, count-1))
			adv := advertisement{routerID: [8]byte{hegel.Draw(ht, pbt.Spanning[byte](1, 4))}, seqno: hegel.Draw(ht, pbt.Spanning[uint16](0, 65535)), metric: hegel.Draw(ht, pbt.Spanning[uint16](1, 200))}
			if step%7 == 0 {
				adv.metric = MetricInfinity
			}
			ordinary(peer, key, adv)
			switch hegel.Draw(ht, pbt.Spanning(0, 6)) {
			case 0:
				h.state.lastHelloHold -= time.Hour
				s.sweepExpiredLocked(now)
				s.handlePacketLocked(h.state, s.linkLocal, recomputeHello(uint16(step), centis(directInterval), 96), now, nowMicros())
			case 1:
				s.SetDirectOwners(directIdentity(0), signedOwners(ht, hegel.Draw(ht, pbt.Spanning(1, 2))))
			case 2:
				directUpdate(s, h.state, key, MetricInfinity, now)
			case 3:
				for j, speaker := range []*Speaker{s, ref} {
					n := neighbors[peer][j]
					n.lastHelloHold -= time.Hour
					speaker.sweepExpiredLocked(now)
					makeNeighborReachable(n)
					n.reportedCost = 96
				}
			default:
				adv.metric = 0
				s.handlePacketLocked(h.state, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
			}
			check(step)
		}
	})
}
