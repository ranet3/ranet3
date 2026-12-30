// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/trust"
)

func TestDirectFilterUsesTheWholeIPv4Host(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var raw [4]byte
		for i := range raw {
			raw[i] = hegel.Draw(ht, pbt.Spanning[byte](0, 255))
		}
		addr := netip.AddrFrom4(raw)
		block := netip.PrefixFrom(addr, 24).Masked()
		index, err := trust.NewIndex(trust.Document{Overlay: []string{block.String()}, Nodes: []trust.Node{{
			Name: directIdentity(1).String(), Endpoints: []trust.Endpoint{}, Addresses: []trust.HostAddress{{Address: addr.String()}},
		}}})
		if err != nil {
			ht.Fatal(err)
		}
		s, h, _ := directSpeaker(ht)
		s.SetDirectOwners(directIdentity(0), index)
		for _, bits := range []int{24, 31, 32} {
			key := routeKey{dest: netip.PrefixFrom(addr, bits).Masked()}
			directUpdate(s, h.state, key, 0, s.clock.now())
			if (s.routes.route(h.state, key) != nil) != (bits == 32) {
				ht.Fatalf("unexpected decision for IPv4 /%d", bits)
			}
		}
	})
}

func TestDirectFilterAdmitsOnlyUniqueOneHopHosts(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		s, h, _ := directSpeaker(ht)
		for i := range 12 {
			n := hegel.Draw(ht, pbt.Spanning(0, 65535))
			metric := hegel.Draw(ht, pbt.Spanning[uint16](0, MetricInfinity-1))
			bits := hegel.Draw(ht, pbt.Spanning(0, 128))
			if i%3 == 0 {
				bits, metric = 128, 0
			}
			if i < 3 {
				n = i
			}
			key := routeKey{dest: netip.PrefixFrom(clockReadKey(n).dest.Addr(), bits).Masked()}
			if hegel.Draw(ht, hegel.Booleans()) {
				key.source = clockReadKey(i).dest
			}
			directUpdate(s, h.state, key, metric, s.clock.now())
			want := !key.source.IsValid() && bits == 128 && n != 0 && n != 2 && metric == 0
			if (s.routes.route(h.state, key) != nil) != want {
				ht.Fatalf("host %d /%d metric %d source %v, want admitted %v", n, bits, metric, key.source.IsValid(), want)
			}
			s.routes.expireNeighbor(h.state, s.clock.now())
		}
	})
}

func TestDirectHoldFollowsOutages(t *testing.T) {
	directClock(t)
	pbt.Check(t, func(ht *hegel.T) {
		s, h, transit := directSpeaker(ht)
		now := s.clock.now()
		old := wallNow
		wallNow = func() time.Time { return now }
		defer func() { wallNow = old }()
		key := clockReadKey(1)
		lengths := [...]int{10, 20, 40, 80, 160, 160, 160}
		for i, seconds := range lengths {
			directUpdate(s, transit, key, 96, now)
			directUpdate(s, h.state, key, 0, now)
			start := now
			h.Unselect(LinkDown)
			h.Unselect(AddressRemoved)
			h.MarkLinkUp()
			delay := time.Duration(hegel.Draw(ht, pbt.Spanning(0, 2*seconds))) * time.Second
			now = start.Add(delay)
			s.sweepExpiredLocked(now)
			wantHop(ht, s, key, transit)
			echoed(h)
			end := start.Add(time.Duration(seconds) * time.Second)
			if now.Before(end) {
				s.sweepExpiredLocked(end.Add(-1))
				wantHop(ht, s, key, transit)
			}
			now = start.Add(max(delay, time.Duration(seconds)*time.Second))
			s.sweepExpiredLocked(now)
			wantHop(ht, s, key, h.state)
			if i == len(lengths)-1 {
				now = start.Add(10 * time.Minute)
			} else {
				now = start.Add(10*time.Minute - 1)
			}
		}
		h.Unselect(LinkDown)
		echoed(h)
		if got := len(directEvents(s, "handoff.ready", "")); got != len(lengths) {
			ht.Fatalf("unmarked echo changed the ready count to %d", got)
		}
		h.MarkLinkUp()
		echoed(h)
		s.sweepExpiredLocked(now.Add(10*time.Second - 1))
		wantHop(ht, s, key, transit)
		s.sweepExpiredLocked(now.Add(10 * time.Second))
		wantHop(ht, s, key, h.state)
		wantDirectHolds(ht, s, "10s", "20s", "40s", "1m20s", "2m40s", "2m40s", "2m40s", "10s")
	})
}

func TestDirectRegistrationLifecycle(t *testing.T) {
	now := directClock(t)
	start := *now
	pbt.Check(t, func(ht *hegel.T) {
		*now = start
		s, h, transit := directSpeaker(ht)
		key := clockReadKey(1)
		directUpdate(s, transit, key, 96, start)
		directUpdate(s, h.state, key, 0, start)
		wantHop(ht, s, key, h.state)
		var holds, signals []string
		var echoes int
		var release time.Time
		var marked, forbidden *PeerHandle
		check := func() {
			want := transit
			if h != forbidden && echoes == len(holds) && !now.Before(release) {
				want = h.state
			}
			wantHop(ht, s, key, want)
			wantDirectHolds(ht, s, holds...)
			wantDirectSignals(ht, s, signals...)
			wantDirectReady(ht, s, echoes)
		}
		lengths := [...]int{10, 20, 40, 80, 160}
		for step := range 24 {
			delay := hegel.Draw(ht, pbt.Spanning(0, 15))
			*now = now.Add(time.Duration(delay) * time.Second)
			s.sweepExpiredLocked(*now)
			check()
			action := hegel.Draw(ht, pbt.Spanning(0, 6))
			if step == 0 {
				action = 0
			}
			switch action {
			case 0:
				if echoes == len(holds) {
					length := time.Duration(lengths[min(len(holds), len(lengths)-1)]) * time.Second
					release = now.Add(length)
					holds = append(holds, length.String())
				}
				h.Unselect(LinkDown)
				signals = append(signals, "link_down")
				marked = nil
			case 1:
				h.MarkLinkUp()
				marked = h
			case 2:
				echoed(h)
				if echoes < len(holds) && h == marked {
					echoes++
				}
			case 3:
				h.MarkLinkUp()
				echoed(h)
				if echoes < len(holds) {
					echoes++
				}
			case 4, 5:
				old := h
				if action == 4 {
					old.Close()
					s.sweepExpiredLocked(*now)
				}
				h = addDirectPath(ht, s, old.state.peer.ID, old.state.identity)
				directUpdate(s, h.state, key, 0, *now)
				old.Unselect(AddressRemoved)
				old.Unselect(SessionForbidden)
				old.MarkLinkUp()
				echoed(old)
				old.Close()
			case 6:
				h.Unselect(SessionForbidden)
				signals = append(signals, "session_forbidden")
				forbidden = h
			}
			check()
		}
	})
}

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
				h = join("direct", func(peer *netstack.Peer, remote identity.Identity) *PeerHandle {
					return s.AddDirectPeer(peer, remote, 0)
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

// askedFor is a seqno request to the ordinary neighbor at this index, or to one of the direct ones at -1 and -2
type askedFor struct {
	peer     int
	key      routeKey
	routerID [8]byte
	seqno    uint16
}

// What an ordinary neighbor is sent does not depend on a direct link: updates, answers, forwarded requests and this node's own requests, each at the same
// moment. One thing comes on top, behind all of that. Where forwarding loses its last route by the direct link, those with a stale one are asked and asked
// again, but not within 2 s of a request for as much.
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
		second := addDirectPath(ht, s, "second", h.state.identity).state
		second.addr = s.linkLocal
		keys := []routeKey{clockReadKey(1), clockReadKey(3), clockReadKey(4)}
		now := s.clock.now()
		old := wallNow
		wallNow = func() time.Time { return now }
		defer func() { wallNow = old }()
		index := func(j int, action sendAction) int {
			if action.neighbor == second {
				return -2
			}
			return slices.IndexFunc(neighbors, func(pair [2]*neighborState) bool { return pair[j] == action.neighbor })
		}
		// How often each side made an ordinary request in this step, and those on top. The last request of either kind, under seqno 0, and when forwarding last
		// lost a route by a direct link.
		asks, onTop := [2]map[askedFor]int{{}, {}}, make(map[askedFor]struct{})
		last := [2]map[askedFor]askedSeqno{{}, {}}
		lost := make(map[routeKey]time.Time)
		collect := func(j int, actions []sendAction) {
			for _, action := range actions {
				for _, key := range keys {
					for _, q := range seqnoRequestsFor(ht, action.tlvs, key.dest) {
						ask := askedFor{index(j, action), key, q.RouterID, q.Seqno}
						if action.priority != priorityDirect {
							asks[j][ask]++
						}
						if j == 1 {
							continue
						}
						to := askedFor{ask.peer, key, q.RouterID, 0}
						if at := last[0][to]; recentRequestCovers(at.seqno, at.at, ask.seqno, now) {
							ht.Fatalf("asks %+v again %s after an ordinary request", ask, now.Sub(at.at))
						}
						if action.priority != priorityDirect {
							last[0][to] = askedSeqno{at: now, seqno: ask.seqno}
							continue
						}
						if at := last[1][to]; recentRequestCovers(at.seqno, at.at, ask.seqno, now) {
							ht.Fatalf("asks %+v again after %s", ask, now.Sub(at.at))
						}
						last[1][to] = askedSeqno{at: now, seqno: ask.seqno}
						onTop[ask] = struct{}{}
					}
				}
			}
		}
		carries := make(map[routeKey]bool)
		observe := func() {
			for _, key := range keys {
				_, here, _ := s.mesh.Routes.Resolve(key.dest.Addr().Next(), key.dest.Addr())
				_, there, _ := ref.mesh.Routes.Resolve(key.dest.Addr().Next(), key.dest.Addr())
				entry := s.routes.entries[key]
				if carries[key] && here != netstack.RoutePeer {
					lost[key] = now
				}
				carries[key] = here == netstack.RoutePeer && (there != netstack.RoutePeer || entry != nil && (entry.routes[h.state] != nil || entry.routes[second] != nil))
			}
		}
		// told lists the updates to ordinary neighbors, with their Router-Ids.
		told := func(j int, actions []sendAction) []string {
			var out []string
			for _, action := range actions {
				if to := index(j, action); to >= 0 {
					for pair := range slices.Chunk(action.tlvs, 2) {
						out = append(out, fmt.Sprint(to, pair))
					}
				}
			}
			slices.Sort(out)
			return out
		}
		check := func(step int) {
			s.sweepExpiredLocked(now)
			ref.sweepExpiredLocked(now)
			observe()
			for _, key := range keys {
				got, found := s.HostRouteExcludingHandoff(key.dest.Addr())
				want, ok := ref.HostRouteExcludingHandoff(key.dest.Addr())
				if found != ok || got != want {
					ht.Fatalf("step %d: transit choice %+v, want %+v", step, got, want)
				}
				for _, pair := range neighbors {
					a, b := s.routes.route(pair[0], key), ref.routes.route(pair[1], key)
					if (a == nil) != (b == nil) || a != nil && s.routes.feasible(key, a.advertised(), pair[0].peer.ID) != ref.routes.feasible(key, b.advertised(), pair[1].peer.ID) {
						ht.Fatalf("step %d: direct session changed transit feasibility", step)
					}
				}
			}
			dump := hegel.Draw(ht, hegel.Booleans())
			var sent [2][]string
			for j, speaker := range []*Speaker{s, ref} {
				sent[j] = told(j, speaker.triggeredActions(now))
				if dump {
					sent[j] = append(sent[j], told(j, speaker.updateActions(now))...)
				}
			}
			if !slices.Equal(sent[0], sent[1]) {
				ht.Fatalf("step %d: ordinary neighbors are told %q, want %q", step, sent[0], sent[1])
			}
			observe()
			if !maps.EqualFunc(s.routes.sources, ref.routes.sources, func(a, b *sourceEntry) bool { return *a == *b }) {
				ht.Fatalf("step %d: direct session changed the source table", step)
			}
			for j, speaker := range []*Speaker{s, ref} {
				collect(j, speaker.starvedActions(now))
				collect(j, speaker.retryStarvedLocked(now))
				collect(j, speaker.starvedDirectActions(now))
				collect(j, speaker.retryDirectLocked(now))
			}
			if !maps.Equal(asks[0], asks[1]) {
				ht.Fatalf("step %d: asks %v, want %v", step, asks[0], asks[1])
			}
			for ask := range onTop {
				// the last repeat goes 24 s after the loss
				if at, ok := lost[ask.key]; ask.peer >= 0 && (!ok || now.Sub(at) > 24*time.Second) {
					ht.Fatalf("step %d: asks %+v with no loss to ask about", step, ask)
				}
			}
			if !maps.Equal(s.pendingSeqno, ref.pendingSeqno) {
				ht.Fatalf("step %d: remembers the requests %+v, want %+v", step, s.pendingSeqno, ref.pendingSeqno)
			}
			if repeats, want := repeated(s), repeated(ref); !maps.Equal(repeats, want) {
				ht.Fatalf("step %d: repeats the requests %+v, want %+v", step, repeats, want)
			}
			asks, onTop = [2]map[askedFor]int{{}, {}}, make(map[askedFor]struct{})
			now = now.Add(time.Second)
		}
		ordinary := func(i int, key routeKey, adv advertisement) {
			for j, speaker := range []*Speaker{s, ref} {
				actions, _ := speaker.handlePacketLocked(neighbors[i][j], speaker.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
				collect(j, actions)
			}
			observe()
		}
		// request is a request of an ordinary neighbor, which either side answers or passes on alike. What the sides had yet to ask goes with it.
		request := func(i int, tlv RawTLV) {
			var sent [2]string
			for j, speaker := range []*Speaker{s, ref} {
				actions, _ := speaker.handlePacketLocked(neighbors[i][j], speaker.linkLocal, EncodePacket([]RawTLV{tlv}), now, nowMicros())
				for _, action := range actions {
					own := slices.ContainsFunc(keys, func(key routeKey) bool {
						return slices.ContainsFunc(seqnoRequestsFor(ht, action.tlvs, key.dest), func(q SeqnoRequest) bool { return q.HopCount == seqnoRequestHopCount })
					})
					if own {
						collect(j, []sendAction{action})
					} else {
						sent[j] += fmt.Sprintln(index(j, action), action.tlvs)
					}
				}
			}
			if sent[0] != sent[1] {
				ht.Fatalf("a request %v draws %q, want %q", tlv, sent[0], sent[1])
			}
		}
		direct := func(n *neighborState, key routeKey, adv advertisement) {
			// A packet on the direct link makes the ordinary choice again, for which the side without one waits for its next pass.
			s.sweepExpiredLocked(now)
			ref.sweepExpiredLocked(now)
			actions, _ := s.handlePacketLocked(n, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
			collect(0, actions)
			observe()
		}
		// replace has an ordinary session take the place of the one before, which was closed or was not.
		replace := func(i int, closed bool) {
			for j, speaker := range []*Speaker{s, ref} {
				old := neighbors[i][j]
				if closed {
					speaker.removePeer(old)
				}
				r := speaker.AddPeer(newHeldPeer(ht, old.peer.ID, nil).Peer, identity.Identity{})
				ht.Cleanup(r.Close)
				makeNeighborReachable(r.state)
				r.state.addr, r.state.reportedCost = speaker.linkLocal, first.reportedCost
				neighbors[i][j] = r.state
			}
			for _, sent := range last {
				maps.DeleteFunc(sent, func(to askedFor, _ askedSeqno) bool { return to.peer == i })
			}
			observe()
		}
		reloads := 0
		reload := func() {
			reloads++
			for _, speaker := range []*Speaker{s, ref} {
				cfg := Config{Hello: dur(time.Duration(4+reloads%2) * time.Second), Cost: CostOptions{Extra: ExtraCost{Foreign: uint16(7 * (reloads % 2))}}}
				speaker.setConfigLocked(cfg, now, speaker.routes.holdClock())
			}
			observe()
		}
		// The second route is cheaper by less than the margin while direct forwarding hides the incumbent.
		ordinary(0, keys[0], advertisement{routerID: [8]byte{1}, seqno: 1, metric: 96})
		direct(h.state, keys[0], advertisement{routerID: [8]byte{1}, seqno: 1})
		wantHop(ht, s, keys[0], h.state)
		ordinary(1, keys[0], advertisement{routerID: [8]byte{2}, seqno: 1, metric: 95})
		check(0)
		// With few values, and steps in which no ordinary neighbor says anything, the ordinary route is often lost behind a direct one
		// for as long as the repeats take.
		narrow := hegel.Draw(ht, hegel.Booleans())
		for step := 1; step <= 32; step++ {
			key := keys[hegel.Draw(ht, pbt.Spanning(0, len(keys)-1))]
			peer := hegel.Draw(ht, pbt.Spanning(0, count-1))
			adv := advertisement{routerID: [8]byte{hegel.Draw(ht, pbt.Spanning[byte](1, 4))}, seqno: hegel.Draw(ht, pbt.Spanning[uint16](0, 65535)), metric: hegel.Draw(ht, pbt.Spanning[uint16](1, 200))}
			if step%7 == 0 {
				adv.metric = MetricInfinity
			}
			action, quiet := hegel.Draw(ht, pbt.Spanning(0, 9)), false
			if narrow {
				quiet = adv.metric%6 > 2
				key, adv.routerID, adv.seqno = keys[0], [8]byte{1 + adv.routerID[0]%2}, 1+adv.seqno%3
				adv.metric = []uint16{1, 200, MetricInfinity}[adv.metric%3]
				action = []int{2, 4, 5, 5, 6, 6, 6, 7, 8, 8, 9, 9}[hegel.Draw(ht, pbt.Spanning(0, 11))]
			}
			switch hegel.Draw(ht, pbt.Spanning(0, 9)) {
			case 0, 1, 2:
				direct(second, key, advertisement{routerID: adv.routerID, seqno: adv.seqno + 1, metric: []uint16{0, 0, MetricInfinity}[hegel.Draw(ht, pbt.Spanning(0, 2))]})
			case 3:
				s.sweepExpiredLocked(now)
				ref.sweepExpiredLocked(now)
				replace(hegel.Draw(ht, pbt.Spanning(0, count-1)), hegel.Draw(ht, hegel.Booleans()))
			case 4:
				s.sweepExpiredLocked(now)
				ref.sweepExpiredLocked(now)
				reload()
			}
			if hegel.Draw(ht, hegel.Booleans()) {
				// what the change before left to ask is still waiting for a pass
				actions, _ := s.handlePacketLocked(second, s.linkLocal, EncodePacket([]RawTLV{EncodeAckReq(1, 100)}), now, nowMicros())
				collect(0, actions)
			}
			if len(ref.routes.starved) != 0 && hegel.Draw(ht, hegel.Booleans()) {
				waiting := ref.routes.starved[0]
				request(hegel.Draw(ht, pbt.Spanning(0, count-1)), EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: waiting.key.dest, RouterID: waiting.routerID, Seqno: waiting.seqno, HopCount: 8}))
			}
			if hegel.Draw(ht, hegel.Booleans()) {
				i := hegel.Draw(ht, pbt.Spanning(0, count-1))
				request(i, EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: adv.routerID, Seqno: adv.seqno + 1, HopCount: 8}))
				request(i, EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: key.dest}))
			}
			if !quiet {
				ordinary(peer, key, adv)
			}
			switch action {
			case 0:
				h.state.lastHelloHold -= time.Hour
				s.sweepExpiredLocked(now)
				actions, _ := s.handlePacketLocked(h.state, s.linkLocal, recomputeHello(uint16(step), centis(directInterval), 96), now, nowMicros())
				collect(0, actions)
			case 1:
				s.SetDirectOwners(directIdentity(0), signedOwners(ht, hegel.Draw(ht, pbt.Spanning(1, 2))))
			case 2:
				direct(h.state, key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: MetricInfinity})
			case 4:
				h.Unselect(LinkDown)
			case 5:
				h.MarkLinkUp()
				echoed(h)
			case 3:
				for j, speaker := range []*Speaker{s, ref} {
					n := neighbors[peer][j]
					n.lastHelloHold -= time.Hour
					speaker.sweepExpiredLocked(now)
					makeNeighborReachable(n)
					n.reportedCost = 96
				}
			case 6:
				adv.metric = 0
				if narrow {
					adv.seqno++
				}
				direct(h.state, key, adv)
			case 7:
				// the session closes, and the next one has not brought the route yet
				for j, speaker := range []*Speaker{s, ref} {
					if speaker.routes.route(neighbors[peer][j], key) != nil {
						speaker.routes.dropRoute(neighbors[peer][j], key, speaker.routes.entries[key], now)
					}
				}
				observe()
			case 8:
				// forwarding is lost, and an ordinary route for the same key comes and goes within the 2 s after
				direct(h.state, key, advertisement{routerID: adv.routerID, seqno: adv.seqno + 1})
				direct(h.state, key, advertisement{routerID: adv.routerID, seqno: adv.seqno + 1, metric: MetricInfinity})
				ordinary(peer, key, advertisement{routerID: adv.routerID, seqno: adv.seqno, metric: 1})
				ordinary(peer, key, advertisement{routerID: adv.routerID, seqno: adv.seqno, metric: MetricInfinity})
			}
			check(step)
		}
	})
}

// repeated lists the ordinary repeats with their times. Which of two holders of one origin a row is charged to follows the order of a map.
func repeated(s *Speaker) map[sourceKey]starveRetry {
	out := make(map[sourceKey]starveRetry)
	for id, retry := range s.starveRetries {
		row := *retry
		row.asker = ""
		out[id] = row
	}
	return out
}

func TestDirectSeqnoRequestAdmission(t *testing.T) {
	now := *directClock(t)
	key := clockReadKey(2)
	one := map[routeKey]struct{}{key: {}}
	foreign := [8]byte{1}
	pbt.Check(t, func(ht *hegel.T) {
		seqno := hegel.Draw(ht, pbt.Spanning[uint16](0, 65535))
		ahead := hegel.Draw(ht, pbt.Spanning[uint16](2, 32767))
		for _, route := range []string{"learned", "absent", "originated"} {
			for i := range 8 {
				allocated, self, newer := i&1 != 0, i&2 != 0, i&4 != 0
				allowed := route == "originated" && allocated
				raise := allowed && self && newer
				s, h, transit := directSpeaker(ht)
				n := h.state
				s.noTransit = false
				s.originSeqno = seqno
				var advertised, owed map[routeKey]struct{}
				switch route {
				case "learned":
					adv := advertisement{routerID: foreign, seqno: seqno, metric: 96}
					s.handlePacketLocked(transit, transit.addr, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
					got, ok := s.HostRouteExcludingHandoff(key.dest.Addr())
					if !ok || got.Via != transit.peer.ID || got.RouterID != foreign || got.Seqno != seqno || got.Metric == MetricInfinity {
						ht.Fatal("missing finite transit route")
					}
				case "originated":
					s.SetOriginated([]OriginatedRoute{{Destination: key.dest}})
					advertised = one
				}
				s.updateActions(now)
				s.updatePending = false
				if !allocated {
					s.SetDirectOwners(directIdentity(0), nil)
					owed = advertised
				}

				req := SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: foreign, Seqno: seqno, HopCount: 2}
				if self {
					req.RouterID = s.routerID
				}
				if newer {
					req.Seqno += ahead
				}
				tlv := EncodeSeqnoRequest(req)
				if got, err := DecodeSeqnoRequest(tlv.Body); err != nil || got != req {
					ht.Fatalf("invalid seqno request %+v, error %v", got, err)
				}
				s.mu.Lock()
				actions, acked := s.handlePacketLocked(n, n.addr, EncodePacket([]RawTLV{tlv}), now, nowMicros())
				idle := len(s.starveRetries)+len(s.directAsks.retries)+len(s.directAsks.asked) == 0 && len(s.pendingSeqno) == 0 && len(s.pendingByAsker) == 0 && len(s.askedSeqno) == 0 && s.nextRequestSweep.IsZero()
				s.mu.Unlock()
				if len(acked) != 0 || !idle {
					ht.Fatalf("unexpected request state for %s route, allocated %t, self %t, newer %t", route, allocated, self, newer)
				}
				if s.updatePending || !maps.Equal(n.owed, owed) || len(transit.owed) != 0 ||
					!maps.Equal(n.advertised, advertised) || !maps.Equal(transit.advertised, advertised) {
					ht.Fatalf("request changed advertisements or debt for %s route, allocated %t", route, allocated)
				}
				requested := directEvents(s, "babel.seqno.requested", "raised")
				if allowed && self {
					if len(requested) != 1 || requested[0] != strconv.FormatBool(raise) {
						ht.Fatalf("request events %q, want raised %t", requested, raise)
					}
				} else if len(requested) != 0 {
					ht.Fatalf("unexpected request event for %s route, allocated %t, self %t", route, allocated, self)
				}
				if s.originSeqno != seqno || !s.lastRequestRaise.IsZero() || len(directEvents(s, "babel.seqno.raised", "")) != 0 {
					ht.Fatal("request raised the seqno before update construction")
				}

				want := map[*neighborState]netip.Addr{}
				wantSeqno := seqno
				if raise {
					if len(actions) != 0 || s.raiseOwed.cause != raisedByRequest || s.raiseOwed.peer != n.peer.ID ||
						!maps.Equal(s.raiseOwed.asked, one) || !maps.Equal(s.routes.dirty, one) {
						ht.Fatal("newer self request did not defer exactly one raise for the host")
					}
					actions = s.triggeredActions(now)
					wantSeqno++
					want[n], want[transit] = multicastGroup, multicastGroup
					raised := directEvents(s, "babel.seqno.raised", "cause")
					if s.originSeqno != wantSeqno || !s.lastRequestRaise.Equal(now) || len(raised) != 1 || raised[0] != raisedByRequest {
						ht.Fatalf("triggered seqno %d, want one raise from %d", s.originSeqno, seqno)
					}
				} else if allowed {
					want[n] = n.addr
				}
				if s.raiseOwed.cause != "" || s.raiseOwed.peer != "" || len(s.raiseOwed.asked) != 0 || len(s.routes.dirty) != 0 {
					ht.Fatal("request left a raise or dirty route")
				}
				if len(actions) != len(want) {
					ht.Fatalf("got %d actions for %s route, allocated %t, self %t, newer %t, want %d", len(actions), route, allocated, self, newer, len(want))
				}
				for _, a := range actions {
					if dest, ok := want[a.neighbor]; !ok || a.dest != dest {
						ht.Fatal("unexpected seqno reply destination")
					}
					delete(want, a.neighbor)
					if len(a.tlvs) != 2 || a.tlvs[0].Type != TLVRouterID || a.tlvs[1].Type != TLVUpdate {
						ht.Fatal("expected one router ID and one update")
					}
					id, _, err := DecodeRouterID(a.tlvs[0].Body)
					if err != nil || id != s.routerID {
						ht.Fatalf("wrong reply router ID %x, error %v", id, err)
					}
					var dec PrefixDecoder
					u, err := dec.Decode(a.tlvs[1].Body)
					if err != nil || u.Ignore || u.HasRouterID && u.RouterID != s.routerID || u.AE != AEIPv6 ||
						u.Plen != key.dest.Bits() || !bytes.Equal(u.Prefix, key.dest.Addr().AsSlice()) ||
						u.SourcePrefix != key.source || u.Metric != 0 || u.Seqno != wantSeqno {
						ht.Fatalf("got update %+v, error %v, want local host at seqno %d", u, err, wantSeqno)
					}
				}
			}
		}
	})
}
