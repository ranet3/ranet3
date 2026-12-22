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
			h.Ready()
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
		h.Ready()
		if got := len(directEvents(s, "handoff.ready", "evidence")); got != len(lengths) {
			ht.Fatalf("unmarked answer changed the ready count to %d", got)
		}
		h.MarkLinkUp()
		h.Ready()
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
		var holds, signals, answers []string
		var release time.Time
		var marked *PeerHandle
		check := func() {
			want := transit
			if len(answers) == len(holds) && !now.Before(release) {
				want = h.state
			}
			wantHop(ht, s, key, want)
			wantDirectHolds(ht, s, holds...)
			wantDirectSignals(ht, s, signals...)
			wantDirectReady(ht, s, answers...)
		}
		lengths := [...]int{10, 20, 40, 80, 160}
		for step := range 24 {
			delay := hegel.Draw(ht, pbt.Spanning(0, 15))
			*now = now.Add(time.Duration(delay) * time.Second)
			s.sweepExpiredLocked(*now)
			check()
			action := hegel.Draw(ht, pbt.Spanning(0, 5))
			if step == 0 {
				action = 0
			}
			switch action {
			case 0:
				if len(answers) == len(holds) {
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
				h.Ready()
				if len(answers) < len(holds) && h == marked {
					answers = append(answers, "ike_answer")
				}
			case 3:
				h.MarkLinkUp()
				h.Ready()
				if len(answers) < len(holds) {
					answers = append(answers, "ike_answer")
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
				old.MarkLinkUp()
				old.Ready()
				old.Close()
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
				h = join("direct", s.AddDirectPeer)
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
			case 4:
				h.Unselect(LinkDown)
			case 5:
				h.MarkLinkUp()
				h.Ready()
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
				idle := len(s.starveRetries) == 0 && len(s.pendingSeqno) == 0 && len(s.pendingByAsker) == 0 && len(s.askedSeqno) == 0 && s.nextRequestSweep.IsZero()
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
