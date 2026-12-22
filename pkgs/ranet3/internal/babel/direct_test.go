// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/trust"
)

const directInterval = 5 * time.Minute

func directIdentity(i int) identity.Identity {
	return identity.MustParse(string(rune('a'+i)) + "/" + string(rune('a'+i)))
}

func signedOwners(t tester, first int) *trust.Index {
	t.Helper()
	base := clockReadKey(0).dest.Addr()
	block := netip.PrefixFrom(base, 112)
	shared := trust.HostAddress{Address: base.String(), Shared: true}
	index, err := trust.NewIndex(trust.Document{Overlay: []string{block.String()}, Nodes: []trust.Node{
		{Name: directIdentity(first).String(), Endpoints: []trust.Endpoint{}, Addresses: []trust.HostAddress{{Address: block.String()}, shared}},
		{Name: directIdentity(0).String(), Endpoints: []trust.Endpoint{}, Addresses: []trust.HostAddress{{Address: clockReadKey(2).dest.Addr().String()}, shared}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func directSpeaker(t tester) (*Speaker, *PeerHandle, *neighborState) {
	t.Helper()
	s, err := New(Config{}, Routes{}, Runtime{RouterID: routerID("self"), Events: events.New()}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	peer := newHeldPeer(t, "direct", nil)
	s.SetDirectOwners(directIdentity(0), signedOwners(t, 1))
	h := s.addPeer(peer.Peer, directIdentity(1).At("0"), &directLink{})
	t.Cleanup(h.Close)
	r := s.AddPeer(newHeldPeer(t, "transit", nil).Peer, identity.Identity{})
	t.Cleanup(r.Close)
	for _, n := range []*neighborState{h.state, r.state} {
		makeNeighborReachable(n)
		n.addr = s.linkLocal
		n.reportedCost = 96
		n.helloInterval = directInterval
		n.ihuHoldExpiry = neighborHoldNow() + time.Hour
		n.ihuExpiry = time.Now().Add(time.Hour)
	}
	return s, h, r.state
}

// fillerKey is the i-th of the many keys that fill a table
func fillerKey(i int) routeKey {
	return routeKey{dest: netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)}), 128)}
}

func directUpdate(s *Speaker, n *neighborState, key routeKey, metric uint16, now time.Time) {
	s.handlePacketLocked(n, n.addr, updatePacket(1, key, metric, directInterval), now, nowMicros())
}

func wantHop(t tester, s *Speaker, key routeKey, want *neighborState) {
	t.Helper()
	peer, verdict, _ := s.mesh.Routes.Resolve(key.dest.Addr().Next(), key.dest.Addr())
	if want == nil {
		if verdict == netstack.RoutePeer {
			t.Fatal("unexpected forwarding route")
		}
	} else if verdict != netstack.RoutePeer || peer != want.peer {
		t.Fatalf("forwarding verdict %v, want peer %s", verdict, want.peer.ID)
	}
}

// The session of the last ordinary route closes. A retraction then carries this node's own router-id whether a direct route is left or not, so the
// answers of a packet share it alike.
func TestRetractionBesideADirectRouteNamesTheOriginItWouldWithoutOne(t *testing.T) {
	for _, linked := range []bool{false, true} {
		s, h, transit := directSpeaker(t)
		s.noTransit = false
		now := s.clock.now()
		key := clockReadKey(1)
		other := &neighborState{advertised: make(map[routeKey]struct{})}
		directUpdate(s, transit, key, 96, now)
		s.advertiseTo(other, key, true, now)
		if linked {
			directUpdate(s, h.state, key, 0, now)
		}
		s.routes.dropRoute(transit, key, s.routes.entries[key], now)
		if tlvs, _ := s.advertiseTo(other, key, true, now); !slices.Equal(tlvs[0].Body, EncodeRouterID(s.routerID).Body) {
			t.Errorf("with a direct route %t the retraction carries router-id %x, want this node's own, %x", linked, tlvs[0].Body, EncodeRouterID(s.routerID).Body)
		}
	}
}

func TestDirectSelectionKeepsTransitFeasible(t *testing.T) {
	s, h, transit := directSpeaker(t)
	other := s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
	defer other.Close()
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, now)
	before, _, _ := s.advertisementFor(key)
	s.advertiseTo(other.state, key, false, now)
	s.routes.takeDirty()
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
	if stat, ok := s.HostRouteExcludingHandoff(key.dest.Addr()); !ok || stat.Destination != key.dest || stat.Via != transit.peer.ID || stat.RouterID != before.routerID || stat.Seqno != before.seqno || stat.Metric != before.metric {
		t.Fatal("exchange lost the transit route")
	}
	if adv, via, ok := s.advertisementFor(key); !ok || adv != before || via != transit {
		t.Errorf("direct route changed transit advertisement from %+v to %+v", before, adv)
	}
	s.advertiseTo(other.state, key, false, now)
	directUpdate(s, h.state, key, MetricInfinity, now)
	wantHop(t, s, key, transit)
	if len(s.routes.dirty) != 0 {
		t.Fatal("direct selection alone triggered an update")
	}
	directUpdate(s, h.state, key, 0, now)
	directUpdate(s, transit, key, MetricInfinity, now)
	wantHop(t, s, key, h.state)
	if _, ok := s.HostRouteExcludingHandoff(key.dest.Addr()); ok {
		t.Fatal("exchange would depend on its own direct session")
	}
	if _, ok := s.routes.dirty[key]; !ok {
		t.Fatal("lost transit route needs a triggered retraction")
	}
	if tlvs, spent := s.advertiseTo(other.state, key, false, now); len(tlvs) == 0 || !spent {
		t.Fatal("transit withdrawal was not sent")
	}
}

func TestDirectChangesLeaveTheTransitIncumbentAndCheckFeasibility(t *testing.T) {
	s, h, transit := directSpeaker(t)
	r := s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
	defer r.Close()
	makeNeighborReachable(r.state)
	r.state.reportedCost = transit.reportedCost - 1
	key := clockReadKey(1)
	now := s.clock.now()
	s.handlePacketLocked(transit, s.linkLocal, EncodePacket(updateTLVs(key, advertisement{routerID: [8]byte{1}, seqno: 2, metric: 96}, directInterval)), now, nowMicros())
	s.advertiseTo(r.state, key, false, now)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, transit)
	s.handlePacketLocked(h.state, s.linkLocal, EncodePacket(updateTLVs(key, advertisement{routerID: [8]byte{1}, seqno: 2}, directInterval)), now, nowMicros())
	wantHop(t, s, key, h.state)
	s.handlePacketLocked(r.state, s.linkLocal, updatePacket(2, key, 96, directInterval), now, nowMicros())
	if got, ok := s.HostRouteExcludingHandoff(key.dest.Addr()); !ok || got.Via != transit.peer.ID {
		t.Fatal("direct selection lost transit hysteresis")
	}
	if got, ok := s.SelectedOrigin(key.dest); !ok || got != [8]byte{1} {
		t.Fatal("missing selected origin")
	}
	s.handlePacketLocked(h.state, s.linkLocal, updatePacket(3, key, 0, directInterval), now, nowMicros())
	if got, ok := s.SelectedOrigin(key.dest); !ok || got != [8]byte{3} {
		t.Fatal("selection stayed with the old origin")
	}
	directUpdate(s, h.state, key, MetricInfinity, now)
	wantHop(t, s, key, transit)
}

// The advertised route and the direct one can share an origin, the direct one a sequence number behind. Advertising the
// first raises the distance past the second, and a route in use has to stay feasible (RFC 8966 section 3.6).
func TestDirectRouteEndsWhenAnAdvertisementPassesIt(t *testing.T) {
	for _, c := range []struct {
		name  string
		seqno uint16
		keeps bool
	}{{"behind", 10, false}, {"level", 11, true}} {
		t.Run(c.name, func(t *testing.T) {
			s, h, transit := directSpeaker(t)
			other := s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
			defer other.Close()
			s.mu.Lock()
			defer s.mu.Unlock()
			now, key, id := s.clock.now(), clockReadKey(1), routerID("o")
			update := func(n *neighborState, seqno, metric uint16) {
				s.handlePacketLocked(n, n.addr, EncodePacket(updateTLVs(key, advertisement{routerID: id, seqno: seqno, metric: metric}, directInterval)), now, nowMicros())
			}
			update(transit, 11, 96)
			update(h.state, c.seqno, 0)
			wantHop(t, s, key, h.state)
			before, _, _ := s.advertisementFor(key)
			s.routes.takeDirty()
			select {
			case <-s.changed:
			default:
			}
			if tlvs := s.routeReply(other.state, RouteRequest{AE: AEIPv6, Prefix: key.dest}, now); len(tlvs) != 1 {
				t.Fatalf("answered a route request with %+v, want one update", tlvs)
			}
			want := transit
			if c.keeps {
				want = h.state
			}
			wantHop(t, s, key, want)
			if woken := len(s.changed) != 0; woken == c.keeps {
				t.Errorf("the advertisement woke a pass is %t, want %t", woken, !c.keeps)
			}
			entry := s.routes.entries[key]
			sel := s.routes.forwarding(entry)
			if route := entry.routes[sel.neighbor]; !s.routes.usable(key, route.advertised(), sel.neighbor) {
				t.Errorf("forwards over %+v, which is no longer feasible", sel)
			}
			if after, _, _ := s.advertisementFor(key); after != before || len(s.routes.dirty) != 0 || len(s.routes.starved) != 0 {
				t.Errorf("the change of next hop moved the advertised route from %+v to %+v, marked %d keys and queued %d requests",
					before, after, len(s.routes.dirty), len(s.routes.starved))
			}
		})
	}
}

// The advertisement that ends the direct route in use also makes a cheaper ordinary route usable. The neighbors told after it in the same pass are told what
// the first one was, and the next pass weighs that route and a second direct one.
func TestAdvertisementPastTheDirectRouteLeavesTheOrdinaryChoiceAlone(t *testing.T) {
	s, h, transit := directSpeaker(t)
	second, other := s.addPeer(newHeldPeer(t, "second", nil).Peer, h.state.identity, &directLink{}), s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
	defer second.Close()
	defer other.Close()
	for _, n := range []*neighborState{second.state, other.state} {
		makeNeighborReachable(n)
		n.addr, n.reportedCost = s.linkLocal, 96
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, key, id := s.clock.now(), clockReadKey(1), routerID("o")
	update := func(n *neighborState, seqno, metric uint16) {
		s.handlePacketLocked(n, n.addr, EncodePacket(updateTLVs(key, advertisement{routerID: id, seqno: seqno, metric: metric}, directInterval)), now, nowMicros())
	}
	update(transit, 1, 96)
	s.advertiseTo(other.state, key, true, now)
	update(h.state, 1, 0)
	update(second.state, 2, 0)
	update(transit, 2, 96)
	// half the seqno space ahead of the distance is not newer, and one less is
	update(other.state, 0x8001, 1)
	wantHop(t, s, key, h.state)
	before, _, _ := s.advertisementFor(key)
	s.advertiseTo(other.state, key, true, now)
	wantHop(t, s, key, transit)
	if after, via, _ := s.advertisementFor(key); after != before || via != transit {
		t.Errorf("the next neighbor is told %+v from %s, want %+v from transit", after, via.peer.ID, before)
	}
	s.sweepExpiredLocked(now)
	wantHop(t, s, key, second.state)
	if _, via, _ := s.advertisementFor(key); via != other.state {
		t.Errorf("the pass chose the ordinary route of %s, want that of other", via.peer.ID)
	}
}

// An adopted key keeps the finite routes as offers, and a direct offer alone makes way in a full table as a direct route does.
func TestDirectOfferLeftAloneByAnAdoption(t *testing.T) {
	for _, tc := range []struct {
		name             string
		direct, ordinary uint16
		want             bool
	}{
		{"ordinary route retracted", 0, MetricInfinity, true},
		{"both offered", 0, 96, false},
		{"direct route retracted", MetricInfinity, 96, false},
		{"both retracted", MetricInfinity, MetricInfinity, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, h, transit := directSpeaker(t)
			key, now := clockReadKey(1), s.clock.now()
			for n, metric := range map[*neighborState]uint16{h.state: 0, transit: 96} {
				directUpdate(s, n, key, metric, now)
			}
			directUpdate(s, h.state, key, tc.direct, now)
			directUpdate(s, transit, key, tc.ordinary, now)
			s.SetAssigned([]netip.Addr{key.dest.Addr()})
			if _, got := s.routes.directOnly[key]; got != tc.want {
				t.Errorf("known over direct links alone: %t, want %t", got, tc.want)
			}
		})
	}
}

// A full table refuses a new ordinary prefix with a direct link just where it does without one. A key known over the
// direct link alone gives up its place, as a route or as an offer for a key this node owns.
func TestDirectRoutesTakeNoPlaceOfAnOrdinaryOne(t *testing.T) {
	host, hidden := clockReadKey(1), clockReadKey(3)
	for _, known := range []string{"nothing", "route", "offer", "beside an ordinary route", "once the ordinary route has gone", "retracted twice at once"} {
		t.Run(known, func(t *testing.T) {
			var said strings.Builder
			logtest.SetDefault(t, slog.New(slog.NewTextHandler(&said, nil)))
			s, h, transit := directSpeaker(t)
			if known == "offer" {
				s.SetAssigned([]netip.Addr{host.dest.Addr()})
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			now, rt := s.clock.now(), s.routes
			adv := advertisement{routerID: routerID("t"), seqno: 1, metric: 96}
			// One place is left for the host of the direct neighbor.
			for i := range maxRouteKeys - 1 {
				rt.entries[fillerKey(i)] = &keyEntry{routes: map[*neighborState]*routeInfo{transit: {routerID: adv.routerID, seqno: 1, expiresAt: now.Add(time.Hour)}}}
			}
			if known != "nothing" {
				directUpdate(s, h.state, host, 0, now)
			}
			ordinary := known == "beside an ordinary route"
			if ordinary || known == "once the ordinary route has gone" {
				directUpdate(s, transit, host, 96, now)
			}
			if known == "once the ordinary route has gone" {
				rt.dropRoute(transit, host, rt.entries[host], now)
			}
			if known == "retracted twice at once" {
				// Two updates after a wildcard retraction have the next one take the key back twice.
				for range 2 {
					rt.retractNeighbor(h.state, now)
					directUpdate(s, h.state, host, 0, now)
					directUpdate(s, h.state, host, 0, now)
				}
				rt.retractNeighbor(h.state, now)
			}
			size := func() int { return len(rt.entries) + len(rt.offers) }
			if known != "nothing" {
				if size() != maxRouteKeys || (rt.offers[host] != nil) != (known == "offer") {
					t.Fatalf("the table holds %d keys, want %d with the host among them", size(), maxRouteKeys)
				}
				directUpdate(s, h.state, hidden, 0, now)
				if rt.entries[hidden] != nil {
					t.Error("a full table took one more direct key")
				}
			}

			for i, taken := range []bool{!ordinary, false} {
				key, want := fillerKey(maxRouteKeys+i), rt.refusedPrefixes+1
				if known == "nothing" && taken {
					want--
				}
				s.handlePacketLocked(transit, transit.addr, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
				if entry := rt.entries[key]; (entry != nil) != taken || taken && entry.selected.neighbor != transit {
					t.Errorf("new ordinary key %d is taken %t, want %t", i, entry != nil, taken)
				}
				if size() != maxRouteKeys || rt.refusedPrefixes != want {
					t.Errorf("the table holds %d keys and counted %d refusals, want %d and %d", size(), rt.refusedPrefixes, maxRouteKeys, want)
				}
			}
			if left := rt.entries[host] != nil || rt.offers[host] != nil; left != ordinary {
				t.Errorf("the host is still known %t, want %t", left, ordinary)
			}
			if known == "route" {
				wantHop(t, s, host, nil)
			}
			// the host that gave up its place was not refused, and the log keeps the two apart
			rt.log.settle()
			dropped, refused := strings.Contains(said.String(), " dropped="+host.dest.String()), strings.Contains(said.String(), " refused="+host.dest.String())
			if want := known != "nothing" && !ordinary; dropped != want || refused {
				t.Errorf("the log has the host dropped %t and refused %t, want %t and false, in\n%s", dropped, refused, want, said.String())
			}
		})
	}
}

// A direct route is never advertised, so it needs no place in the source table. It stays in use as an
// ordinary route takes the last one, and is taken up where none is left.
func TestDirectRouteNeedsNoPlaceInTheSourceTable(t *testing.T) {
	host := clockReadKey(1)
	for _, test := range []struct {
		name            string
		places, origins int
		// beside is the key whose ordinary route takes the last place
		beside routeKey
	}{
		{"its own prefix takes the last place", 1, 0, host},
		{"another prefix takes the last place", 1, 0, clockReadKey(5)},
		{"no place is left", 0, 0, routeKey{}},
		{"its prefix has all the origins it takes", 1, maxOriginsPerPrefix, routeKey{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, h, transit := directSpeaker(t)
			other := s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
			t.Cleanup(other.Close)
			s.mu.Lock()
			defer s.mu.Unlock()
			now, rt := s.clock.now(), s.routes
			for i := range maxSources - test.places {
				rt.sources[sourceKey{route: fillerKey(i)}] = &sourceEntry{seqno: 1, metric: 1, gcAt: now.Add(time.Hour)}
			}
			if test.origins != 0 {
				rt.originsPerKey[host] = test.origins
			}
			directUpdate(s, h.state, host, 0, now)
			wantHop(t, s, host, h.state)
			if rt.judged == 0 {
				t.Error("the direct route was judged and not counted")
			}
			if test.beside.dest.IsValid() {
				s.handlePacketLocked(transit, transit.addr, updatePacket(2, test.beside, 96, directInterval), now, nowMicros())
				if entry := rt.entries[test.beside]; entry == nil || entry.selected.neighbor != transit || len(rt.sources) != maxSources {
					t.Fatalf("the ordinary route is %+v beside %d sources, want it selected and %d", entry, len(rt.sources), maxSources)
				}
				wantHop(t, s, host, h.state)
			}
			s.sweepExpiredLocked(now)
			s.triggeredActions(now)
			wantHop(t, s, host, h.state)
			s.routeReply(other.state, RouteRequest{AE: AEIPv6, Prefix: host.dest}, now)
			wantHop(t, s, host, h.state)
			directUpdate(s, h.state, host, 0, now)
			wantHop(t, s, host, h.state)
			if rt.refusedOrigins != 0 {
				t.Errorf("%d origins were refused, want none", rt.refusedOrigins)
			}
		})
	}
}

// A neighbor spends a share of the source table over an ordinary session, and a direct session with the same peer ID follows.
// The direct route stays in use while an ordinary route of its origin is selected, advertised and retracted.
func TestDirectRouteNeedsNoShareOfTheSourceTable(t *testing.T) {
	host := clockReadKey(1)
	for _, test := range []struct {
		name  string
		share int
		key   func(i int) routeKey
	}{
		{"its prefix", maxOriginsPerPrefixPerNeighbor, func(int) routeKey { return host }},
		{"the whole table", maxSourcesPerNeighbor, fillerKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, h, transit := directSpeaker(t)
			ordinary := s.AddPeer(newHeldPeer(t, "second", nil).Peer, h.state.identity)
			other := s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
			t.Cleanup(other.Close)
			now := s.clock.now()
			makeNeighborReachable(ordinary.state)
			ordinary.state.addr = s.linkLocal
			s.mu.Lock()
			for i := range test.share {
				key, adv := test.key(i), advertisement{routerID: clockReadOrigin(i), seqno: 1, metric: 96}
				s.handlePacketLocked(ordinary.state, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
				s.routeReply(other.state, RouteRequest{AE: AEIPv6, Prefix: key.dest}, now)
			}
			why, _ := s.routes.originRefusal(host, "second")
			s.mu.Unlock()
			if !strings.HasPrefix(why, "this neighbor has spent its share") {
				t.Fatalf("a new origin is refused as %q, want the share spent", why)
			}

			second := s.addPeer(newHeldPeer(t, "second", nil).Peer, h.state.identity, &directLink{})
			t.Cleanup(second.Close)
			makeNeighborReachable(second.state)
			second.state.addr = s.linkLocal
			for _, step := range []func(){
				func() { directUpdate(s, second.state, host, 0, now) },
				func() { directUpdate(s, transit, host, 96, now) },
				func() { s.routeReply(other.state, RouteRequest{AE: AEIPv6, Prefix: host.dest}, now) },
				func() { directUpdate(s, transit, host, MetricInfinity, now) },
				func() { directUpdate(s, second.state, host, 0, now) },
			} {
				step()
				wantHop(t, s, host, second.state)
			}
			// This node takes the address for itself and gives it up while the link is down. The offer waits for the link, not for a seqno.
			second.state.alive = false
			s.SetAssigned([]netip.Addr{host.dest.Addr()})
			s.SetAssigned(nil)
			if s.routes.route(second.state, host) == nil || len(s.routes.starved) != 0 {
				t.Errorf("the direct route is %+v beside the requests %+v, want it kept and none", s.routes.route(second.state, host), s.routes.starved)
			}
		})
	}
}

// The last ordinary route goes while the direct link is down. A prefix with all the origins it takes then stays unreachable for
// the direct route that waits, as any other does, and no covering route serves it.
func TestDirectRouteThatWaitsKeepsItsPrefixUnreachable(t *testing.T) {
	for _, origins := range []int{1, maxOriginsPerPrefix + 1} {
		s, h, transit := directSpeaker(t)
		host := clockReadKey(1)
		s.mu.Lock()
		now, rt := s.clock.now(), s.routes
		h.state.alive = false
		directUpdate(s, h.state, host, 0, now)
		s.handlePacketLocked(transit, transit.addr, updatePacket(2, host, 96, directInterval), now, nowMicros())
		rt.originsPerKey[host] = origins
		rt.dropRoute(transit, host, rt.entries[host], now)
		_, verdict, _ := s.mesh.Routes.Resolve(host.dest.Addr().Next(), host.dest.Addr())
		s.mu.Unlock()
		if verdict != netstack.RouteHeld {
			t.Errorf("with %d origins the prefix has the verdict %v, want it held", origins-1, verdict)
		}
	}
}

func TestDirectExportsOnlyOwnHost(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	local := clockReadKey(2)
	block := netip.PrefixFrom(local.dest.Addr(), 112).Masked()
	s.Originate(local.dest)
	s.Originate(block)
	s.Originate(clockReadKey(3).dest)
	s.OriginateFrom(local.dest, block)
	directUpdate(s, transit, clockReadKey(1), 96, now)
	for _, s.noTransit = range []bool{false, true} {
		for _, key := range []routeKey{local, {dest: block}, {dest: local.dest, source: block}, clockReadKey(1), clockReadKey(3)} {
			tlvs, _ := s.advertiseTo(h.state, key, true, now)
			var dec PrefixDecoder
			adv, err := dec.Decode(tlvs[len(tlvs)-1].Body)
			if err != nil || (adv.Metric == 0) != (key == local) || key != local && adv.Metric != MetricInfinity {
				t.Fatalf("wrong direct export for /%d, metric %d, err %v", key.dest.Bits(), adv.Metric, err)
			}
		}
	}
	s.SetDirectOwners(directIdentity(0), nil)
	if _, spent := s.advertiseTo(h.state, local, false, now); !spent {
		t.Fatal("withdrawn allocation was still advertised")
	}
}

func directEvents(s *Speaker, kind, field string) []string {
	var values []string
	for _, e := range s.events.Recorded(everything, 0) {
		if e.Kind == kind {
			values = append(values, e.Attrs[field])
		}
	}
	return values
}

func directClock(t *testing.T) *time.Time {
	now := time.Now()
	oldWall, oldHold, oldLead := wallNow, neighborHoldNow, startLead
	// Keep every synthetic hold reading below startLead so speakerClock adds no suspend time.
	startLead = 24 * time.Hour
	neighborHoldNow = func() time.Duration { return 2 * time.Hour }
	wallNow = func() time.Time { return now }
	t.Cleanup(func() { wallNow, neighborHoldNow, startLead = oldWall, oldHold, oldLead })
	return &now
}

func TestDirectRefreshKeepsBothPaths(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, now)
	directUpdate(s, transit, key, 96, now)
	s.sweepExpiredLocked(now.Add(5 * directInterval / 2))
	got := s.routes.takeRefresh()
	for _, n := range []*neighborState{h.state, transit} {
		if !slices.Contains(got, refreshRequest{key: key, neighbor: n}) {
			t.Fatal("missing refresh for a selected route")
		}
	}
}

func TestDirectSeqnoRequestsStayOffTransit(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, now)
	directUpdate(s, h.state, key, 0, now)
	request := SeqnoRequest{AE: updateAE(key.dest), Prefix: key.dest, RouterID: [8]byte{1}, Seqno: 2, HopCount: 8}
	if got := s.seqnoReply(h.state, request, now); len(got) != 0 {
		t.Fatal("forwarded a direct request for a learned route")
	}
	if got := s.forwardTarget(key, transit); got != nil {
		t.Fatal("forwarded a transit request onto the direct link")
	}
}

func directSeqnoActions(t *testing.T, s *Speaker, n *neighborState, request SeqnoRequest, now time.Time) []sendAction {
	t.Helper()
	tlv := EncodeSeqnoRequest(request)
	if got, err := DecodeSeqnoRequest(tlv.Body); err != nil || got != request {
		t.Fatalf("decoded request %+v, want %+v, error %v", got, request, err)
	}
	actions, _ := s.handlePacketLocked(n, n.addr, EncodePacket([]RawTLV{tlv}), now, nowMicros())
	return actions
}

func wantDirectSeqnoSilence(t *testing.T, s *Speaker, n *neighborState, request SeqnoRequest, now time.Time) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.originSeqno
	advertised, owed := len(n.advertised), len(n.owed)
	actions := directSeqnoActions(t, s, n, request, now)
	if len(actions) != 0 || len(s.pendingSeqno) != 0 || len(s.pendingByAsker) != 0 || !s.nextRequestSweep.IsZero() ||
		len(s.starveRetries) != 0 {
		t.Fatalf("rejected request %+v left %d actions or pending requests", request, len(actions))
	}
	if s.pendingWorkLocked() || len(n.advertised) != advertised || len(n.owed) != owed ||
		s.originSeqno != before || !s.lastRequestRaise.IsZero() || s.raiseOwed.cause != "" || len(s.raiseOwed.asked) != 0 ||
		len(directEvents(s, "babel.seqno.requested", "")) != 0 || len(directEvents(s, "babel.seqno.raised", "")) != 0 {
		t.Fatalf("rejected request %+v changed local work or recorded a seqno event", request)
	}
}

func wantDirectSeqnoUpdate(t *testing.T, tlvs []RawTLV, key routeKey, want advertisement) {
	t.Helper()
	if len(tlvs) != 2 || tlvs[0].Type != TLVRouterID || tlvs[1].Type != TLVUpdate {
		t.Fatal("expected one Router-Id and one Update")
	}
	id, _, err := DecodeRouterID(tlvs[0].Body)
	got := updatesFor(t, tlvs, key.dest)
	if err != nil || id != want.routerID || len(got) != 1 || got[0].SourcePrefix != key.source || got[0].Seqno != want.seqno || got[0].Metric != want.metric {
		t.Fatalf("got router %x and updates %+v, want %+v for %v", id, got, want, key)
	}
}

func TestDirectSeqnoRequestsForLearnedHost(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	s.noTransit = false
	other := s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
	defer other.Close()
	makeNeighborReachable(other.state)
	h.state.addr = netip.MustParseAddr("fe80::2")
	transit.addr = netip.MustParseAddr("fe80::3")
	other.state.addr = netip.MustParseAddr("fe80::4")
	key := clockReadKey(2)
	if owner, ok := s.owners.index.Owner(key.dest.Addr()); !ok || owner != directIdentity(0).Node() {
		t.Fatal("host lacks a local allocation")
	}
	adv := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 96}
	s.handlePacketLocked(transit, transit.addr, EncodePacket(updateTLVs(key, adv, directInterval)), *now, nowMicros())
	wantHop(t, s, key, transit)
	dump := s.RouteDump()
	if len(dump) != 1 || dump[0].Originated || dump[0].Assigned || dump[0].Metric == MetricInfinity {
		t.Fatalf("expected one learned host, got %+v", dump)
	}
	initial := s.updateActions(*now)
	if len(initial) != 1 || initial[0].neighbor != other.state {
		t.Fatal("learned host was not advertised to the other ordinary peer alone")
	}
	adv.metric = dump[0].Metric
	wantDirectSeqnoUpdate(t, initial[0].tlvs, key, adv)

	request := SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: adv.routerID, Seqno: adv.seqno, HopCount: 2}
	wantDirectSeqnoSilence(t, s, h.state, request, *now)
	request.Seqno++
	wantDirectSeqnoSilence(t, s, h.state, request, *now)
	actions := directSeqnoActions(t, s, other.state, request, *now)
	if len(actions) != 1 || actions[0].neighbor != transit || actions[0].dest != transit.addr || len(actions[0].tlvs) != 1 {
		t.Fatal("ordinary request did not produce one unicast to the selected neighbor")
	}
	want := request
	want.HopCount--
	if got := seqnoRequestsFor(t, actions[0].tlvs, key.dest); !slices.Equal(got, []SeqnoRequest{want}) {
		t.Fatalf("forwarded %+v, want %+v", got, want)
	}
	index := sourceKey{route: key, routerID: adv.routerID}
	pending := pendingSeqno{seqno: request.Seqno, sentAt: *now, asker: other.state.peer.ID}
	if len(s.pendingSeqno) != 1 || s.pendingSeqno[index] != pending || len(s.pendingByAsker) != 1 || s.pendingByAsker[pending.asker] != 1 ||
		!s.nextRequestSweep.Equal(now.Add(seqnoForwardExpiry)) {
		t.Fatal("expected one pending request charged to the ordinary peer")
	}
}

func TestDirectSeqnoRequestsForUnoriginatedHost(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	key := clockReadKey(2)
	self := SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: s.routerID, Seqno: s.originSeqno + 2, HopCount: 2}
	wantDirectSeqnoSilence(t, s, h.state, self, *now)

	s.SetAssigned([]netip.Addr{key.dest.Addr()})
	s.updateActions(*now)
	s.updatePending = false
	wantDirectSeqnoSilence(t, s, h.state, self, *now)
	foreign := self
	foreign.RouterID = [8]byte{1}
	wantDirectSeqnoSilence(t, s, h.state, foreign, *now)
	actions := directSeqnoActions(t, s, transit, self, *now)
	if len(actions) != 0 || !slices.Equal(directEvents(s, "babel.seqno.requested", "raised"), []string{"false"}) {
		t.Fatal("expected one ordinary request event without a reply or raise")
	}
}

func TestDirectSeqnoRequestsAfterRevocation(t *testing.T) {
	now := directClock(t)
	s, h, ordinary := directSpeaker(t)
	key := clockReadKey(2)
	s.SetOriginated([]OriginatedRoute{{Destination: key.dest}})
	s.updateActions(*now)
	s.updatePending = false
	request := SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: [8]byte{1}, Seqno: 2, HopCount: 1}
	local := advertisement{routerID: s.routerID, seqno: s.originSeqno}
	reply := func(n *neighborState) {
		t.Helper()
		actions := directSeqnoActions(t, s, n, request, *now)
		if len(actions) != 1 || actions[0].neighbor != n || actions[0].dest != n.addr {
			t.Fatal("expected one unicast to the requester")
		}
		wantDirectSeqnoUpdate(t, actions[0].tlvs, key, local)
	}
	reply(h.state)
	s.SetDirectOwners(directIdentity(0), nil)
	wantDirectSeqnoSilence(t, s, h.state, request, *now)
	self := request
	self.RouterID, self.Seqno = s.routerID, s.originSeqno+2
	wantDirectSeqnoSilence(t, s, h.state, self, *now)
	_, advertised := h.state.advertised[key]
	_, owed := h.state.owed[key]
	if !advertised || !owed {
		t.Fatal("rejected request spent the pending withdrawal")
	}
	reply(ordinary)
}

func TestDirectSeqnoRequestRaisesOnce(t *testing.T) {
	now := directClock(t)
	s, h, _ := directSpeaker(t)
	key := clockReadKey(2)
	s.SetOriginated([]OriginatedRoute{{Destination: key.dest}})
	s.updateActions(*now)
	s.updatePending = false
	before := s.originSeqno
	request := SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: s.routerID, Seqno: before + 2, HopCount: 1}
	actions := directSeqnoActions(t, s, h.state, request, *now)
	_, asked := s.raiseOwed.asked[key]
	_, dirty := s.routes.dirty[key]
	if len(actions) != 0 || s.originSeqno != before || !s.lastRequestRaise.IsZero() || s.raiseOwed.cause != raisedByRequest ||
		s.raiseOwed.peer != h.state.peer.ID || !asked || !dirty || !slices.Equal(directEvents(s, "babel.seqno.requested", "raised"), []string{"true"}) {
		t.Fatal("expected a pending raise for the requested host before construction")
	}
	actions = s.triggeredActions(*now)
	if s.originSeqno != before+1 || s.lastRequestRaise != *now || s.raiseOwed.cause != "" ||
		!slices.Equal(directEvents(s, "babel.seqno.raised", "cause"), []string{raisedByRequest}) {
		t.Fatal("expected exactly one request raise at construction")
	}
	for _, action := range actions {
		if action.neighbor == h.state {
			wantDirectSeqnoUpdate(t, action.tlvs, key, advertisement{routerID: s.routerID, seqno: before + 1})
			return
		}
	}
	t.Fatal("missing raised update to the direct peer")
}

func TestDirectSelectionsLiveOnlyWhileForwarding(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key, other := clockReadKey(1), clockReadKey(3)
	directUpdate(s, transit, key, 96, now)
	if s.routes.direct != nil {
		t.Fatal("ordinary route allocated direct state")
	}
	directUpdate(s, h.state, key, 0, now)
	directUpdate(s, h.state, other, 0, now)
	if len(s.routes.direct) != 2 {
		t.Fatal("missing direct selections")
	}
	s.SetAssigned([]netip.Addr{key.dest.Addr()})
	if len(s.routes.direct) != 1 {
		t.Fatal("local destination kept an old direct selection")
	}
	wantHop(t, s, other, h.state)
	s.SetAssigned(nil)
	wantHop(t, s, key, h.state)
	h.Close()
	wantHop(t, s, key, transit)
	if s.routes.direct != nil {
		t.Fatal("retired direct link retained selections")
	}
}

func TestDirectUnfeasibleUpdateDoesNotTriggerTransitAnswer(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	send := func(n *neighborState, seqno, metric uint16) []sendAction {
		adv := advertisement{routerID: [8]byte{1}, seqno: seqno, metric: metric}
		actions, _ := s.handlePacketLocked(n, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
		return actions
	}
	send(transit, 1, 96)
	send(h.state, 1, 0)
	wantHop(t, s, key, h.state)
	s.advertiseTo(&neighborState{advertised: make(map[routeKey]struct{})}, key, false, now)
	s.routes.takeDirty()
	actions := send(h.state, 0, 0)
	if len(actions) != 1 || actions[0].neighbor != h.state || len(seqnoRequestsFor(t, actions[0].tlvs, key.dest)) != 1 {
		t.Fatal("the lost direct route needs one seqno request")
	}
	wantHop(t, s, key, transit)
	send(transit, 2, 96)
	if len(s.routes.dirty) != 0 {
		t.Fatal("the direct request triggered an update on a transit route that never starved")
	}
}

func TestDirectUnfeasibleIncumbentWithinMarginStillDrawsOneRequest(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, now)
	transit.reportedCost = h.state.reportedCost - 2
	directUpdate(s, transit, key, 1, now)
	wantHop(t, s, key, h.state)
	if got, ok := s.HostRouteExcludingHandoff(key.dest.Addr()); !ok || got.Metric != h.state.reportedCost-1 {
		t.Fatal("expected transit to cost one less than the direct incumbent")
	}
	s.advertiseTo(&neighborState{advertised: make(map[routeKey]struct{})}, key, false, now)
	adv := advertisement{routerID: [8]byte{1}, seqno: 0}
	actions, _ := s.handlePacketLocked(h.state, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
	wantHop(t, s, key, transit)
	if len(actions) != 1 || actions[0].neighbor != h.state {
		t.Fatal("lost direct incumbent did not draw one unicast request")
	}
	if asks := seqnoRequestsFor(t, actions[0].tlvs, key.dest); len(asks) != 1 || asks[0].Seqno != 2 || len(s.starveRetries) != 0 {
		t.Fatal("expected a single request for the next seqno without a retry")
	}
}

// The margin keeps a direct route that costs more than the ordinary one, until its own cost rises.
func TestDirectIncumbentIsLeftAsItsCostRises(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, now)
	transit.reportedCost = h.state.reportedCost - 2
	directUpdate(s, transit, key, 1, now)
	wantHop(t, s, key, h.state)
	h.state.reportedCost += 500
	s.routes.recomputeNeighbor(h.state, now)
	wantHop(t, s, key, transit)
}

func TestDirectRecoveryEndsStarvationRetries(t *testing.T) {
	for _, alternative := range []bool{false, true} {
		s, h, _ := directSpeaker(t)
		key := clockReadKey(1)
		now := s.clock.now()
		adv := advertisement{routerID: [8]byte{1}, seqno: 2, metric: 96}
		s.routes.observe(key, adv, "", now)
		adv.metric = 0
		s.routes.update(h.state, key, adv, directInterval, now)
		if alternative {
			r := s.addPeer(newHeldPeer(t, "alternative", nil).Peer, h.state.identity, &directLink{})
			t.Cleanup(r.Close)
			makeNeighborReachable(r.state)
			r.state.reportedCost = h.state.reportedCost + 1
			s.routes.update(r.state, key, adv, directInterval, now)
		}
		wantHop(t, s, key, h.state)
		directUpdate(s, h.state, key, 0, now)
		if (len(s.starveRetries) > 0) == alternative {
			t.Fatalf("wrong retry count %d with alternative %t", len(s.starveRetries), alternative)
		}
		s.routes.update(h.state, key, adv, directInterval, now)
		if got := s.retryStarvedLocked(now.Add(seqnoRetryInitial)); len(got) != 0 || len(s.starveRetries) != 0 {
			t.Fatal("recovered direct route still asks for a seqno")
		}
	}
}

func TestDirectLocalHostAdoptedAfterSourcedRoute(t *testing.T) {
	s, h, _ := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	sourced := routeKey{dest: key.dest, source: netip.PrefixFrom(key.dest.Addr(), 112).Masked()}
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
	before := s.Stats().RouteChanges
	// SetOriginated publishes the full set before it adopts its keys in map order.
	s.mu.Lock()
	s.originate[key], s.originate[sourced] = struct{}{}, struct{}{}
	s.adoptOwnLocked(sourced, now)
	s.adoptOwnLocked(key, now)
	s.mu.Unlock()
	if s.routes.direct != nil {
		t.Fatal("adopting the local host left a direct selection behind")
	}
	if s.Stats().RouteChanges != before+1 {
		t.Fatal("displaced direct selection was not counted once")
	}
	if len(s.routes.directOnly) != 0 {
		t.Fatal("adopting the local host left its key among those known over direct links alone")
	}
	s.SetOriginated(nil)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
}

func TestDirectAllocationGrantTriggersUpdate(t *testing.T) {
	s, h, _ := directSpeaker(t)
	local := clockReadKey(2)
	now := s.clock.now()
	s.SetDirectOwners(directIdentity(0), nil)
	s.Originate(local.dest)
	s.updateActions(now)
	if _, sent := h.state.advertised[local]; sent {
		t.Fatal("advertised host before its allocation")
	}
	s.SetDirectOwners(directIdentity(0), signedOwners(t, 1))
	for _, action := range s.triggeredActions(now.Add(s.triggerPace())) {
		if action.neighbor == h.state {
			if got := updatesFor(t, action.tlvs, local.dest); len(got) == 1 && got[0].Metric == 0 {
				return
			}
		}
	}
	t.Fatal("newly allocated host waited for a periodic dump")
}

func TestDirectSelectionCostsNothingPerOrdinaryKey(t *testing.T) {
	if got := unsafe.Sizeof(keyEntry{}); got != 48 {
		t.Fatalf("key entry takes %d bytes, want 48", got)
	}
}

func TestDirectWithdrawalTriggersRetraction(t *testing.T) {
	s, h, _ := directSpeaker(t)
	local := clockReadKey(2)
	s.Originate(local.dest)
	now := s.clock.now()
	updates := func(actions []sendAction) []Update {
		var got []Update
		for _, a := range actions {
			if a.neighbor == h.state {
				got = append(got, updatesFor(t, a.tlvs, local.dest)...)
			}
		}
		return got
	}
	if sent := updates(s.updateActions(now)); len(sent) != 1 || sent[0].Metric != 0 {
		t.Fatal("the direct neighbor did not get the local host route")
	}
	if sent := updates(s.triggeredActions(now)); len(sent) != 0 {
		t.Fatal("unexpected pending update")
	}
	s.SetDirectOwners(directIdentity(0), nil)
	if sent := updates(s.triggeredActions(now.Add(s.triggerPace()))); len(sent) != 1 || sent[0].Metric != MetricInfinity {
		t.Fatal("allocation withdrawal did not trigger a retraction before the next dump")
	}
}

func TestDirectOwnerReloadKeepsExistingWork(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	local := directIdentity(0)
	key, learned := clockReadKey(2), clockReadKey(1)
	s.SetDirectOwners(local, nil)
	s.SetOriginated([]OriginatedRoute{{Destination: key.dest}})
	s.updateActions(*now)
	s.updatePending = false
	if _, sent := transit.advertised[key]; !sent || len(h.state.advertised) != 0 {
		t.Fatal("expected only the ordinary peer to receive the initial export")
	}

	s.SetDirectOwners(local, signedOwners(t, 1))
	grant := s.triggeredActions(*now)
	if len(grant) != 1 || grant[0].neighbor != h.state || len(grant[0].rollback) != 1 {
		t.Fatal("expected one new export to the direct peer")
	}
	if _, sent := h.state.advertised[key]; !sent || len(h.state.owed) != 0 {
		t.Fatal("new export did not settle")
	}
	*now = h.state.nextTriggered
	s.SetDirectOwners(local, signedOwners(t, 1))
	if s.updatePending || len(h.state.owed) != 0 || len(transit.owed) != 0 || len(s.triggeredActions(*now)) != 0 {
		t.Fatal("equivalent owners triggered another update")
	}

	s.oweAgain(h.state, grant[0].rollback[0])
	directUpdate(s, transit, learned, 96, *now)
	s.SetDirectOwners(local, signedOwners(t, 1))
	if _, owed := h.state.owed[key]; !owed || len(transit.owed) != 0 {
		t.Fatal("reload changed which peer needed the lost export")
	}
	if _, dirty := s.routes.dirty[learned]; !dirty {
		t.Fatal("reload lost a pending route change")
	}
	retry := s.triggeredActions(*now)
	if len(retry) != 1 || retry[0].neighbor != h.state {
		t.Fatal("expected only the direct peer to receive the retry")
	}
	if got := updatesFor(t, retry[0].tlvs, key.dest); len(got) != 1 || got[0].Metric != 0 {
		t.Fatal("retry did not announce the local host")
	}
}
