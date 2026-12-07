// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func routePacket(prefix netip.Prefix, routerID byte, metric, interval uint16) []byte {
	return buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{routerID}),
		EncodeUpdate(Update{AE: updateAE(prefix), Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
			Seqno: 1, Metric: metric, Interval: interval}),
	}))
}

func addReachablePeer(t *testing.T, s *Speaker, id string, cost uint16) *netstack.Peer {
	p := newTestPeer(t, id, nil).Peer
	s.AddPeer(p, identity.Identity{})
	s.Receive(p, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		EncodeHello(Hello{Seqno: 1, Interval: 1000}), EncodeIHU(IHU{RxCost: cost, Interval: 1000}),
	})))
	return p
}

func TestStubSelectsLowestCostAndReselectsOnWorsening(t *testing.T) {
	s, _, _ := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("10.5.0.0/16")
	src := netip.MustParseAddr("192.0.2.1")
	a := addReachablePeer(t, s, "a", 100)
	b := addReachablePeer(t, s, "b", 10)
	s.Receive(a, routePacket(dest, 1, 20, 1000))
	s.Receive(b, routePacket(dest, 2, 20, 1000))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != b {
		t.Error("did not select the cheaper link to an independent origin")
	}
	s.Receive(b, routePacket(dest, 2, 1, 1000))
	s.Receive(b, routePacket(dest, 2, 500, 1000))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != a {
		t.Error("kept a worsened route instead of selecting the existing fallback")
	}
}

func TestStubPrefersLocalPrefixAfterRouterIDChanges(t *testing.T) {
	s, _, _ := captureSpeaker(t, Config{})
	p := addReachablePeer(t, s, "remote", 10)
	dest := netip.MustParsePrefix("10.5.0.0/16")
	s.Originate(dest)
	s.Receive(p, routePacket(dest, 99, 10, 1000))
	if _, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict == netstack.RoutePeer {
		t.Fatal("installed a reflected local prefix from a previous router ID")
	}
}

func TestReceiveFromReplacedPeerCannotChangeRoutes(t *testing.T) {
	s, _, _ := captureSpeaker(t, Config{})
	old := addReachablePeer(t, s, "remote", 10)
	addReachablePeer(t, s, "remote", 10)
	dest := netip.MustParsePrefix("10.5.0.0/16")
	s.Receive(old, routePacket(dest, 99, 10, 1000))
	if _, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict == netstack.RoutePeer {
		t.Fatal("a retired session installed a route through its replacement")
	}
}

// remoteExpiryWait bounds how long a test waits for a route to stop forwarding at the expiry its neighbor named, and stays under every timer of the speaker's own that would otherwise expire it
const remoteExpiryWait = 500 * time.Millisecond

// remoteExpiryPoll is the pause between two looks at whether that route still forwards
const remoteExpiryPoll = time.Millisecond

func TestExpiryUsesRemoteDeadlines(t *testing.T) {
	for _, expiry := range []string{"update", "ihu", "hello"} {
		t.Run(expiry, func(t *testing.T) {
			s, _, _ := captureSpeaker(t, Config{Hello: dur(time.Second), Update: dur(4 * time.Second)})
			p := addReachablePeer(t, s, "remote", 10)
			dest := netip.MustParsePrefix("10.5.0.0/16")
			interval := uint16(1000)
			switch expiry {
			case "update":
				interval = 1
			case "ihu":
				s.Receive(p, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup,
					EncodePacket([]RawTLV{EncodeIHU(IHU{RxCost: 10, Interval: 1})})))
			case "hello":
				s.Receive(p, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup,
					EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 2, Interval: 1})})))
			}
			s.Receive(p, routePacket(dest, 1, 20, interval))
			if len(s.mesh.Routes.Debug()) != 1 {
				t.Fatal("route never became reachable")
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); _ = s.Run(ctx) }()
			defer func() { cancel(); <-done }()
			// The prefix stops forwarding at expiry. Its entry is held a while
			// longer as unreachable, RFC 8966 section 3.5.4, so what is under
			// test here is the lookup rather than the size of the table.
			deadline := time.Now().Add(remoteExpiryWait)
			for forwards(s.mesh, dest) && time.Now().Before(deadline) {
				time.Sleep(remoteExpiryPoll)
			}
			if forwards(s.mesh, dest) {
				t.Fatal("route expiry waited for the much slower local timers")
			}
		})
	}
}

// forwards reports whether the mesh would send a packet for this prefix to a
// peer. A prefix held as unreachable answers false: it does not forward and it
// does not fall through to a covering route.
func forwards(mesh *netstack.Mesh, dest netip.Prefix) bool {
	_, verdict, _ := mesh.Routes.Resolve(dest.Addr(), dest.Addr())
	return verdict == netstack.RoutePeer
}

// RFC 8966 section 4.6.9: the next hop for an Update "is taken from the last
// preceding Next Hop TLV with a matching address family ... if no such TLV
// exists, it is taken from the network-layer source address of this packet if
// it belongs to the same address family as the prefix being announced", and
// "otherwise, this Update MUST be ignored." Every babel packet here is IPv6, so
// an AE 1 prefix has neither unless the packet says so, and installing one
// anyway points a route at an address this node was never given.
func TestIPv4UpdateWithNoNextHopIsIgnored(t *testing.T) {
	dest := netip.MustParsePrefix("10.5.0.0/16")
	src := netip.MustParseAddr("192.0.2.1")
	plain := EncodeUpdate(Update{AE: AEIPv4, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
		Seqno: 1, Metric: 20, Interval: 1000})

	s, _, _ := captureSpeaker(t, Config{})
	a := addReachablePeer(t, s, "a", 100)
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup,
		EncodePacket([]RawTLV{EncodeRouterID([8]byte{1}), plain})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != nil {
		t.Error("an IPv4 update with no next hop of its own family was installed")
	}

	// Nor does an IPv6 next hop that happens to spell an IPv4 address. Section
	// 4.6.9 matches "the last preceding Next Hop TLV with a matching address
	// family (IPv4 or IPv6)", and the family is the address encoding, not the
	// shape of the bytes: net.IP.To4 reports ::ffff:a.b.c.d as IPv4 and would
	// enable every AE 1 Update behind an AE 2 TLV.
	mapped := RawTLV{Type: TLVNextHop, Body: append([]byte{AEIPv6, 0},
		net.ParseIP("::ffff:192.0.2.254").To16()...)}
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		mapped, EncodeRouterID([8]byte{1}), plain,
	})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != nil {
		t.Error("an IPv4 update behind a v4-mapped IPv6 next hop was installed")
	}

	// The same prefix with a next hop the packet actually names is taken.
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		EncodeNextHop(net.ParseIP("192.0.2.254")),
		EncodeRouterID([8]byte{1}), plain,
	})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != a {
		t.Error("an IPv4 update carrying a next hop was ignored too")
	}

	// And the withdrawal of it needs no next hop, by RFC 8966 section 4.6.9:
	// "If the metric field is FFFF hexadecimal, this TLV specifies a
	// retraction. In that case, the router-id, next hop, and seqno are not
	// used." RFC 9229 section 2.1 says a node "MAY send IPv4 retractions only"
	// on a link with no IPv4 address, which is this one.
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv4, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Seqno: 2, Metric: MetricInfinity, Interval: 1000}),
	})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got == a {
		t.Error("an IPv4 retraction was ignored, so the prefix is held until it expires and advertised onward meanwhile")
	}
}

// RFC 8966 section 4.1.3 has "A router-id MUST NOT consist of either all binary
// zeroes ... or all binary ones", and a route taken under one would be relayed
// under it. An Update after one, from a Router-Id TLV or the R flag of section
// 4.6.9, has no router-id, as after none at all, so a finite one is not taken.
func TestUpdateUnderAnInvalidRouterIDIsNotTaken(t *testing.T) {
	update := func(dest netip.Prefix, flags byte) RawTLV {
		tlv := EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Seqno: 1, Metric: 20, Interval: 1000})
		tlv.Body[1] |= flags
		return tlv
	}
	short := netip.MustParsePrefix("2001:db8:5::/48")
	for _, test := range []struct {
		name string
		tlvs []RawTLV
	}{
		{"all zeroes", []RawTLV{EncodeRouterID([8]byte{}), update(short, 0)}},
		{"all ones", []RawTLV{EncodeRouterID([8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), update(short, 0)}},
		{"all zeroes after a valid one", []RawTLV{EncodeRouterID([8]byte{1}), EncodeRouterID([8]byte{}), update(short, 0)}},
		{"R flag deriving all zeroes", []RawTLV{update(short, updateFlagRouterID)}},
		{"R flag deriving all zeroes after a valid one", []RawTLV{EncodeRouterID([8]byte{1}), update(short, updateFlagRouterID)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, _, _ := captureSpeaker(t, Config{})
			a := addReachablePeer(t, s, "a", 100)
			s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket(test.tlvs)))
			s.mu.Lock()
			_, learned := s.routes.entries[routeKey{dest: short}]
			s.mu.Unlock()
			if learned {
				t.Error("a route was taken under a router-id of all zeroes or all ones, and is relayed under it")
			}
		})
	}
}

// A retraction after a router-id of all zeroes has no router-id, as after none
// at all, and retracts the route its neighbor last advertised under that
// route's origin.
func TestRetractionUnderAnInvalidRouterIDKeepsTheRoutesOrigin(t *testing.T) {
	short := netip.MustParsePrefix("2001:db8:5::/48")
	s, _, _ := captureSpeaker(t, Config{})
	a := addReachablePeer(t, s, "a", 100)
	s.Receive(a, routePacket(short, 1, 20, 1000))
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{}),
		EncodeUpdate(Update{AE: AEIPv6, Plen: short.Bits(), Prefix: short.Addr().AsSlice(),
			Seqno: 1, Metric: MetricInfinity, Interval: 1000}),
	})))
	s.mu.Lock()
	var left routeInfo
	route := s.routes.route(s.neighbors["a"], routeKey{dest: short})
	if route != nil {
		left = *route
	}
	s.mu.Unlock()
	if route == nil || left.rxMetric != MetricInfinity || left.routerID != ([8]byte{1}) {
		t.Errorf("a retraction under an invalid router-id left the route at metric %d under %x, want it at infinity under its origin", left.rxMetric, left.routerID)
	}
}

// RFC 8966 section 4.6.6 on the IHU's Interval: "An upper bound, expressed in
// centiseconds, on the time after which the sending node will send a new IHU", and
// "this MUST NOT be 0." The hold is computed from it, so honoring a zero puts
// the expiry at the moment it arrived, takes the link cost to infinity and
// unselects every route through this neighbor in the same call. One eight-byte
// TLV then retracts everything the neighbor carries, and the retraction goes
// on to the rest of the mesh. PrefixDecoder refuses the identical rule on the
// Update TLV. This is the other half of it.
func TestZeroIHUIntervalIsIgnoredRatherThanHonored(t *testing.T) {
	dest := netip.MustParsePrefix("10.5.0.0/16")
	src := netip.MustParseAddr("192.0.2.1")
	s, _, _ := captureSpeaker(t, Config{})
	a := addReachablePeer(t, s, "a", 100)
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		EncodeNextHop(net.ParseIP("192.0.2.254")), EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv4, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Seqno: 1, Metric: 20, Interval: 1000}),
	})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != a {
		t.Fatal("the route was not selected, so this proves nothing")
	}
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup,
		EncodePacket([]RawTLV{EncodeIHU(IHU{RxCost: 100, Interval: 0})})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != a {
		t.Error("an IHU with a zero interval unselected every route through the neighbor that sent it")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cost := s.neighbors[a.ID].linkCost(neighborHoldNow(), s.cost); cost == MetricInfinity {
		t.Error("an IHU with a zero interval took the link cost to infinity")
	}
}

// What an operator reads on the metrics endpoint. Asserting these at zero,
// their value on a node with no neighbors, cannot tell a correct
// count from no counting at all: the loop that produces both can be deleted
// with such an assertion still passing.
func TestStatsCountWhatEachNeighborSent(t *testing.T) {
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	s, err := New(Config{}, Routes{}, Runtime{}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	s.Originate(netip.MustParsePrefix("10.66.0.5/32"))
	a := addReachablePeer(t, s, "a", 100)
	b := addReachablePeer(t, s, "b", 10)
	// Two prefixes from a, one of which b also has, so the counts differ from
	// each other and from the selected total.
	s.Receive(a, routePacket(netip.MustParsePrefix("10.5.0.0/16"), 1, 20, 1000))
	s.Receive(a, routePacket(netip.MustParsePrefix("10.6.0.0/16"), 1, 20, 1000))
	s.Receive(b, routePacket(netip.MustParsePrefix("10.5.0.0/16"), 2, 20, 1000))

	stats := s.Stats()
	if got := len(stats.Neighbors); got != 2 {
		t.Fatalf("stats report %d neighbors, want two", got)
	}
	for _, want := range []struct {
		peer   string
		routes int
	}{{"a", 2}, {"b", 1}} {
		for _, neighbor := range stats.Neighbors {
			if neighbor.Peer != want.peer {
				continue
			}
			if neighbor.Routes != want.routes {
				t.Errorf("%s is reported with %d routes, want %d", want.peer, neighbor.Routes, want.routes)
			}
			if !neighbor.Alive {
				t.Errorf("%s is reported down after a hello and an IHU", want.peer)
			}
		}
	}
	if stats.Selected != 2 {
		t.Errorf("stats report %d selected routes, want the two distinct prefixes", stats.Selected)
	}
	if stats.Originated != 1 {
		t.Errorf("stats report %d originated prefixes, want one", stats.Originated)
	}
}

// RFC 8966 section 4.6.8 sets the next hop "even if it is otherwise ignored
// due to an unknown mandatory sub-TLV", and the decoder reporting that is only
// half of it: the receive path has to disregard the ignore for this TLV, the
// way it already does for Router-Id. Honoring it would drop every following
// IPv4 Update in the packet under the section 4.6.9 rule.
func TestIgnoredNextHopStillSetsTheParserState(t *testing.T) {
	dest := netip.MustParsePrefix("10.5.0.0/16")
	src := netip.MustParseAddr("192.0.2.1")
	s, _, _ := captureSpeaker(t, Config{})
	a := addReachablePeer(t, s, "a", 100)

	nextHop := EncodeNextHop(net.ParseIP("192.0.2.254"))
	nextHop.Body = append(append([]byte(nil), nextHop.Body...), 0x80, 0) // unknown, mandatory
	s.Receive(a, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, EncodePacket([]RawTLV{
		nextHop,
		EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv4, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Seqno: 1, Metric: 20, Interval: 1000}),
	})))
	if got, _, _ := s.mesh.Routes.Resolve(src, dest.Addr()); got != a {
		t.Error("the update after an ignored next hop was dropped, so the whole packet's IPv4 routes go with it")
	}
}

func TestUnknownTLVLeavesFollowingUpdatesIntact(t *testing.T) {
	s, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	keys := []routeKey{
		{dest: netip.MustParsePrefix("2001:db8:1::/64"), source: netip.MustParsePrefix("2001:db8:11::/64")},
		{dest: netip.MustParsePrefix("2001:db8:2::/64"), source: netip.MustParsePrefix("2001:db8:12::/64")},
		{dest: netip.MustParsePrefix("2001:db8:3::/64"), source: netip.MustParsePrefix("2001:db8:13::/64")},
	}
	update := func(key routeKey) RawTLV {
		return EncodeUpdate(Update{AE: AEIPv6, Plen: key.dest.Bits(), Prefix: key.dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 64, SourcePrefix: key.source})
	}
	const unknown TLVType = 127
	body := update(keys[2]).Body
	packet := EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{1}), update(keys[0]), {Type: unknown, Body: body}, update(keys[1]),
	})
	tlvs, err := DecodePacket(packet)
	if err != nil || len(tlvs) != 4 {
		t.Fatalf("packet framing = %d TLVs, %v, want four", len(tlvs), err)
	}
	if tlvs[2].Type != unknown || !bytes.Equal(tlvs[2].Body, body) {
		t.Fatalf("unknown TLV = %+v, want type %d and body %x", tlvs[2], unknown, body)
	}
	s.handlePacket(neighbor, packet)
	for _, key := range keys[:2] {
		if entry := s.routes.entries[key]; entry == nil || entry.selected.neighbor != neighbor {
			t.Errorf("valid Update %v not selected: %+v", key, entry)
		}
		if peer, ok := entryAt(s.mesh, key); !ok || peer != neighbor.peer {
			t.Errorf("forwarding entry %v = %v, %v", key, peerName(peer), ok)
		}
	}
	for _, key := range []routeKey{keys[2], {dest: keys[2].dest}} {
		if entry := s.routes.entries[key]; entry != nil {
			t.Errorf("unknown body installed route %v: %+v", key, entry)
		}
		if peer, ok := entryAt(s.mesh, key); ok {
			t.Errorf("unknown body installed forwarding entry %v through %v", key, peerName(peer))
		}
	}
}

// a Hello and an IHU each rerun route selection, RFC 8966 sections 3.4.1 and 3.4.2
func TestRouteHeardAheadOfItsLinkCostIsUsedWhenTheCostArrives(t *testing.T) {
	dest := netip.MustParsePrefix("fd00:5::/64")
	key := routeKey{dest: dest}
	route := []RawTLV{
		EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(), Interval: 6000, Seqno: 1, Metric: 60}),
	}
	hello := EncodeHello(Hello{Seqno: 1, Interval: 100})
	ihu := EncodeIHU(IHU{RxCost: 96, Interval: 300})
	for _, test := range []struct {
		name string
		// the last packet completes the link cost
		packets [][]RawTLV
	}{
		{"before its hello and its ihu", [][]RawTLV{route, {hello, ihu}}},
		{"between its hello and its ihu", [][]RawTLV{{hello}, route, {ihu}}},
		{"after its ihu and before its hello", [][]RawTLV{{ihu}, route, {hello}}},
		{"in the packet that carries its hello and its ihu", [][]RawTLV{append(slices.Clone(route), hello, ihu)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			speaker, neighbor, _ := captureSpeaker(t, Config{})
			last := len(test.packets) - 1
			for _, tlvs := range test.packets[:last] {
				speaker.handlePacket(neighbor, EncodePacket(tlvs))
			}
			if forwards(speaker.mesh, dest) {
				t.Fatal("the route was used before the link had a cost, so this proves nothing")
			}
			speaker.handlePacket(neighbor, EncodePacket(test.packets[last]))

			speaker.mu.Lock()
			held := speaker.routes.entries[key] != nil && speaker.routes.entries[key].routes[neighbor] != nil
			speaker.mu.Unlock()
			if !held {
				t.Fatal("the route was not kept")
			}
			if peer, verdict, _ := speaker.mesh.Routes.Resolve(dest.Addr(), dest.Addr()); verdict != netstack.RoutePeer || peer != neighbor.peer {
				t.Errorf("the packet that completed the link cost left the route unused, so it waits for whatever reselects next: %v", speaker.mesh.Routes.Debug())
			}
		})
	}
}
