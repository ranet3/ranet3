// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func recomputePrefix(i int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, byte(i >> 8), byte(i), 15: 1}), 128)
}

// recomputeOrigin is the one router id every neighbor names for key i, as in a
// mesh where every route to a prefix leads back to the node announcing it
func recomputeOrigin(i int) [8]byte { return [8]byte{0xaa, byte(i >> 8), byte(i)} }

// recomputeSpeaker is a speaker with neighbors peers, each a real peer whose
// sends are sealed and discarded, and no routes. Each neighbor is up after its
// first Hello.
func recomputeSpeaker(t *testing.T, neighbors int) (*Speaker, []*neighborState) {
	t.Helper()
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	states := make([]*neighborState, 0, neighbors)
	for i := range neighbors {
		n := s.AddPeer(newTestPeer(t, fmt.Sprintf("peer%03d", i), nil).Peer, identity.Identity{}).state
		n.addr = netip.AddrFrom16([16]byte{0xfe, 0x80, 14: byte(i >> 8), 15: byte(i)})
		states = append(states, n)
	}
	return s, states
}

func selectedID(entry *keyEntry) string {
	if entry.selected.neighbor == nil {
		return "none"
	}
	return entry.selected.neighbor.peer.ID
}

func recomputeHello(seqno, interval, rxcost uint16) []byte {
	return EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: seqno, Interval: interval}), EncodeIHU(IHU{RxCost: rxcost, Interval: interval})})
}

// TestHelloReadsItsNeighborsRoutes is the regression check for what one Hello
// costs under the speaker's lock, which every session's receive path takes for
// each babel packet it delivers. In a full mesh every neighbor offers every
// key, and a Hello and IHU from a neighbor whose route is selected for no key
// weighs that route's cost and the selected route's for each key, where
// reselecting every key it offers in full weighs every neighbor's route,
// neighbors x prefixes of them. routeTable.weighed counts the costs weighed.
func TestHelloReadsItsNeighborsRoutes(t *testing.T) {
	const neighbors, prefixes = 64, 64
	s, states := recomputeSpeaker(t, neighbors)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range states {
		s.handlePacketLocked(n, n.addr, recomputeHello(1, 400, 96), now, nowMicros())
	}
	for i := range prefixes {
		for j, n := range states {
			s.routes.update(n, routeKey{dest: recomputePrefix(i)},
				advertisement{routerID: recomputeOrigin(i), seqno: 1, metric: uint16(100 + j)}, time.Hour, now)
		}
	}
	for key, entry := range s.routes.entries {
		if len(entry.routes) != neighbors || entry.selected.neighbor != states[0] {
			t.Fatalf("%s holds %d routes and selects %s, want %d and peer000", describeRoute(key), len(entry.routes), selectedID(entry), neighbors)
		}
	}
	quiet := states[neighbors-1]
	before := s.routes.weighed
	s.handlePacketLocked(quiet, quiet.addr, recomputeHello(2, 400, 96), now.Add(time.Second), nowMicros())
	if reads, limit := s.routes.weighed-before, 4*prefixes; reads > limit {
		t.Fatalf("a Hello and IHU from a neighbor selected for no key weighed %d route costs, want at most %d for %d keys, every neighbor's route of every key being %d",
			reads, limit, prefixes, neighbors*prefixes)
	}
	for key, entry := range s.routes.entries {
		if entry.selected.neighbor != states[0] {
			t.Fatalf("%s selects %s after the Hello, want peer000", describeRoute(key), selectedID(entry))
		}
	}
}

// TestHelloAfterTheSelectedRouteExpiredReselects covers a run-loop pass that
// comes late, behind the speaker's lock: the selected route's hold has run out
// and no pass has retracted it yet when a Hello from another neighbor arrives.
// A full reselection retracts the expired route and selects the other
// neighbor's, and the narrowed one has to as well rather than keep a selection
// whose cost has not moved.
func TestHelloAfterTheSelectedRouteExpiredReselects(t *testing.T) {
	key := routeKey{dest: recomputePrefix(1)}
	a, b := &neighborState{peer: &netstack.Peer{ID: "a"}}, &neighborState{peer: &netstack.Peer{ID: "b"}}
	makeNeighborReachable(a)
	makeNeighborReachable(b)
	rt := newRouteTable(func(routeKey, routeSelection, *neighborState) {})
	now := time.Now()
	rt.update(a, key, advertisement{routerID: recomputeOrigin(1), seqno: 1, metric: 100}, 10*time.Second, now)
	rt.update(b, key, advertisement{routerID: recomputeOrigin(1), seqno: 1, metric: 200}, time.Hour, now)
	entry := rt.entries[key]
	if entry.selected.neighbor != a {
		t.Fatalf("selected %s, want a, the cheaper route", selectedID(entry))
	}
	// the pass at the refresh deadline queues a's refresh request, and the next
	// one, at its expiry, is late
	rt.sweepExpired(entry.routes[a].refreshAt)
	rt.takeRefresh()
	if entry.selected.neighbor != a {
		t.Fatalf("the pass at the refresh deadline selected %s, want a", selectedID(entry))
	}
	rt.recomputeNeighbor(b, entry.routes[a].expiresAt.Add(time.Millisecond))
	if entry.selected.neighbor != b {
		t.Fatalf("a Hello from b after a's route expired left %s selected, want b, as a full reselection selects", selectedID(entry))
	}
}

// TestHelloAfterTheSelectedLinkLapsedReselects is the late pass of
// TestHelloAfterTheSelectedRouteExpiredReselects for the link rather than the
// route: the selected neighbor's IHU hold has run out, which makes its link
// cost infinite on the clock alone, and no pass has reselected yet when a
// Hello from another neighbor arrives.
func TestHelloAfterTheSelectedLinkLapsedReselects(t *testing.T) {
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	atBoot := boot()
	var elapsed time.Duration
	neighborHoldNow = func() time.Duration { return atBoot + elapsed }
	key := routeKey{dest: recomputePrefix(1)}
	a, b := &neighborState{peer: &netstack.Peer{ID: "a"}}, &neighborState{peer: &netstack.Peer{ID: "b"}}
	makeNeighborReachable(a)
	makeNeighborReachable(b)
	rt := newRouteTable(func(routeKey, routeSelection, *neighborState) {})
	now := time.Now()
	rt.update(a, key, advertisement{routerID: recomputeOrigin(1), seqno: 1, metric: 100}, time.Hour, now)
	rt.update(b, key, advertisement{routerID: recomputeOrigin(1), seqno: 1, metric: 200}, time.Hour, now)
	entry := rt.entries[key]
	if entry.selected.neighbor != a {
		t.Fatalf("selected %s, want a, the cheaper route", selectedID(entry))
	}
	elapsed = 2 * time.Minute
	makeNeighborReachable(b)
	if cost := a.linkCost(neighborHoldNow(), rt.cost); cost != MetricInfinity {
		t.Fatalf("a's link costs %d two minutes after its IHU hold, want infinity, so the case proves nothing", cost)
	}
	rt.recomputeNeighbor(b, now.Add(elapsed))
	if entry.selected.neighbor != b {
		t.Fatalf("a Hello from b after a's link lapsed left %s selected, want b, as a full reselection selects", selectedID(entry))
	}
}
