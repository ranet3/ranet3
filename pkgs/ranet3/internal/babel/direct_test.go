// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/trust"
)

const (
	directInterval = 5 * time.Minute
	directWrap     = (1 << 32) * time.Microsecond
)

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
	h := s.AddDirectPeer(peer.Peer, directIdentity(1).At("0"), 0)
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

func TestDirectImportRequiresOwnedHost(t *testing.T) {
	s, h, _ := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
	for _, refused := range []routeKey{clockReadKey(2), {dest: netip.PrefixFrom(key.dest.Addr(), 64).Masked()}} {
		directUpdate(s, h.state, refused, 0, now)
		if s.routes.route(h.state, refused) != nil {
			t.Errorf("took unauthorized /%d", refused.dest.Bits())
		}
	}
}

func TestDirectTimeoutDelaysReturn(t *testing.T) {
	directClock(t)
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, now)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
	h.state.lastHelloHold -= time.Hour
	s.sweepExpiredLocked(now)
	wantHop(t, s, key, transit)
	s.handlePacketLocked(h.state, s.linkLocal, recomputeHello(1, centis(directInterval), 96), now, nowMicros())
	wantHop(t, s, key, transit)
	s.sweepExpiredLocked(now.Add(10*time.Second - 1))
	wantHop(t, s, key, transit)
	s.sweepExpiredLocked(now.Add(10 * time.Second))
	wantHop(t, s, key, h.state)
}

func TestDirectTimeoutBeforeRenewalAndBetweenPasses(t *testing.T) {
	for _, expire := range []string{"hello", "both", "sweep"} {
		t.Run(expire, func(t *testing.T) {
			directClock(t)
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			now := s.clock.now()
			directUpdate(s, transit, key, 96, now)
			directUpdate(s, h.state, key, 0, now)
			h.state.lastHelloHold -= time.Hour
			if expire != "hello" {
				h.state.ihuHoldExpiry = 0
			}
			if expire == "sweep" {
				s.sweepExpiredLocked(now)
			}
			s.handlePacketLocked(h.state, s.linkLocal, recomputeHello(1, centis(directInterval), 96), now, nowMicros())
			wantHop(t, s, key, transit)
			if s.Stats().Handoff.Holddowns != 1 || len(directEvents(s, "handoff.unselected", "cause")) != 0 {
				t.Fatal("wrong silent loss records")
			}
			s.sweepExpiredLocked(now.Add(10 * time.Second))
			wantHop(t, s, key, h.state)
			h.state.lastHelloHold -= time.Hour
			s.sweepExpiredLocked(now.Add(11 * time.Second))
			if !slices.Equal(directEvents(s, "handoff.holddown", "duration"), []string{"10s", "20s"}) {
				t.Fatal("a second timeout did not double the hold")
			}
		})
	}
}

func renewDirect(s *Speaker, n *neighborState, seqno uint16) {
	s.handlePacketLocked(n, s.linkLocal, recomputeHello(seqno, centis(directInterval), 96), wallNow(), nowMicros())
}

func TestDirectSignalAfterSilentLoss(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, h.state, key, 0, *now)
	h.state.lastHelloHold -= time.Hour
	s.sweepExpiredLocked(*now)
	wantDirectHolds(t, s, "10s")
	*now = now.Add(2 * time.Second)
	h.Unselect(LinkDown)
	renewDirect(s, h.state, 1)
	wantDirectHolds(t, s, "10s", "20s")
	if !s.deadlineLocked().Equal(now.Add(20 * time.Second)) {
		t.Fatal("signal did not start its own deadline after silent loss")
	}
	*now = now.Add(20 * time.Second)
	s.sweepExpiredLocked(*now)
	wantHop(t, s, key, transit)
	wantDirectReady(t, s, 0)
	h.MarkLinkUp()
	echoed(h)
	wantHop(t, s, key, h.state)
	wantDirectReady(t, s, 1)
	wantDirectSignals(t, s, "link_down")
}

func TestDirectTimeoutAcrossReady(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, h.state, key, 0, *now)
	h.Unselect(LinkDown)
	h.MarkLinkUp()
	h.state.lastHelloHold -= time.Hour
	directUpdate(s, h.state, key, 0, *now)
	wantDirectHolds(t, s, "10s")
	echoed(h)
	wantDirectReady(t, s, 1)
	s.sweepExpiredLocked(*now)
	wantDirectHolds(t, s, "10s")
	renewDirect(s, h.state, 1)
	wantHop(t, s, key, transit)
	*now = now.Add(2 * time.Second)
	h.state.lastHelloHold -= time.Hour
	s.sweepExpiredLocked(*now)
	wantDirectHolds(t, s, "10s", "20s")
	wantDirectSignals(t, s, "link_down")
	if !s.deadlineLocked().Equal(now.Add(20 * time.Second)) {
		t.Fatal("renewed link did not start a new deadline on timeout")
	}
	*now = now.Add(20 * time.Second)
	s.sweepExpiredLocked(*now)
	wantHop(t, s, key, transit)
	renewDirect(s, h.state, 2)
	wantHop(t, s, key, h.state)
	wantDirectReady(t, s, 1)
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
	directUpdate(s, h.state, key, 1, now)
	wantHop(t, s, key, transit)
}

func TestDirectReplacedHandleCannotChangeTheNewSession(t *testing.T) {
	s, h, _ := directSpeaker(t)
	replacement := s.AddDirectPeer(newHeldPeer(t, h.state.peer.ID, nil).Peer, h.state.identity, 0)
	defer replacement.Close()
	h.Unselect(LinkDown)
	h.MarkLinkUp()
	echoed(h)
	if s.Stats().Handoff.Holddowns != 0 {
		t.Fatal("retired session started a hold")
	}
	makeNeighborReachable(replacement.state)
	key := clockReadKey(1)
	directUpdate(s, replacement.state, key, 0, s.clock.now())
	wantHop(t, s, key, replacement.state)
	if s.Stats().Selected != 1 || s.RouteDump()[0].Via != replacement.state.peer.ID {
		t.Fatal("direct route missing from diagnostics")
	}
}

func addDirectPath(t tester, s *Speaker, id string, remote identity.Identity) *PeerHandle {
	t.Helper()
	h := s.AddDirectPeer(newHeldPeer(t, id, nil).Peer, remote, 0)
	t.Cleanup(h.Close)
	renewDirect(s, h.state, 1)
	return h
}

func TestDirectTimeoutAtDetach(t *testing.T) {
	for _, via := range []string{"close", "direct", "ordinary"} {
		for _, loss := range []string{"hello", "ihu", "never up", "latched", "renewed", "swept", "waiting"} {
			t.Run(via+"/"+loss, func(t *testing.T) {
				now := directClock(t)
				s, h, transit := directSpeaker(t)
				if loss == "never up" {
					h = s.AddDirectPeer(newHeldPeer(t, "cold", nil).Peer, h.state.identity, 0)
					t.Cleanup(h.Close)
				}
				n := h.state
				key := clockReadKey(1)
				directUpdate(s, transit, key, 96, *now)
				if loss != "never up" {
					directUpdate(s, n, key, 0, *now)
					wantHop(t, s, key, n)
				}
				if loss == "waiting" {
					h.Unselect(LinkDown)
					h.MarkLinkUp()
				}
				if loss == "ihu" {
					n.ihuHoldExpiry = 0
				} else if loss != "never up" {
					n.lastHelloHold -= time.Hour
				}
				switch loss {
				case "latched", "renewed":
					directUpdate(s, n, key, 0, *now)
					if loss == "renewed" {
						renewDirect(s, n, 1)
						n.lastHelloHold -= time.Hour
					}
				case "swept":
					s.sweepExpiredLocked(*now)
				}
				end := now.Add(10 * time.Second)
				*now = now.Add(3 * time.Second)
				detach := *now
				switch via {
				case "close":
					h.Close()
				case "ordinary":
					o := s.AddPeer(newHeldPeer(t, n.peer.ID, nil).Peer, n.identity)
					t.Cleanup(o.Close)
				}
				if via != "direct" {
					*now = now.Add(time.Second)
				}
				r := addDirectPath(t, s, n.peer.ID, n.identity)
				h.Close()
				downs := 1
				if loss == "never up" {
					downs = 0
				}
				if got := len(directEvents(s, "babel.neighbor.down", "")); got != downs {
					t.Fatalf("got %d neighbor downs, want %d", got, downs)
				}
				directUpdate(s, r.state, key, 0, *now)
				wantDirectReady(t, s, 0)
				if loss == "waiting" {
					wantDirectSignals(t, s, "link_down")
				} else {
					wantDirectSignals(t, s)
				}
				switch loss {
				case "ihu", "never up":
					wantDirectHolds(t, s)
					wantHop(t, s, key, r.state)
					return
				case "hello":
					end = detach.Add(10 * time.Second)
					wantDirectHolds(t, s, "10s")
				case "renewed":
					end = detach.Add(20 * time.Second)
					wantDirectHolds(t, s, "10s", "20s")
				default:
					wantDirectHolds(t, s, "10s")
				}
				wantHop(t, s, key, transit)
				*now = end.Add(-1)
				s.sweepExpiredLocked(*now)
				wantHop(t, s, key, transit)
				*now = end
				s.sweepExpiredLocked(*now)
				if loss == "waiting" {
					wantHop(t, s, key, transit)
					r.MarkLinkUp()
					echoed(r)
					wantDirectReady(t, s, 1)
				}
				wantHop(t, s, key, r.state)
			})
		}
	}
}

func TestDirectReplacementKeepsOutage(t *testing.T) {
	for _, via := range []string{"direct", "close", "ordinary", "ordinary close"} {
		for _, evidence := range []string{"early", "waiting"} {
			t.Run(via+"/"+evidence, func(t *testing.T) {
				now := directClock(t)
				start := *now
				s, h, transit := directSpeaker(t)
				key := clockReadKey(1)
				id, remote := h.state.peer.ID, h.state.identity
				directUpdate(s, transit, key, 96, *now)
				directUpdate(s, h.state, key, 0, *now)
				h.Unselect(LinkDown)
				h.MarkLinkUp()
				stamp := queueDirectHello(t, s, h.state)
				*now = start.Add(time.Second)
				var ready int
				if evidence == "early" {
					echoed(h)
					ready = 1
				}
				*now = start.Add(2 * time.Second)
				switch via {
				case "close":
					h.Close()
				case "ordinary", "ordinary close":
					o := s.AddPeer(newHeldPeer(t, id, nil).Peer, remote)
					t.Cleanup(o.Close)
					renewDirect(s, o.state, 1)
					directUpdate(s, o.state, key, 32, *now)
					o.Unselect(LinkDown)
					o.MarkLinkUp()
					echoed(o)
					wantHop(t, s, key, o.state)
					o.state.lastHelloHold -= time.Hour
					s.sweepExpiredLocked(*now)
					wantHop(t, s, key, transit)
					renewDirect(s, o.state, 2)
					wantHop(t, s, key, o.state)
					if via == "ordinary close" {
						o.Close()
					}
				}
				*now = start.Add(5 * time.Second)
				r := addDirectPath(t, s, id, remote.Node().At("1"))
				h.Close()
				wantHop(t, s, key, transit)
				directUpdate(s, r.state, key, 0, *now)
				wantHop(t, s, key, transit)
				if due := s.deadlineLocked(); !due.Equal(start.Add(10 * time.Second)) {
					t.Fatalf("replacement wakes at %s from loss, want 10s", due.Sub(start))
				}
				echoDirect(s, r.state, stamp)
				echoed(r)
				h.MarkLinkUp()
				echoed(r)
				wantDirectReady(t, s, ready)
				*now = start.Add(10*time.Second - 1)
				s.sweepExpiredLocked(*now)
				wantHop(t, s, key, transit)
				*now = start.Add(10 * time.Second)
				s.sweepExpiredLocked(*now)
				if evidence == "waiting" {
					wantHop(t, s, key, transit)
					r.MarkLinkUp()
					echoDirect(s, r.state, stamp)
					echoed(h)
					h.Unselect(AddressRemoved)
					wantDirectReady(t, s, 0)
					wantHop(t, s, key, transit)
					echoed(r)
				}
				wantHop(t, s, key, r.state)
				wantDirectReady(t, s, 1)
				wantDirectSignals(t, s, "link_down")
				wantDirectHolds(t, s, "10s")
				r.Unselect(AddressRemoved)
				wantHop(t, s, key, transit)
				wantDirectHolds(t, s, "10s", "20s")
			})
		}
	}
}

func TestDirectReplacementAfterDeadlineBeforeSweep(t *testing.T) {
	for _, state := range []string{"waiting", "ready"} {
		t.Run(state, func(t *testing.T) {
			now := directClock(t)
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			directUpdate(s, transit, key, 96, *now)
			h.Unselect(LinkDown)
			h.MarkLinkUp()
			if state == "ready" {
				echoed(h)
				*now = now.Add(11 * time.Second)
			} else {
				*now = now.Add(10 * time.Second)
			}
			r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
			directUpdate(s, r.state, key, 0, *now)
			if due := s.deadlineLocked(); !due.IsZero() && !due.After(*now) {
				t.Fatal("replacement inherited an elapsed deadline")
			}
			if state == "waiting" {
				echoed(r)
				wantDirectReady(t, s, 0)
				wantHop(t, s, key, transit)
				r.MarkLinkUp()
				echoed(r)
			}
			wantHop(t, s, key, r.state)
			wantDirectReady(t, s, 1)
			wantDirectHolds(t, s, "10s")
		})
	}
}

func TestDirectRepeatedReplacementKeepsBackoff(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, h.state, key, 0, *now)
	var holds []string
	for _, seconds := range []int{10, 20, 40, 80, 160, 160} {
		start := *now
		length := time.Duration(seconds) * time.Second
		holds = append(holds, length.String())
		h.Unselect(LinkDown)
		h.MarkLinkUp()
		echoed(h)
		*now = start.Add(time.Second)
		h = addDirectPath(t, s, h.state.peer.ID, h.state.identity)
		directUpdate(s, h.state, key, 0, *now)
		wantDirectHolds(t, s, holds...)
		*now = start.Add(length - 1)
		s.sweepExpiredLocked(*now)
		wantHop(t, s, key, transit)
		*now = start.Add(length)
		s.sweepExpiredLocked(*now)
		wantHop(t, s, key, h.state)
	}
}

func TestDirectDetachedHistoryAtReset(t *testing.T) {
	for _, gap := range []time.Duration{10*time.Minute - 1, 10 * time.Minute, 11 * time.Minute} {
		for _, state := range []string{"waiting", "ready"} {
			t.Run(state+"/"+gap.String(), func(t *testing.T) {
				now := directClock(t)
				start := *now
				s, h, transit := directSpeaker(t)
				key := clockReadKey(1)
				h.Unselect(LinkDown)
				*now = start.Add(time.Minute)
				if state == "ready" {
					h.MarkLinkUp()
					echoed(h)
				}
				h.Close()
				*now = start.Add(gap)
				s.sweepExpiredLocked(*now)
				r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
				directUpdate(s, transit, key, 96, *now)
				directUpdate(s, r.state, key, 0, *now)
				if state == "waiting" {
					wantHop(t, s, key, transit)
					r.Unselect(AddressRemoved)
					wantDirectHolds(t, s, "10s")
					r.MarkLinkUp()
					echoed(r)
				}
				wantHop(t, s, key, r.state)
				wantDirectReady(t, s, 1)
				r.Unselect(LinkDown)
				length := 10 * time.Second
				if gap < 10*time.Minute {
					length = 20 * time.Second
				}
				wantDirectHolds(t, s, "10s", length.String())
				r.MarkLinkUp()
				echoed(r)
				*now = now.Add(length - 1)
				s.sweepExpiredLocked(*now)
				wantHop(t, s, key, transit)
				*now = now.Add(1)
				s.sweepExpiredLocked(*now)
				wantHop(t, s, key, r.state)
			})
		}
	}
}

func directMembers(t *testing.T, hosts ...trust.HostAddress) *trust.Index {
	t.Helper()
	block := netip.PrefixFrom(clockReadKey(0).dest.Addr(), 112)
	other := []trust.HostAddress{{Address: clockReadKey(3).dest.Addr().String()}}
	for _, host := range hosts {
		if host.Shared {
			other = append(other, host)
		}
	}
	index, err := trust.NewIndex(trust.Document{Overlay: []string{block.String()}, Nodes: []trust.Node{
		{Name: directIdentity(1).String(), Endpoints: []trust.Endpoint{}, Addresses: hosts},
		{Name: directIdentity(2).String(), Endpoints: []trust.Endpoint{}, Addresses: other},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func TestDirectHistorySeparatesPathsAndNodes(t *testing.T) {
	now := directClock(t)
	s, a, transit := directSpeaker(t)
	key, other := clockReadKey(1), clockReadKey(3)
	s.SetDirectOwners(directIdentity(0), directMembers(t, trust.HostAddress{Address: key.dest.Addr().String()}))
	id, remote := a.state.peer.ID, a.state.identity
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, a.state, key, 0, *now)
	b := addDirectPath(t, s, "second", remote)
	b.state.reportedCost = 128
	directUpdate(s, b.state, key, 0, *now)
	wantHop(t, s, key, a.state)
	a.Unselect(LinkDown)
	wantHop(t, s, key, b.state)
	b.Unselect(LinkDown)
	wantHop(t, s, key, transit)
	c := addDirectPath(t, s, id, directIdentity(2))
	directUpdate(s, c.state, other, 0, *now)
	wantHop(t, s, other, c.state)
	c.Unselect(LinkDown)
	wantHop(t, s, other, nil)
	wantDirectHolds(t, s, "10s", "10s", "10s")
	b.Close()
	*now = now.Add(11 * time.Second)
	a = addDirectPath(t, s, id, remote)
	directUpdate(s, a.state, key, 0, *now)
	b = addDirectPath(t, s, "second", remote)
	directUpdate(s, b.state, key, 0, *now)
	s.sweepExpiredLocked(*now)
	wantHop(t, s, key, transit)
	a.MarkLinkUp()
	echoed(a)
	wantHop(t, s, key, a.state)
	a.Unselect(LinkDown)
	wantHop(t, s, key, transit)
	b.MarkLinkUp()
	echoed(b)
	wantHop(t, s, key, b.state)
	c = addDirectPath(t, s, id, directIdentity(2))
	directUpdate(s, c.state, other, 0, *now)
	wantHop(t, s, other, nil)
	c.MarkLinkUp()
	echoed(c)
	wantHop(t, s, other, c.state)
	wantDirectHolds(t, s, "10s", "10s", "10s", "20s")
}

func TestDirectHistoryFollowsListedNodes(t *testing.T) {
	key := clockReadKey(1)
	for _, change := range []struct {
		name   string
		index  *trust.Index
		listed bool
	}{
		{"partial", directMembers(t, trust.HostAddress{Address: clockReadKey(4).dest.Addr().String()}), true},
		{"empty", directMembers(t), true},
		{"shared", directMembers(t, trust.HostAddress{Address: key.dest.Addr().String(), Shared: true}), true},
		{"removed", signedOwners(t, 2), false},
		{"nil", nil, false},
	} {
		for _, when := range []string{"detached", "close", "replace"} {
			t.Run(change.name+"/"+when, func(t *testing.T) {
				now := directClock(t)
				s, h, transit := directSpeaker(t)
				id, remote := h.state.peer.ID, h.state.identity
				directUpdate(s, transit, key, 96, *now)
				directUpdate(s, h.state, key, 0, *now)
				h.Unselect(LinkDown)
				if when == "detached" {
					h.Close()
				}
				s.SetDirectOwners(directIdentity(0), change.index)
				if when == "replace" {
					h = addDirectPath(t, s, id, remote)
				}
				if when != "detached" {
					directUpdate(s, h.state, key, 0, *now)
					if s.routes.route(h.state, key) != nil {
						t.Fatal("history admitted a host without an owner")
					}
					h.Close()
				}
				s.SetDirectOwners(directIdentity(0), signedOwners(t, 1))
				r := addDirectPath(t, s, id, remote)
				directUpdate(s, r.state, key, 0, *now)
				if change.listed {
					*now = now.Add(11 * time.Second)
					s.sweepExpiredLocked(*now)
					wantHop(t, s, key, transit)
					r.MarkLinkUp()
					echoed(r)
					wantDirectReady(t, s, 1)
				} else {
					wantDirectReady(t, s, 0)
				}
				wantHop(t, s, key, r.state)
				wantDirectHolds(t, s, "10s")
				r.Unselect(LinkDown)
				if change.listed {
					wantDirectHolds(t, s, "10s", "20s")
				} else {
					wantDirectHolds(t, s, "10s", "10s")
				}
			})
		}
	}
}

func TestDirectEvidenceAfterWithdrawal(t *testing.T) {
	for _, action := range []string{"close", "replace", "restore"} {
		t.Run(action, func(t *testing.T) {
			now := directClock(t)
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			id, remote := h.state.peer.ID, h.state.identity
			directUpdate(s, transit, key, 96, *now)
			directUpdate(s, h.state, key, 0, *now)
			h.Unselect(LinkDown)
			s.SetDirectOwners(directIdentity(0), nil)
			*now = now.Add(time.Second)
			if action == "restore" {
				s.SetDirectOwners(directIdentity(0), signedOwners(t, 1))
				directUpdate(s, h.state, key, 0, *now)
				*now = now.Add(10 * time.Second)
				s.sweepExpiredLocked(*now)
				wantHop(t, s, key, transit)
				h.MarkLinkUp()
				echoed(h)
				wantHop(t, s, key, h.state)
				return
			}
			if action == "replace" {
				h = addDirectPath(t, s, id, remote)
			}
			h.MarkLinkUp()
			echoed(h)
			if action == "close" {
				wantDirectReady(t, s, 1)
			} else {
				wantDirectReady(t, s, 0)
			}
			directUpdate(s, h.state, key, 0, *now)
			wantHop(t, s, key, transit)
			if s.routes.route(h.state, key) != nil {
				t.Fatal("evidence restored a withdrawn allocation")
			}
			h.Close()
			s.SetDirectOwners(directIdentity(0), signedOwners(t, 1))
			r := addDirectPath(t, s, id, remote)
			directUpdate(s, r.state, key, 0, *now)
			wantHop(t, s, key, r.state)
			r.Unselect(LinkDown)
			wantDirectHolds(t, s, "10s", "10s")
		})
	}
}

func TestDirectFilterOrderAndLimit(t *testing.T) {
	s, h, _ := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	block := netip.PrefixFrom(key.dest.Addr(), 112).Masked()
	outside := routeKey{dest: netip.PrefixFrom(block.Addr(), 111).Masked()}
	def := netip.PrefixFrom(block.Addr(), 0).Masked()
	for _, tc := range []struct {
		key    routeKey
		metric uint16
		reason string
	}{
		{routeKey{dest: def, source: block}, 0, "source_specific"},
		{routeKey{dest: key.dest, source: block}, 0, "source_specific"},
		{routeKey{dest: def}, 0, "default"},
		{outside, 0, "exit"}, {outside, 1, "outside"},
		{routeKey{dest: block}, 1, "covering"},
		{clockReadKey(2), 1, "third_party"}, {key, 1, "third_party"},
		{clockReadKey(2), 0, "unbound"}, {clockReadKey(0), 0, "unbound"},
	} {
		before := s.Stats().Handoff.RoutesRefused[tc.reason]
		directUpdate(s, h.state, tc.key, tc.metric, now)
		if s.Stats().Handoff.RoutesRefused[tc.reason] != before+1 || s.routes.route(h.state, tc.key) != nil {
			t.Fatalf("expected refusal for %s", tc.reason)
		}
	}
	s.SetAssigned([]netip.Addr{key.dest.Addr()})
	directUpdate(s, h.state, key, 0, now)
	for i := 3; i <= 66; i++ {
		directUpdate(s, h.state, clockReadKey(i), 0, now)
	}
	if s.routes.route(h.state, clockReadKey(66)) != nil || len(s.routes.entries) != 63 || s.Stats().Handoff.RoutesRefused["limit"] != 1 {
		t.Fatal("the 64 routes must include offers")
	}
	if len(directEvents(s, "handoff.route.limit", "")) != 1 {
		t.Fatal("missing route limit event")
	}
	directUpdate(s, h.state, clockReadKey(3), 0, now.Add(time.Second))
	if s.Stats().Handoff.RoutesRefused["limit"] != 1 {
		t.Fatal("refresh refused at capacity")
	}
	directUpdate(s, h.state, key, MetricInfinity, now)
	directUpdate(s, h.state, clockReadKey(66), 0, now)
	wantHop(t, s, clockReadKey(66), h.state)
	s.routes.retractNeighbor(h.state, now)
	wantHop(t, s, clockReadKey(66), nil)
	s.sweepExpiredLocked(now.Add(deadTimeout(directInterval)))
	directUpdate(s, h.state, clockReadKey(67), 0, now.Add(deadTimeout(directInterval)))
	wantHop(t, s, clockReadKey(67), h.state)
}

func TestDirectReloadWithdrawsRoutesAndOffersBeforeReturning(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key, offered := clockReadKey(1), clockReadKey(3)
	s.SetAssigned([]netip.Addr{offered.dest.Addr()})
	directUpdate(s, h.state, offered, 0, now)
	directUpdate(s, transit, key, 96, now)
	sourced := routeKey{dest: key.dest, source: netip.PrefixFrom(key.dest.Addr(), 112).Masked()}
	directUpdate(s, transit, sourced, 96, now)
	directUpdate(s, h.state, sourced, 0, now)
	directUpdate(s, h.state, key, 0, now)
	if p, _, _ := s.mesh.Routes.Resolve(recomputePrefix(0).Addr(), key.dest.Addr()); p != h.state.peer {
		t.Fatal("no direct route before reload")
	}
	if _, ok := s.OfferedOrigin(offered.dest); !ok {
		t.Fatal("missing offer before reload")
	}
	index := signedOwners(t, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.receive(h.state.peer, s.linkLocal, updatePacket(1, key, 0, directInterval), now, neighborHoldNow())
	}()
	s.SetDirectOwners(directIdentity(0), index)
	for _, src := range []netip.Addr{recomputePrefix(0).Addr(), key.dest.Addr().Next()} {
		if got, _, _ := s.mesh.Routes.Resolve(src, key.dest.Addr()); got != transit.peer {
			t.Error("stale forwarding after a change of owner")
		}
	}
	<-done
	if _, ok := s.OfferedOrigin(offered.dest); ok {
		t.Fatal("withdrawn offer still present at publication")
	}
	s.SetAssigned(nil)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, offered, nil)
	if s.routes.route(h.state, key) != nil || len(directEvents(s, "handoff.unbound", "trigger")) != 2 {
		t.Fatal("lost ownership left a route or missed a withdrawal")
	}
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
			if after, _, _ := s.advertisementFor(key); after != before || len(s.routes.dirty) != 0 || len(s.routes.starved)+len(s.routes.starvedDirect) != 0 {
				t.Errorf("the change of next hop moved the advertised route from %+v to %+v, marked %d keys and queued %d requests",
					before, after, len(s.routes.dirty), len(s.routes.starved)+len(s.routes.starvedDirect))
			}
		})
	}
}

// The advertisement that ends the direct route in use also makes a cheaper ordinary route usable. The neighbors told after it in the same pass are told what
// the first one was, and the next pass weighs that route and a second direct one.
func TestAdvertisementPastTheDirectRouteLeavesTheOrdinaryChoiceAlone(t *testing.T) {
	s, h, transit := directSpeaker(t)
	second, other := s.AddDirectPeer(newHeldPeer(t, "second", nil).Peer, h.state.identity, 0), s.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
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

			second := addDirectPath(t, s, "second", h.state.identity)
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
			if asked := slices.Concat(s.routes.starved, s.routes.starvedDirect); s.routes.route(second.state, host) == nil || len(asked) != 0 {
				t.Errorf("the direct route is %+v beside the requests %+v, want it kept and none", s.routes.route(second.state, host), asked)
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

func wantDirectReady(t tester, s *Speaker, times int) {
	t.Helper()
	if got := len(directEvents(s, "handoff.ready", "")); got != times {
		t.Fatalf("a link proved itself %d times, want %d", got, times)
	}
}

// echoed is the evidence of an echo to a Hello queued since the last mark, without the IHU that brings it, whose expiry the test would then have to follow.
func echoed(h *PeerHandle) {
	s := h.speaker
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := h.directLocked(); d != nil && d.waiting && d.marked {
		now, clock := s.clock.read()
		defer s.routes.at(clock)()
		s.directReady(h.state, now)
		s.routes.recomputeNeighbor(h.state, now)
		s.wake()
	}
}

func wantDirectHolds(t tester, s *Speaker, durations ...string) {
	t.Helper()
	got := directEvents(s, "handoff.holddown", "duration")
	count := s.Stats().Handoff.Holddowns
	if count != uint64(len(durations)) || !slices.Equal(got, durations) {
		t.Fatalf("recorded %d holds %q, want %q", count, got, durations)
	}
}

func wantDirectSignals(t tester, s *Speaker, causes ...string) {
	t.Helper()
	if got := directEvents(s, "handoff.unselected", "cause"); !slices.Equal(got, causes) {
		t.Fatalf("loss causes %q, want %q", got, causes)
	}
}

func directClock(t testing.TB) *time.Time {
	now := time.Now()
	oldWall, oldHold, oldLead := wallNow, neighborHoldNow, startLead
	// Keep every synthetic hold reading below startLead so speakerClock adds no suspend time.
	startLead = 24 * time.Hour
	neighborHoldNow = func() time.Duration { return 2 * time.Hour }
	wallNow = func() time.Time { return now }
	t.Cleanup(func() { wallNow, neighborHoldNow, startLead = oldWall, oldHold, oldLead })
	return &now
}

func TestDirectOutageNeedsTimeAndEvidence(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, h.state, key, 0, *now)
	h.MarkLinkUp()
	h.Unselect(LinkDown)
	echoed(h)
	wantDirectReady(t, s, 0)
	wantHop(t, s, key, transit)
	if !s.deadlineLocked().Equal(now.Add(10 * time.Second)) {
		t.Fatal("first hold has no wake at 10 seconds")
	}
	*now = now.Add(2 * time.Second)
	h.MarkLinkUp()
	h.Unselect(AddressRemoved)
	echoed(h)
	wantDirectReady(t, s, 0)
	h.MarkLinkUp()
	echoed(h)
	wantHop(t, s, key, transit)
	*now = now.Add(8 * time.Second)
	s.sweepExpiredLocked(*now)
	wantHop(t, s, key, h.state)
	h.Unselect(LinkDown)
	*now = now.Add(80 * time.Second)
	s.sweepExpiredLocked(*now)
	wantHop(t, s, key, transit)
	if due := s.deadlineLocked(); !due.IsZero() && !due.After(*now) {
		t.Fatal("elapsed hold still wakes the speaker")
	}
	echoed(h)
	wantDirectReady(t, s, 1)
	wantHop(t, s, key, transit)
	h.MarkLinkUp()
	echoed(h)
	wantHop(t, s, key, h.state)
	echoed(h)
	wantDirectSignals(t, s, "link_down", "address_removed", "link_down")
	stats := s.Stats().Handoff
	if stats.Holddowns != 2 || stats.Signaled["link_down"] != 2 || stats.Signaled["address_removed"] != 1 ||
		len(directEvents(s, "handoff.ready", "")) != 2 ||
		!slices.Equal(directEvents(s, "handoff.holddown", "duration"), []string{"10s", "20s"}) {
		t.Fatalf("wrong outage records %+v", stats)
	}
}

func queueDirectHello(t *testing.T, s *Speaker, n *neighborState) uint32 {
	t.Helper()
	action := s.helloAction(n, wallNow())
	if place := s.reserveTo(n, multicastGroup, action.tlvs); place == nil || place.Send() != nil {
		t.Fatal("could not queue Hello")
	}
	hello, err := DecodeHello(action.tlvs[0].Body)
	if err != nil || !hello.HasTS {
		t.Fatalf("queued Hello missing timestamp, decode error %v", err)
	}
	return hello.TxTS
}

func directEchoPacket(stamp uint32) []byte {
	return EncodePacket([]RawTLV{EncodeIHU(IHU{Interval: centis(directInterval), RxCost: 96, HasTS: true, OriginTS: stamp})})
}

func echoDirect(s *Speaker, n *neighborState, stamp uint32) {
	s.receive(n.peer, s.linkLocal, directEchoPacket(stamp), wallNow(), neighborHoldNow())
}

func TestDirectEchoWindowStartsAtLatestMark(t *testing.T) {
	now := directClock(t)
	at := 2 * time.Hour
	neighborHoldNow = func() time.Duration { return at }
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	h.Unselect(LinkDown)
	h.MarkLinkUp()
	old := queueDirectHello(t, s, h.state)
	r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
	directUpdate(s, r.state, key, 0, *now)
	*now = now.Add(11 * time.Second)
	s.sweepExpiredLocked(*now)
	at += time.Second
	unmarked := queueDirectHello(t, s, r.state)
	echoDirect(s, r.state, unmarked)
	r.MarkLinkUp()
	at += time.Second
	first := queueDirectHello(t, s, r.state)
	r.MarkLinkUp()
	at += time.Second
	fresh := queueDirectHello(t, s, r.state)
	echoDirect(s, r.state, old)
	echoDirect(s, r.state, unmarked)
	echoDirect(s, r.state, first)
	echoDirect(s, h.state, fresh)
	wantDirectReady(t, s, 0)
	wantHop(t, s, key, transit)
	h.MarkLinkUp()
	h.Close()
	echoDirect(s, r.state, fresh)
	wantDirectReady(t, s, 1)
	wantHop(t, s, key, r.state)
	wantDirectHolds(t, s, "10s")
}

func TestDirectEchoUsesReceiveSample(t *testing.T) {
	for _, tc := range []struct {
		age time.Duration
		ok  bool
	}{
		{-1, false},
		{0, true},
		{3 * time.Minute, true},
		{3*time.Minute + 1, false},
		{directWrap, false},
		{2*directWrap + time.Millisecond, false},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			now := directClock(t)
			const sent = directWrap + 500*time.Nanosecond
			neighborHoldNow = func() time.Duration { return sent }
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			directUpdate(s, transit, key, 96, *now)
			directUpdate(s, h.state, key, 0, *now)
			h.Unselect(LinkDown)
			h.MarkLinkUp()
			stamp := queueDirectHello(t, s, h.state)
			if stamp != 0 {
				t.Fatalf("encoded timestamp %d, want zero at wrap", stamp)
			}
			*now = now.Add(11 * time.Second)
			s.sweepExpiredLocked(*now)
			wantHop(t, s, key, transit)
			arrival := sent + tc.age
			if tc.age >= directWrap {
				neighborHoldNow = func() time.Duration { return arrival }
				renewDirect(s, transit, 1)
				renewDirect(s, h.state, 1)
			}
			reads := 0
			neighborHoldNow = func() time.Duration {
				reads++
				return max(arrival, sent+4*time.Minute)
			}
			s.receive(h.state.peer, s.linkLocal, directEchoPacket(stamp), *now, arrival)
			if reads != 0 {
				t.Fatalf("receive sampled the hold clock %d more times", reads)
			}
			if tc.ok {
				wantDirectReady(t, s, 1)
				wantHop(t, s, key, h.state)
			} else {
				wantDirectReady(t, s, 0)
				wantHop(t, s, key, transit)
			}
		})
	}
}

func TestDirectEchoChecksSeparateReceiveTimestamp(t *testing.T) {
	now := directClock(t)
	s, h, _ := directSpeaker(t)
	h.Unselect(LinkDown)
	h.MarkLinkUp()
	stamp := queueDirectHello(t, s, h.state)
	for _, recv := range []uint32{stamp - 1, stamp + uint32(3*time.Minute/time.Microsecond) + 1} {
		s.handlePacketLocked(h.state, s.linkLocal, directEchoPacket(stamp), *now, recv)
		wantDirectReady(t, s, 0)
	}
	echoDirect(s, h.state, stamp)
	wantDirectReady(t, s, 1)
}

func TestDirectEchoPreservesRTT(t *testing.T) {
	for _, extra := range []time.Duration{0, directWrap} {
		t.Run(extra.String(), func(t *testing.T) {
			now := directClock(t)
			at := directWrap - 5*time.Millisecond
			neighborHoldNow = func() time.Duration { return at }
			s, h, _ := directSpeaker(t)
			h.Unselect(LinkDown)
			h.MarkLinkUp()
			stamp := queueDirectHello(t, s, h.state)
			at += time.Millisecond
			queueDirectHello(t, s, h.state)
			at += extra + 9*time.Millisecond
			payload := EncodePacket([]RawTLV{
				EncodeIHU(IHU{Interval: centis(directInterval), RxCost: 96, HasTS: true, OriginTS: stamp, ReceiveTS: 1000}),
				EncodeHello(Hello{Seqno: 1, Interval: centis(directInterval), HasTS: true, TxTS: 3000}),
			})
			s.receive(h.state.peer, s.linkLocal, payload, *now, at)
			if !h.state.haveRTT || h.state.measuredRTT != 8*time.Millisecond {
				t.Fatalf("measured RTT %s, want 8ms", h.state.measuredRTT)
			}
			if extra == 0 {
				wantDirectReady(t, s, 1)
			} else {
				wantDirectReady(t, s, 0)
			}
		})
	}
}

func TestDirectHelloReservationPairsSamples(t *testing.T) {
	for _, target := range []string{"first", "second"} {
		t.Run(target, func(t *testing.T) {
			now := directClock(t)
			const first = 2*time.Hour + 500*time.Nanosecond
			const second = first + time.Microsecond
			s, h, _ := directSpeaker(t)
			h.Unselect(LinkDown)
			h.MarkLinkUp()
			a := s.helloAction(h.state, *now)
			b := s.helloAction(h.state, *now)
			tlvs := append(a.tlvs, b.tlvs...)
			reads := 0
			neighborHoldNow = func() time.Duration {
				reads++
				return first + time.Duration(reads-1)*time.Microsecond
			}
			restore := s.routes.at(first - time.Second)
			place := s.reserveTo(h.state, multicastGroup, tlvs)
			restore()
			if place == nil || place.Send() != nil {
				t.Fatal("could not queue both Hellos")
			}
			if reads != 2 {
				t.Fatalf("read the hold clock %d times for two Hellos", reads)
			}
			var stamps [2]uint32
			for i, sent := range []time.Duration{first, second} {
				hello, err := DecodeHello(tlvs[2*i].Body)
				if err != nil || !hello.HasTS || hello.TxTS != uint32(sent/time.Microsecond) {
					t.Fatalf("Hello %d has wrong timestamp, decode error %v", i, err)
				}
				stamps[i] = hello.TxTS
			}
			arrival := first + 3*time.Minute
			neighborHoldNow = func() time.Duration { return arrival }
			if target == "first" {
				echoDirect(s, h.state, stamps[0])
			} else {
				arrival++
				echoDirect(s, h.state, stamps[0])
				wantDirectReady(t, s, 0)
				arrival = second + 3*time.Minute
				echoDirect(s, h.state, stamps[1])
			}
			wantDirectReady(t, s, 1)
		})
	}
}

func TestDirectEchoNeedsQueuedHelloAfterLinkUp(t *testing.T) {
	now := directClock(t)
	at := directWrap - 2*time.Microsecond
	neighborHoldNow = func() time.Duration { return at }
	s, h, transit := directSpeaker(t)
	queue := func() uint32 { return queueDirectHello(t, s, h.state) }
	echo := func(n *neighborState, stamp uint32, timestamps bool) {
		s.handlePacketLocked(n, s.linkLocal, EncodePacket([]RawTLV{EncodeIHU(IHU{Interval: centis(directInterval), RxCost: 96, HasTS: timestamps, OriginTS: stamp})}), *now, nowMicros())
	}
	stale := queue()
	h.Unselect(LinkDown)
	at += time.Microsecond
	h.MarkLinkUp()
	beforeWrap := queue()
	h.Unselect(AddressRemoved)
	echo(h.state, beforeWrap, true)
	wantDirectReady(t, s, 0)
	h.MarkLinkUp()
	at += time.Microsecond
	first := queue()
	echo(h.state, stale, true)
	echo(h.state, beforeWrap, true)
	echo(h.state, first, false)
	echo(transit, first, true)
	for range 16 {
		at += time.Microsecond
		queue()
	}
	echo(h.state, first, true)
	if len(directEvents(s, "handoff.ready", "")) != 0 {
		t.Fatal("accepted a stale, missing or foreign echo")
	}
	h.state.lastHelloHold -= time.Hour
	s.sweepExpiredLocked(*now)
	echo(h.state, first+1, true)
	echo(h.state, first+1, true)
	if s.Stats().Handoff.Holddowns != 1 || len(directEvents(s, "handoff.ready", "")) != 1 {
		t.Fatal("timeout restarted the outage or lost the sixteenth stamp")
	}
	wantDirectSignals(t, s, "link_down", "address_removed")
	h.Unselect(LinkDown)
	at += directWrap
	h.MarkLinkUp()
	exact := queue()
	echo(h.state, stale, true)
	at += 3*time.Minute + time.Microsecond
	echo(h.state, exact, true)
	if len(directEvents(s, "handoff.ready", "")) != 1 {
		t.Fatal("accepted a previous wrap or a late echo")
	}
	at += directWrap - 3*time.Minute - time.Microsecond
	echo(h.state, exact, true)
	wantDirectReady(t, s, 1)
	if fresh := queue(); fresh != exact {
		t.Fatal("expected the new Hello to repeat the old wire timestamp")
	}
	echo(h.state, exact, true)
	wantDirectReady(t, s, 2)
	wantDirectHolds(t, s, "10s", "20s")
}

func TestDirectEchoRestoresForwardingAtTheLaterDeadline(t *testing.T) {
	for _, echo := range []time.Duration{9500 * time.Millisecond, 11 * time.Second} {
		t.Run(echo.String(), func(t *testing.T) {
			now := directClock(t)
			at := 2 * time.Hour
			neighborHoldNow = func() time.Duration { return at }
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			directUpdate(s, transit, key, 96, *now)
			directUpdate(s, h.state, key, 0, *now)
			start := *now
			h.Unselect(LinkDown)
			*now = start.Add(2 * time.Second)
			h.MarkLinkUp()
			at += 2 * time.Second
			stamp := queueDirectHello(t, s, h.state)
			at += echo - 2*time.Second
			*now = start.Add(echo)
			s.sweepExpiredLocked(*now)
			wantHop(t, s, key, transit)
			echoDirect(s, h.state, stamp)
			wantDirectReady(t, s, 1)
			if echo < 10*time.Second {
				wantHop(t, s, key, transit)
				s.sweepExpiredLocked(start.Add(10 * time.Second))
			}
			wantHop(t, s, key, h.state)
		})
	}
}

func TestDirectRefusedHelloCannotProveReadiness(t *testing.T) {
	directClock(t)
	at := 2 * time.Hour
	neighborHoldNow = func() time.Duration { return at }
	s, _, _ := directSpeaker(t)
	var refusing atomic.Bool
	peer := refusablePeer(t, "refusing", &refusing)
	h := s.AddDirectPeer(peer.Peer, directIdentity(1), 0)
	defer h.Close()
	h.Unselect(LinkDown)
	h.MarkLinkUp()
	refusing.Store(true)
	now := s.clock.now()
	a := s.helloAction(h.state, now)
	if s.reserveTo(h.state, multicastGroup, a.tlvs) != nil {
		t.Fatal("expected reservation refusal")
	}
	hello, err := DecodeHello(a.tlvs[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	s.handlePacketLocked(h.state, s.linkLocal, EncodePacket([]RawTLV{EncodeIHU(IHU{Interval: 100, RxCost: 96, HasTS: true, OriginTS: hello.TxTS})}), now, nowMicros())
	if len(directEvents(s, "handoff.ready", "")) != 0 {
		t.Fatal("echo of refused Hello counted")
	}
	refusing.Store(false)
	at += time.Microsecond
	oldest := queueDirectHello(t, s, h.state)
	for range 15 {
		at += time.Microsecond
		queueDirectHello(t, s, h.state)
	}
	at += time.Microsecond
	refusing.Store(true)
	a = s.helloAction(h.state, now)
	if s.reserveTo(h.state, multicastGroup, a.tlvs) != nil {
		t.Fatal("expected reservation refusal with a full history")
	}
	echoDirect(s, h.state, uint32(at/time.Microsecond))
	wantDirectReady(t, s, 0)
	echoDirect(s, h.state, oldest)
	wantDirectReady(t, s, 1)
}

func TestDirectFirstPacketAfterTimeoutWithdrawsEveryRoute(t *testing.T) {
	directClock(t)
	s, h, _ := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
	h.state.lastHelloHold -= time.Hour
	directUpdate(s, h.state, clockReadKey(3), 0, now)
	wantHop(t, s, key, nil)
}

func TestDirectLossAsksRemainingCandidate(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	s.routes.observe(key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: 96}, transit.peer.ID, now)
	directUpdate(s, h.state, key, 0, now)
	directUpdate(s, transit, key, 96, now)
	wantHop(t, s, key, h.state)
	h.Unselect(LinkDown)
	wantHop(t, s, key, nil)
	requests := s.routes.starvedDirect
	if len(requests) != 1 || requests[0].neighbor != transit || requests[0].seqno != 2 || requests[0].once {
		t.Fatal("lost the only feasible route without asking transit for a fresh seqno")
	}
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
		len(s.starveRetries)+len(s.directAsks.retries) != 0 {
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

func TestDirectSeqnoRequestThroughReceive(t *testing.T) {
	now := directClock(t)
	s, transit, packets := captureSpeaker(t, Config{}, Runtime{RouterID: routerID("self"), Events: events.New()})
	s.SetDirectOwners(directIdentity(0), signedOwners(t, 1))
	direct := newHeldPeer(t, "direct", nil)
	other := newHeldPeer(t, "other", nil)
	h := s.AddDirectPeer(direct.Peer, directIdentity(1), 0)
	defer h.Close()
	q := s.AddPeer(other.Peer, identity.Identity{})
	defer q.Close()
	for _, n := range []*neighborState{transit, h.state, q.state} {
		makeNeighborReachable(n)
	}
	key := clockReadKey(2)
	adv := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 96}
	if !s.Receive(transit.peer, buildPacket(transit.addr, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)))) {
		t.Fatal("did not consume the ordinary update")
	}
	wantHop(t, s, key, transit)
	s.updateActions(*now)
	if _, advertised := q.state.advertised[key]; !advertised {
		t.Fatal("ordinary peer lacks the learned advertisement")
	}
	request := SeqnoRequest{AE: AEIPv6, Prefix: key.dest, RouterID: adv.routerID, Seqno: 2, HopCount: 2}
	payload := EncodePacket([]RawTLV{EncodeSeqnoRequest(request)})
	from := netip.MustParseAddr("fe80::3")
	if !s.Receive(direct.Peer, buildPacket(from, s.linkLocal, payload)) || h.state.addr != from ||
		len(direct.sent(t)) != 0 || len(other.sent(t)) != 0 || len(packets.sent()) != 0 || len(s.pendingSeqno) != 0 || len(s.pendingByAsker) != 0 {
		t.Fatal("direct request was not consumed silently")
	}
	if !s.Receive(other.Peer, buildPacket(netip.MustParseAddr("fe80::4"), s.linkLocal, payload)) {
		t.Fatal("did not consume the ordinary request")
	}
	sent := packets.sent()
	if len(sent) != 1 || len(direct.sent(t)) != 0 || len(other.sent(t)) != 0 {
		t.Fatal("expected one packet to the selected neighbor alone")
	}
	raw, err := parsePacket(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	src, dst := addresses(sent[0])
	tlvs, err := DecodePacket(raw)
	request.HopCount--
	if err != nil || src != s.linkLocal || dst != transit.addr || len(tlvs) != 1 || !slices.Equal(seqnoRequestsFor(t, tlvs, key.dest), []SeqnoRequest{request}) {
		t.Fatal("ordinary request was not forwarded as one unicast with one hop left")
	}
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
		return append(actions, s.starvedDirectActions(now)...)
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
	actions = append(actions, s.starvedDirectActions(now)...)
	wantHop(t, s, key, transit)
	if len(actions) != 1 || actions[0].neighbor != h.state {
		t.Fatal("lost direct incumbent did not draw one unicast request")
	}
	if asks := seqnoRequestsFor(t, actions[0].tlvs, key.dest); len(asks) != 1 || asks[0].Seqno != 2 || len(s.starveRetries)+len(s.directAsks.retries) != 0 {
		t.Fatal("expected a single request for the next seqno without a retry")
	}
}

// A cheaper ordinary route that the margin holds back does not stand between the direct route and forwarding, so the request for the direct route goes out.
func TestUnfeasibleDirectUpdateIsWeighedAgainstTheOrdinaryChoiceAlone(t *testing.T) {
	s, h, transit := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	second := s.AddPeer(newHeldPeer(t, "second", nil).Peer, identity.Identity{})
	t.Cleanup(second.Close)
	makeNeighborReachable(second.state)
	second.state.reportedCost = transit.reportedCost - 16
	send := func(n *neighborState, seqno, metric uint16) []sendAction {
		adv := advertisement{routerID: [8]byte{1}, seqno: seqno, metric: metric}
		actions, _ := s.handlePacketLocked(n, s.linkLocal, EncodePacket(updateTLVs(key, adv, directInterval)), now, nowMicros())
		return append(actions, s.starvedDirectActions(now)...)
	}
	s.routes.observe(key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: 96}, transit.peer.ID, now)
	send(transit, 1, 40)
	send(second.state, 1, 90)
	send(second.state, 1, 2)
	if got := s.routes.entries[key].selected.neighbor; got != transit {
		t.Fatal("the margin did not hold back the route whose cost has just fallen")
	}
	actions := send(h.state, 0, 0)
	wantHop(t, s, key, transit)
	if len(actions) != 1 || actions[0].neighbor != h.state || len(seqnoRequestsFor(t, actions[0].tlvs, key.dest)) != 1 {
		t.Fatal("an unfeasible direct update that would carry packets drew no request of its own")
	}
	send(h.state, 2, 0)
	wantHop(t, s, key, h.state)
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
			r := s.addPeer(newHeldPeer(t, "alternative", nil).Peer, h.state.identity, &directLink{}, 0)
			t.Cleanup(r.Close)
			makeNeighborReachable(r.state)
			r.state.reportedCost = h.state.reportedCost + 1
			s.routes.update(r.state, key, adv, directInterval, now)
		}
		wantHop(t, s, key, h.state)
		directUpdate(s, h.state, key, 0, now)
		s.starvedDirectActions(now)
		if (len(s.directAsks.retries) > 0) == alternative || len(s.starveRetries) != 0 {
			t.Fatalf("wrong retry count %d and %d with alternative %t", len(s.directAsks.retries), len(s.starveRetries), alternative)
		}
		s.routes.update(h.state, key, adv, directInterval, now)
		if got := s.retryDirectLocked(now.Add(seqnoRetryInitial)); len(got) != 0 || len(s.starveRetries)+len(s.directAsks.retries) != 0 {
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

func TestDirectOwnerReloadBeforePendingDump(t *testing.T) {
	for _, change := range []string{"removed", "revoked", "restored"} {
		t.Run(change, func(t *testing.T) {
			now := directClock(t)
			s, h, transit := directSpeaker(t)
			key := clockReadKey(2)
			origin := []OriginatedRoute{{Destination: key.dest}}
			s.SetAssigned([]netip.Addr{key.dest.Addr()})
			s.SetOriginated(origin)
			s.updateActions(*now)
			s.updatePending = false

			// Only the first registration saw the host before origination stopped.
			s.SetOriginated(nil)
			second := addDirectPath(t, s, "second", h.state.identity).state
			if change != "removed" {
				s.SetOriginated(origin)
			}
			index := signedOwners(t, 1)
			want := h.state
			switch change {
			case "revoked":
				index = nil
			case "restored":
				want = second
			}
			s.SetDirectOwners(directIdentity(0), index)
			if !s.updatePending {
				t.Fatal("reload canceled the pending dump")
			}
			for _, n := range []*neighborState{h.state, second, transit} {
				if _, owed := n.owed[key]; owed != (n == want) {
					t.Fatalf("peer %s owes an update %t, want only %s", n.peer.ID, owed, want.peer.ID)
				}
			}
			s.updateActions(*now)
			s.updatePending = false
			if len(s.triggeredActions(*now)) != 0 {
				t.Fatal("export change triggered another update after the dump")
			}
		})
	}
}

func TestDirectIHUExpiryDoesNotStartHold(t *testing.T) {
	directClock(t)
	for _, sweep := range []bool{false, true} {
		s, h, transit := directSpeaker(t)
		now := s.clock.now()
		key := clockReadKey(1)
		directUpdate(s, transit, key, 96, now)
		directUpdate(s, h.state, key, 0, now)
		h.state.ihuHoldExpiry = 0
		if sweep {
			s.sweepExpiredLocked(now)
			wantHop(t, s, key, transit)
		}
		s.handlePacketLocked(h.state, s.linkLocal, EncodePacket([]RawTLV{EncodeIHU(IHU{Interval: centis(directInterval), RxCost: 96})}), now, nowMicros())
		if s.Stats().Handoff.Holddowns != 0 {
			t.Fatalf("IHU loss started a hold, sweep %t", sweep)
		}
		wantHop(t, s, key, h.state)
	}
}

func TestDirectLimitCountsEveryRefusalAndSpacesEventsByPeer(t *testing.T) {
	s, h, _ := directSpeaker(t)
	other := s.AddDirectPeer(newHeldPeer(t, "other", nil).Peer, h.state.identity, 0)
	defer other.Close()
	now := s.clock.now()
	for _, n := range []*neighborState{h.state, other.state} {
		for i := 3; i < 67; i++ {
			directUpdate(s, n, clockReadKey(i), 0, now)
		}
	}
	refuse := func(n *neighborState, elapsed time.Duration) {
		directUpdate(s, n, clockReadKey(67), 0, now.Add(elapsed))
	}
	refuse(h.state, 0)
	refuse(h.state, time.Second)
	refuse(other.state, 2*time.Second)
	refuse(h.state, time.Minute-1)
	s.sweepExpiredLocked(now.Add(time.Minute))
	refuse(h.state, time.Minute)
	if got := s.Stats().Handoff.RoutesRefused["limit"]; got != 5 {
		t.Fatalf("counted %d refusals, want 5", got)
	}
	if got := directEvents(s, "handoff.route.limit", "count"); !slices.Equal(got, []string{"1", "1", "3"}) {
		t.Fatalf("limit event counts %q, want 1, 1, 3", got)
	}
}

func TestDirectUnknownLossLeavesLinkAlone(t *testing.T) {
	s, h, _ := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, s.clock.now())
	for _, loss := range []LinkLoss{SessionForbidden + 1, 255} {
		h.Unselect(loss)
	}
	wantHop(t, s, key, h.state)
	if got := s.Stats().Handoff; got.Holddowns != 0 || len(got.Signaled) != 0 || len(directEvents(s, "handoff.unselected", "cause")) != 0 {
		t.Fatalf("invalid loss affected session: %+v", got)
	}
}

func TestDirectForbiddenSessionEndsWithoutAHold(t *testing.T) {
	for _, closed := range []bool{false, true} {
		now := directClock(t)
		s, h, transit := directSpeaker(t)
		key := clockReadKey(1)
		directUpdate(s, transit, key, 96, *now)
		directUpdate(s, h.state, key, 0, *now)
		wantHop(t, s, key, h.state)
		h.Unselect(SessionForbidden)
		wantHop(t, s, key, transit)

		h.MarkLinkUp()
		echoed(h)
		renewDirect(s, h.state, 1)
		directUpdate(s, h.state, key, 0, *now)
		*now = now.Add(directHold)
		s.sweepExpiredLocked(*now)
		wantHop(t, s, key, transit)

		if closed {
			h.Close()
		}
		r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
		directUpdate(s, r.state, key, 0, *now)
		wantHop(t, s, key, r.state)
		wantDirectHolds(t, s)
		wantDirectReady(t, s, 0)
		wantDirectSignals(t, s, "session_forbidden")
		if got := s.Stats().Handoff.Signaled; len(got) != 1 || got["session_forbidden"] != 1 {
			t.Fatalf("counted losses %v", got)
		}
	}
}

func TestDirectHoldGoesOnThroughAForbiddenSession(t *testing.T) {
	for _, answered := range []bool{false, true} {
		for _, closed := range []bool{false, true} {
			now := directClock(t)
			start := *now
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			directUpdate(s, transit, key, 96, *now)
			directUpdate(s, h.state, key, 0, *now)
			h.Unselect(LinkDown)
			h.MarkLinkUp()
			var ready int
			if answered {
				echoed(h)
				ready = 1
			}
			*now = start.Add(2 * time.Second)
			h.Unselect(SessionForbidden)
			if closed {
				h.Close()
			}
			r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
			directUpdate(s, r.state, key, 0, *now)
			*now = start.Add(directHold - 1)
			s.sweepExpiredLocked(*now)
			wantHop(t, s, key, transit)
			*now = start.Add(directHold)
			s.sweepExpiredLocked(*now)
			if !answered {
				wantHop(t, s, key, transit)
				r.MarkLinkUp()
				echoed(r)
				ready = 1
			}
			wantHop(t, s, key, r.state)
			wantDirectReady(t, s, ready)
			wantDirectHolds(t, s, "10s")
			r.Unselect(LinkDown)
			wantDirectHolds(t, s, "10s", "20s")
		}
	}
}

func TestDirectLossAfterAForbiddenSessionStartsItsHold(t *testing.T) {
	for _, loss := range []LinkLoss{LinkDown, AddressRemoved} {
		now := directClock(t)
		s, h, transit := directSpeaker(t)
		key := clockReadKey(1)
		directUpdate(s, transit, key, 96, *now)
		directUpdate(s, h.state, key, 0, *now)
		h.Unselect(SessionForbidden)
		h.Unselect(loss)
		wantDirectHolds(t, s, "10s")
		h.Close()
		r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
		directUpdate(s, r.state, key, 0, *now)
		*now = now.Add(directHold)
		s.sweepExpiredLocked(*now)
		wantHop(t, s, key, transit)
		r.MarkLinkUp()
		echoed(r)
		wantHop(t, s, key, r.state)
	}
}

// A finite route of another neighbor stands beside each case and never counts.
func TestDirectHandleHoldsOwnedRoute(t *testing.T) {
	key, second := clockReadKey(1), clockReadKey(3)
	assigned := []netip.Addr{key.dest.Addr()}
	for _, tc := range []struct {
		name   string
		change func(s *Speaker, h *PeerHandle, now *time.Time)
		want   bool
	}{
		{"finite", func(*Speaker, *PeerHandle, *time.Time) {}, true},
		{"link down", func(_ *Speaker, h *PeerHandle, _ *time.Time) { h.Unselect(LinkDown) }, true},
		{"session forbidden", func(_ *Speaker, h *PeerHandle, _ *time.Time) { h.Unselect(SessionForbidden) }, true},
		{"held after answer", func(_ *Speaker, h *PeerHandle, _ *time.Time) {
			h.Unselect(LinkDown)
			h.MarkLinkUp()
			echoed(h)
		}, true},
		{"last moment", func(s *Speaker, h *PeerHandle, now *time.Time) {
			*now = s.routes.route(h.state, key).expiresAt.Add(-1)
		}, true},
		{"expired before any sweep", func(s *Speaker, h *PeerHandle, now *time.Time) {
			*now = s.routes.route(h.state, key).expiresAt
		}, false},
		{"retracted", func(s *Speaker, h *PeerHandle, now *time.Time) {
			directUpdate(s, h.state, key, MetricInfinity, *now)
		}, false},
		{"one of two retracted", func(s *Speaker, h *PeerHandle, now *time.Time) {
			directUpdate(s, h.state, second, 0, *now)
			directUpdate(s, h.state, key, MetricInfinity, *now)
		}, true},
		{"offer", func(s *Speaker, h *PeerHandle, _ *time.Time) { s.SetAssigned(assigned) }, true},
		{"offer expired before any sweep", func(s *Speaker, h *PeerHandle, now *time.Time) {
			s.SetAssigned(assigned)
			*now = s.routes.offers[key][h.state].expiresAt
		}, false},
		{"offer retracted", func(s *Speaker, h *PeerHandle, now *time.Time) {
			s.SetAssigned(assigned)
			directUpdate(s, h.state, key, MetricInfinity, *now)
		}, false},
		{"owner lost", func(s *Speaker, _ *PeerHandle, _ *time.Time) {
			s.SetDirectOwners(directIdentity(0), signedOwners(t, 2))
		}, false},
		{"closed", func(_ *Speaker, h *PeerHandle, _ *time.Time) { h.Close() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := directClock(t)
			s, h, transit := directSpeaker(t)
			directUpdate(s, transit, key, 96, *now)
			if h.HoldsOwnedRoute() {
				t.Fatal("counted a route of another neighbor")
			}
			directUpdate(s, h.state, key, 0, *now)
			tc.change(s, h, now)
			if got := h.HoldsOwnedRoute(); got != tc.want {
				t.Fatalf("holds an owned route: %t, want %t", got, tc.want)
			}
		})
	}
}

func TestDirectHandleHoldsNoRouteOfAnotherSession(t *testing.T) {
	now := directClock(t)
	s, h, _ := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, *now)
	r := addDirectPath(t, s, h.state.peer.ID, h.state.identity)
	if h.HoldsOwnedRoute() || r.HoldsOwnedRoute() {
		t.Fatal("a session change left a route behind")
	}
	directUpdate(s, r.state, key, 0, *now)
	if h.HoldsOwnedRoute() || !r.HoldsOwnedRoute() {
		t.Fatal("counted a route for the session that did not bring it")
	}
}

func TestDirectStatFollowsLinkAndRoutes(t *testing.T) {
	now := directClock(t)
	start := *now
	s, h, transit := directSpeaker(t)
	first, second := clockReadKey(1), clockReadKey(3)
	directUpdate(s, transit, first, 96, *now)
	directUpdate(s, h.state, first, 0, *now)
	for _, step := range []struct {
		name   string
		at     time.Duration
		change func()
		want   DirectStat
	}{
		{"one host", 0, func() {}, DirectStat{Hosts: 1, InUse: 1}},
		{"two hosts", 0, func() { directUpdate(s, h.state, second, 0, *now) }, DirectStat{Hosts: 2, InUse: 2}},
		{"one retracted", 0, func() { directUpdate(s, h.state, second, MetricInfinity, *now) }, DirectStat{Hosts: 1, InUse: 1}},
		{"link down", 0, func() { h.Unselect(LinkDown) }, DirectStat{Hosts: 1, Hold: 10 * time.Second, Left: 10 * time.Second, Waiting: true}},
		{"link up", 4 * time.Second, h.MarkLinkUp, DirectStat{Hosts: 1, Hold: 10 * time.Second, Left: 6 * time.Second, Waiting: true}},
		{"proved", 11 * time.Second, func() { echoed(h) }, DirectStat{Hosts: 1, InUse: 1, Hold: 10 * time.Second}},
		{"second loss", 20 * time.Second, func() { h.Unselect(LinkDown) }, DirectStat{Hosts: 1, Hold: 20 * time.Second, Left: 20 * time.Second, Waiting: true}},
		{"ten minutes without another", 20*time.Second + directReset, func() {
			directUpdate(s, h.state, first, 0, *now)
			h.MarkLinkUp()
			echoed(h)
		}, DirectStat{Hosts: 1, InUse: 1}},
		{"closed", 20*time.Second + directReset, h.Close, DirectStat{}},
	} {
		*now = start.Add(step.at)
		step.change()
		if got := h.DirectStat(); got != step.want {
			t.Errorf("%s: %+v, want %+v", step.name, got, step.want)
		}
	}
}

// fullDirectNeighbor has as many hosts as one neighbor can, none with a finite route, in a table as full as it gets. The routes are retracted, or gone with flushed.
func fullDirectNeighbor(tb testing.TB, flushed bool) *PeerHandle {
	tb.Helper()
	s := fillRouteTable(tb, 8, maxRouteKeys-maxDirectRoutes)
	s.SetDirectOwners(directIdentity(0), signedOwners(tb, 1))
	h := s.AddDirectPeer(newHeldPeer(tb, "direct", nil).Peer, directIdentity(1), 0)
	tb.Cleanup(h.Close)
	now := s.clock.now()
	for i := range maxDirectRoutes {
		key := clockReadKey(3 + i)
		directUpdate(s, h.state, key, 0, now)
		directUpdate(s, h.state, key, MetricInfinity, now)
		if s.routes.route(h.state, key) == nil {
			tb.Fatal("host has no route")
		}
		if flushed {
			s.routes.dropRoute(h.state, key, s.routes.entries[key], now)
		}
	}
	if got := len(h.state.direct.keys); got != maxDirectRoutes {
		tb.Fatalf("neighbor has %d hosts, want %d", got, maxDirectRoutes)
	}
	return h
}

func TestDirectHandleHoldsOneOwnedRouteAmongItsHosts(t *testing.T) {
	for _, flushed := range []bool{false, true} {
		h := fullDirectNeighbor(t, flushed)
		if h.HoldsOwnedRoute() {
			t.Fatal("found a finite route")
		}
		directUpdate(h.speaker, h.state, clockReadKey(30), 0, h.speaker.clock.now())
		if !h.HoldsOwnedRoute() {
			t.Fatal("missed the one finite route")
		}
	}
}

func TestDirectReadyAfterDeadlineNeedsNoSweep(t *testing.T) {
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, h.state, key, 0, *now)
	h.Unselect(LinkDown)
	h.MarkLinkUp()
	*now = now.Add(11 * time.Second)
	wantHop(t, s, key, transit)
	echoed(h)
	wantHop(t, s, key, h.state)
}

func TestDirectRetractionsDoNotCountAsRefusals(t *testing.T) {
	s, h, _ := directSpeaker(t)
	now := s.clock.now()
	key := clockReadKey(1)
	directUpdate(s, h.state, key, 0, now)
	wantHop(t, s, key, h.state)
	directUpdate(s, h.state, key, MetricInfinity, now)
	directUpdate(s, h.state, clockReadKey(2), MetricInfinity, now)
	wantHop(t, s, key, nil)
	if got := s.Stats().Handoff.RoutesRefused; len(got) != 0 {
		t.Fatalf("counted retractions as refusals: %v", got)
	}
}

func TestDirectLimitFollowsPeerAcrossSessions(t *testing.T) {
	for _, closeFirst := range []bool{false, true} {
		s, h, _ := directSpeaker(t)
		now := s.clock.now()
		fill := func(n *neighborState, at time.Time) {
			for i := 3; i <= 67; i++ {
				directUpdate(s, n, clockReadKey(i), 0, at)
			}
		}
		fill(h.state, now)
		if closeFirst {
			h.Close()
			s.sweepExpiredLocked(now.Add(time.Second))
		}
		r := s.AddDirectPeer(newHeldPeer(t, h.state.peer.ID, nil).Peer, h.state.identity, 0)
		t.Cleanup(r.Close)
		fill(r.state, now.Add(time.Second))
		directUpdate(s, r.state, clockReadKey(68), 0, now.Add(time.Minute))
		if got := directEvents(s, "handoff.route.limit", "count"); !slices.Equal(got, []string{"1", "2"}) {
			t.Fatalf("session change reset peer counts %q", got)
		}
		if s.Stats().Handoff.RoutesRefused["limit"] != 3 {
			t.Fatal("lost a route refusal across session change")
		}
		r.Close()
		s.sweepExpiredLocked(now.Add(2 * time.Minute))
		if len(s.directLimits) != 0 {
			t.Fatal("departed peer kept limit state past the interval")
		}
	}
}

func TestDirectDetachedHistoryExpiresOnSweep(t *testing.T) {
	const reset = 10 * time.Minute
	for _, tc := range []struct {
		name string
		age  time.Duration
	}{
		{"exact", reset},
		{"late", reset + time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := directClock(t)
			s, a, _ := directSpeaker(t)
			w := addDirectPath(t, s, "waiting", a.state.identity)
			node := a.state.identity.Node()
			loss := *now
			a.Unselect(LinkDown)
			w.Unselect(LinkDown)
			*now = loss.Add(time.Second)
			a.MarkLinkUp()
			echoed(a)
			*now = loss.Add(2 * time.Second)
			a.Close()
			w.Close()

			for _, age := range []time.Duration{reset - time.Nanosecond, tc.age} {
				*now = loss.Add(age)
				s.mu.Lock()
				s.sweepExpiredLocked(*now)
				resolved, kept := s.detached[directPath{a.state.peer.ID, node}]
				waiting := s.detached[directPath{w.state.peer.ID, node}]
				count := len(s.detached)
				s.mu.Unlock()

				want := 1
				if age < reset {
					want = 2
					if !kept || resolved.waiting || !resolved.last.Equal(loss) || resolved.duration != 10*time.Second {
						t.Fatal("resolved history missing or changed before reset")
					}
				} else if kept {
					t.Fatal("resolved path A still detached after sweep")
				}
				if !waiting.waiting || !waiting.last.Equal(loss) || waiting.duration != 10*time.Second {
					t.Fatalf("waiting history missing or changed at %s", age)
				}
				if count != want {
					t.Fatalf("got %d detached paths at %s, want %d", count, age, want)
				}
			}
		})
	}
}

func TestDirectReadyAtUnsweptDeadline(t *testing.T) {
	for _, when := range []string{"before", "exact"} {
		t.Run(when, func(t *testing.T) {
			now := directClock(t)
			s, h, transit := directSpeaker(t)
			key := clockReadKey(1)
			directUpdate(s, transit, key, 96, *now)
			directUpdate(s, h.state, key, 0, *now)
			wantHop(t, s, key, h.state)

			h.Unselect(LinkDown)
			h.MarkLinkUp()
			end := now.Add(10 * time.Second)
			if when == "before" {
				*now = end.Add(-time.Nanosecond)
			} else {
				*now = end
			}
			wantHop(t, s, key, transit)
			wantDirectReady(t, s, 0)
			echoed(h)
			wantDirectReady(t, s, 1)

			if when == "before" {
				wantHop(t, s, key, transit)
				if !s.deadlineLocked().Equal(end) {
					t.Fatal("early answer changed the hold deadline")
				}
			} else {
				wantHop(t, s, key, h.state)
				if due := s.deadlineLocked(); !due.IsZero() && !due.After(end) {
					t.Fatal("elapsed hold still wakes the speaker")
				}
			}
			wantDirectSignals(t, s, "link_down")
			wantDirectHolds(t, s, "10s")
		})
	}
}

func TestDirectEchoRejectsEmptySlotEarlyAfterBoot(t *testing.T) {
	now := directClock(t)
	start := *now
	neighborHoldNow = func() time.Duration { return time.Minute + now.Sub(start) }
	s, h, transit := directSpeaker(t)
	key := clockReadKey(1)
	directUpdate(s, transit, key, 96, *now)
	directUpdate(s, h.state, key, 0, *now)
	wantHop(t, s, key, h.state)

	h.Unselect(LinkDown)
	*now = now.Add(11 * time.Second)
	s.sweepExpiredLocked(*now)
	wantHop(t, s, key, transit)

	h.MarkLinkUp()
	echoDirect(s, h.state, 0)
	wantDirectReady(t, s, 0)
	wantHop(t, s, key, transit)

	stamp := queueDirectHello(t, s, h.state)
	echoDirect(s, h.state, stamp)
	wantDirectReady(t, s, 1)
	wantHop(t, s, key, h.state)
}
