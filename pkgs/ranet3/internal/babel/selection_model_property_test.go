// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// selectable is a route of finite cost as the model sees it
type selectable struct {
	n        *neighborState
	cost     int
	smoothed float64
}

// selectionModel holds the outcome of one pass over one key, with every unexpired route of finite cost sampled and judged
type selectionModel struct {
	feasible   []selectable
	unfeasible []*neighborState
	smoothed   map[*neighborState]float64
	selected   *neighborState
	cost       int
	// forward is the route that carries packets, the one selected or a direct one
	forward     *neighborState
	forwardCost int
	starved     map[starveRequest]bool
	// starvedDirect is who else is asked for the sake of the direct links
	starvedDirect map[starveRequest]bool
	refreshed     []*neighborState
}

// chooseSelectable is the cheapest route, or held, which only a route cheaper by more than the margin on both metrics displaces
func chooseSelectable(rt *routeTable, routes []selectable, held *neighborState) selectable {
	if len(routes) == 0 {
		return selectable{}
	}
	chosen := slices.MinFunc(routes, func(a, b selectable) int {
		return cmp.Or(cmp.Compare(a.cost, b.cost), cmp.Compare(a.n.peer.ID, b.n.peer.ID))
	})
	if at := slices.IndexFunc(routes, func(r selectable) bool { return r.n == held }); at >= 0 {
		held := routes[at]
		if chosen.cost >= held.cost || chosen.smoothed+float64(rt.margin) >= held.smoothed {
			return held
		}
	}
	return chosen
}

// choose is the choice among ordinary routes, and the one between it and the direct routes
func (m *selectionModel) choose(rt *routeTable, feasible []selectable, selected, forward *neighborState) (selectable, selectable) {
	var ordinary, direct []selectable
	for _, r := range feasible {
		if r.n.direct == nil {
			ordinary = append(ordinary, r)
		} else {
			direct = append(direct, r)
		}
	}
	chosen := chooseSelectable(rt, ordinary, selected)
	if len(direct) == 0 {
		return chosen, chosen
	}
	if chosen.n != nil {
		direct = append(direct, chosen)
	}
	return chosen, chooseSelectable(rt, direct, forward)
}

// modelSelection reads the table as it is before the pass and writes nothing to it
// the neighbors of the test have no Hello history and no round trip, so a live link costs what its neighbor reported
func modelSelection(rt *routeTable, key routeKey, entry *keyEntry, now time.Time) selectionModel {
	m := selectionModel{smoothed: make(map[*neighborState]float64), starved: make(map[starveRequest]bool), starvedDirect: make(map[starveRequest]bool)}
	for n, route := range entry.routes {
		m.smoothed[n] = route.smoothed
		cost := int(n.reportedCost) + int(route.rxMetric)
		if !now.Before(route.expiresAt) || !n.alive || cost >= int(MetricInfinity) {
			continue
		}
		sampled := *route
		sampled.smooth(uint16(cost), now, rt.tau)
		m.smoothed[n] = sampled.smoothed
		if rt.usable(key, route.advertised(), n) {
			m.feasible = append(m.feasible, selectable{n, cost, sampled.smoothed})
		} else {
			m.unfeasible = append(m.unfeasible, n)
		}
	}
	before := rt.forwarding(entry).neighbor
	ordinary, forward := m.choose(rt, m.feasible, entry.selected.neighbor, before)
	m.selected, m.cost, m.forward, m.forwardCost = ordinary.n, ordinary.cost, forward.n, forward.cost
	if ordinary.n == nil {
		for _, n := range m.unfeasible {
			route := entry.routes[n]
			advertised := entry.selected.neighbor != nil && n.direct == nil
			if !advertised && (before == nil || forward.n != nil) {
				continue
			}
			// the reservation of the route that was selected goes with it, so its origin has no distance to ask past
			source := rt.sources[sourceKey{route: key, routerID: route.routerID}]
			if source == nil || source.reserved && entry.selected.neighbor != nil && route.routerID == entry.selected.routerID {
				continue
			}
			request := starveRequest{key: key, neighbor: n, routerID: route.routerID, seqno: rt.requestSeqno(key, route.advertised())}
			if advertised {
				m.starved[request] = true
				continue
			}
			// the direct link that carried the packets, or the one to ask over
			request.link = before
			if before.direct == nil {
				request.link = n
			}
			m.starvedDirect[request] = true
		}
	}
	carries := []*neighborState{forward.n, ordinary.n}
	for _, n := range slices.Compact(carries) {
		if n != nil && !entry.routes[n].refreshAt.IsZero() && !now.Before(entry.routes[n].refreshAt) {
			m.refreshed = append(m.refreshed, n)
		}
	}
	return m
}

// wouldWin is whether n's route would be chosen were it feasible, after the pass the model describes, whose reservations count
func (m *selectionModel) wouldWin(rt *routeTable, key routeKey, entry *keyEntry, n *neighborState) bool {
	var with []selectable
	for other, route := range entry.routes {
		cost := int(other.reportedCost) + int(route.rxMetric)
		if other.alive && cost < int(MetricInfinity) && (other == n || rt.usable(key, route.advertised(), other)) {
			with = append(with, selectable{other, cost, m.smoothed[other]})
		}
	}
	ordinary, forward := m.choose(rt, with, m.selected, m.forward)
	if n.direct == nil {
		return ordinary.n == n
	}
	return forward.n == n
}

// oneOf is one of every, each as likely
func oneOf[T any](rng *rand.Rand, every ...T) T { return every[rng.IntN(len(every))] }

// TestSelectionAgreesWithAModelThatJudgesEveryRoute holds each selection of a
// generated sequence against selectionModel: the neighbor selected and the one
// that carries packets, their costs, the seqno requests of a selection lost to
// unfeasible routes, the route request of a selected route that is due one,
// every route's ms(R), and which unfeasible routes would be chosen.
//
// Between two selections the sequence redraws routes, links and the source
// table without selecting: origins the neighbors share, sourced keys, seqnos on
// both sides of the wrap and half the space away, costs that tie, retractions,
// routes and distances that ran out, distances told and reservations of the
// route's own neighbor and of others, and shares of the neighbor, of its part
// of a prefix and of the prefix that are spent or one short of it.
func TestSelectionAgreesWithAModelThatJudgesEveryRoute(t *testing.T) {
	const (
		saved      = "a selection that judged fewer routes than have a finite cost"
		passedOver = "an unfeasible route beside a selected one"
		fellBack   = "a selected route lost to unfeasible ones alone, with seqno requests"
		worse      = "a selected route kept at a higher cost"
		moved      = "a selection moved to another neighbor"
		heldBack   = "a cheaper feasible route held back by the margin"
		tied       = "a selected route tied on cost with another"
		emptied    = "a key whose last route went"
		beside     = "a direct route that carries packets beside another selected one"
		behind     = "a feasible direct route behind an ordinary one"
		kept       = "a direct route kept by the margin"
		alone      = "a direct route lost to unfeasible ones alone, with seqno requests"
		better     = "an unfeasible direct route that would carry packets"
	)
	met := map[string]int{saved: 0, passedOver: 0, fellBack: 0, worse: 0, moved: 0, heldBack: 0, tied: 0, emptied: 0, beside: 0, behind: 0, kept: 0, alone: 0, better: 0}
	keys := feasibilityKeys()
	origins := [][8]byte{{1}, {2}, {3}}
	pbt.Check(t, func(ht *hegel.T) {
		seed := hegel.Draw(ht, pbt.Spanning[uint64](0, math.MaxUint64))
		rng := rand.New(rand.NewPCG(seed, 0x5e1ec7))
		neighbors := make([]*neighborState, hegel.Draw(ht, pbt.Spanning(1, 9)))
		for i := range neighbors {
			neighbors[i] = &neighborState{peer: &netstack.Peer{ID: string(rune('a' + i))}}
			makeNeighborReachable(neighbors[i])
			if rng.IntN(4) == 0 {
				neighbors[i].direct = &directLink{}
			}
		}
		rt := newRouteTable(func(routeKey, routeSelection, *neighborState) {})
		rt.tau, rt.margin, rt.updateExpiry = marginTau, oneOf[uint16](rng, 0, defaultMargin, 100), time.Minute
		rt.at(neighborHoldNow())
		// a newer or an older seqno than the origins' is across the wrap half the time
		seqno := oneOf(rng, 0, 0xffff, uint16(rng.Uint32()), uint16(rng.Uint32()))
		now := time.Now()

		// what each count is charged beyond the table's own sources
		peers, prefixes, shares := map[string]int{}, map[routeKey]int{}, map[originShare]int{}
		for step := range 80 {
			now = now.Add(oneOf(rng, 0, 0, time.Second, 10*time.Second, 2*sourceGCTime))
			key := keys[rng.IntN(len(keys))]
			n := neighbors[rng.IntN(len(neighbors))]
			switch rng.IntN(6) {
			case 0:
				spend(rt.sourcesByPeer, peers, n.peer.ID, oneOf(rng, 0, maxSourcesPerNeighbor-1, maxSourcesPerNeighbor))
			case 1:
				spend(rt.originsBy, shares, originShare{route: key, peer: n.peer.ID}, oneOf(rng, 0, maxOriginsPerPrefixPerNeighbor-1, maxOriginsPerPrefixPerNeighbor))
			case 2:
				spend(rt.originsPerKey, prefixes, key, oneOf(rng, 0, 0, maxOriginsPerPrefix-1, maxOriginsPerPrefix))
			}
			if rng.IntN(4) == 0 {
				rt.sweepSources(now)
			}
			for range rng.IntN(3) {
				owner, origin := neighbors[rng.IntN(len(neighbors))].peer.ID, origins[rng.IntN(len(origins))]
				if rng.IntN(2) == 0 {
					rt.reserveSource(key, origin, owner)
				} else {
					rt.observe(key, advertisement{routerID: origin, seqno: seqno - uint16(rng.IntN(2)), metric: oneOf[uint16](rng, 1, 50, 100, 400)}, owner, now)
				}
			}
			for _, n := range neighbors {
				if rng.IntN(3) == 0 {
					n.alive, n.reportedCost = rng.IntN(8) != 0, oneOf[uint16](rng, 32, 32, 82, 132)
				}
			}
			entry := rt.entries[key]
			if entry == nil {
				entry = &keyEntry{routes: make(map[*neighborState]*routeInfo)}
				rt.entries[key] = entry
			}
			for _, n := range neighbors {
				switch {
				case rng.IntN(2) == 0:
				case rng.IntN(8) == 0:
					delete(entry.routes, n)
				default:
					route := entry.routes[n]
					if route == nil {
						route = &routeInfo{}
						entry.routes[n] = route
					}
					route.routerID = origins[rng.IntN(len(origins))]
					route.seqno = seqno + oneOf[uint16](rng, 0, 0, 0, 1, 0xffff, 1<<15)
					route.rxMetric = oneOf(rng, 0, 50, 50, 100, 100, 400, MetricInfinity-1, MetricInfinity)
					route.hold = oneOf(rng, 0, 10*time.Second)
					route.expiresAt = now.Add(oneOf(rng, 0, time.Second, time.Hour, time.Hour))
					route.refreshAt = oneOf(rng, time.Time{}, now, now.Add(time.Second))
				}
			}

			before, carried, routes := entry.selected, rt.forwarding(entry), len(entry.routes)
			want := modelSelection(rt, key, entry, now)
			judged := rt.judged
			rt.selectRoute(key, entry, now)
			judged = rt.judged - judged

			selected := entry.selected
			fail := func(what string, got, want any) {
				ht.Fatalf("seed %d, step %d: selecting %s after %s left %s %+v, want %+v", seed, step, describeRoute(key), selectedID(&keyEntry{selected: before}), what, got, want)
			}
			if selected.neighbor != want.selected || int(selected.cost) != want.cost {
				fail("the selection", fmt.Sprintf("%s at cost %d", selectedID(entry), selected.cost),
					fmt.Sprintf("%s at cost %d", selectedID(&keyEntry{selected: routeSelection{neighbor: want.selected}}), want.cost))
			}
			forward := rt.forwarding(entry)
			if forward.neighbor != want.forward || int(forward.cost) != want.forwardCost {
				fail("the route that carries packets", fmt.Sprintf("%s at cost %d", selectedID(&keyEntry{selected: forward}), forward.cost),
					fmt.Sprintf("%s at cost %d", selectedID(&keyEntry{selected: routeSelection{neighbor: want.forward}}), want.forwardCost))
			}
			for _, n := range want.unfeasible {
				if got, want := rt.wouldWin(key, entry, n, now), want.wouldWin(rt, key, entry, n); got != want {
					fail(fmt.Sprintf("the unfeasible route of %s, direct %t, chosen were it feasible", n.peer.ID, n.direct != nil), got, want)
				}
			}
			for _, asked := range []struct {
				what string
				got  []starveRequest
				want map[starveRequest]bool
			}{{"the seqno requests", rt.starved, want.starved}, {"the seqno requests for direct links", rt.starvedDirect, want.starvedDirect}} {
				got := make(map[starveRequest]bool)
				for _, request := range asked.got {
					got[request] = true
				}
				if len(asked.got) != len(asked.want) || !maps.Equal(got, asked.want) {
					fail(asked.what, asked.got, asked.want)
				}
			}
			var refresh []refreshRequest
			for _, n := range want.refreshed {
				refresh = append(refresh, refreshRequest{key: key, neighbor: n})
			}
			if !slices.Equal(rt.refresh, refresh) {
				fail("the route requests", rt.refresh, refresh)
			}
			for n, route := range entry.routes {
				if route.smoothed != want.smoothed[n] {
					fail("ms(R) through "+n.peer.ID, route.smoothed, want.smoothed[n])
				}
			}

			note := func(what string, is bool) {
				if is {
					met[what]++
				}
			}
			has := selected.neighbor != nil
			// a pass that drops a route and selects none goes on to judge routes for the hold, as many as the order of the map has it
			note(saved, has && judged < len(want.feasible)+len(want.unfeasible))
			note(passedOver, has && len(want.unfeasible) > 0)
			note(fellBack, len(want.starved) > 0)
			note(worse, has && selected.neighbor == before.neighbor && selected.cost > before.cost)
			note(moved, has && before.neighbor != nil && selected.neighbor != before.neighbor)
			note(heldBack, slices.ContainsFunc(want.feasible, func(r selectable) bool { return r.cost < want.cost }))
			note(tied, slices.ContainsFunc(want.feasible, func(r selectable) bool { return r.n != want.selected && r.cost == want.cost }))
			note(emptied, routes > 0 && rt.entries[key] == nil)
			direct := func(r selectable) bool { return r.n.direct != nil }
			note(beside, has && forward.neighbor.direct != nil)
			note(behind, has && forward.neighbor == selected.neighbor && slices.ContainsFunc(want.feasible, direct))
			note(kept, forward.neighbor != nil && forward.neighbor.direct != nil && forward.neighbor == carried.neighbor &&
				(has && selected.cost < forward.cost || slices.ContainsFunc(want.feasible, func(r selectable) bool { return direct(r) && r.cost < want.forwardCost })))
			note(alone, before.neighbor == nil && len(want.starvedDirect) > 0)
			note(better, slices.ContainsFunc(want.unfeasible, func(n *neighborState) bool { return n.direct != nil && want.wouldWin(rt, key, entry, n) }))
			rt.starved, rt.starvedDirect, rt.refresh = nil, nil, nil
		}
	})
	for what, times := range met {
		t.Logf("%6d times %s", times, what)
		if times == 0 {
			t.Errorf("the sequences never met %s, so the property says nothing of it", what)
		}
	}
}

// spend has charged count key at extra more than the table's own charges
func spend[K comparable](charged, extras map[K]int, key K, extra int) {
	charged[key] += extra - extras[key]
	extras[key] = extra
	if charged[key] == 0 {
		delete(charged, key)
	}
}
