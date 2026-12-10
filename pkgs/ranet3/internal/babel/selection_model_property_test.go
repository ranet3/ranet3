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
	starved    map[starveRequest]bool
	refreshed  bool
}

// modelSelection reads the table as it is before the pass and writes nothing to it
// the neighbors of the test have no Hello history and no round trip, so a live link costs what its neighbor reported
func modelSelection(rt *routeTable, key routeKey, entry *keyEntry, now time.Time) selectionModel {
	m := selectionModel{smoothed: make(map[*neighborState]float64), starved: make(map[starveRequest]bool)}
	for n, route := range entry.routes {
		m.smoothed[n] = route.smoothed
		cost := int(n.reportedCost) + int(route.rxMetric)
		if !now.Before(route.expiresAt) || !n.alive || cost >= int(MetricInfinity) {
			continue
		}
		sampled := *route
		sampled.smooth(uint16(cost), now, rt.tau)
		m.smoothed[n] = sampled.smoothed
		if rt.feasible(key, route.advertised(), n.peer.ID) {
			m.feasible = append(m.feasible, selectable{n, cost, sampled.smoothed})
		} else {
			m.unfeasible = append(m.unfeasible, n)
		}
	}
	if len(m.feasible) == 0 {
		if entry.selected.neighbor != nil {
			for _, n := range m.unfeasible {
				route := entry.routes[n]
				// the reservation of the route that was selected goes with it, so its origin has no distance to ask past
				source := rt.sources[sourceKey{route: key, routerID: route.routerID}]
				if source == nil || source.reserved && route.routerID == entry.selected.routerID {
					continue
				}
				m.starved[starveRequest{key: key, neighbor: n, routerID: route.routerID, seqno: rt.requestSeqno(key, route.advertised())}] = true
			}
		}
		return m
	}
	chosen := slices.MinFunc(m.feasible, func(a, b selectable) int {
		return cmp.Or(cmp.Compare(a.cost, b.cost), cmp.Compare(a.n.peer.ID, b.n.peer.ID))
	})
	if at := slices.IndexFunc(m.feasible, func(r selectable) bool { return r.n == entry.selected.neighbor }); at >= 0 {
		held := m.feasible[at]
		if chosen.cost >= held.cost || chosen.smoothed+float64(rt.margin) >= held.smoothed {
			chosen = held
		}
	}
	m.selected, m.cost = chosen.n, chosen.cost
	due := entry.routes[chosen.n].refreshAt
	m.refreshed = !due.IsZero() && !now.Before(due)
	return m
}

// oneOf is one of every, each as likely
func oneOf[T any](rng *rand.Rand, every ...T) T { return every[rng.IntN(len(every))] }

// TestSelectionAgreesWithAModelThatJudgesEveryRoute holds each selection of a
// generated sequence against selectionModel: the neighbor selected and its
// cost, the seqno requests of a selection lost to unfeasible routes, the route
// request of a selected route that is due one, and every route's ms(R).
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
	)
	met := map[string]int{saved: 0, passedOver: 0, fellBack: 0, worse: 0, moved: 0, heldBack: 0, tied: 0, emptied: 0}
	keys := feasibilityKeys()
	origins := [][8]byte{{1}, {2}, {3}}
	pbt.Check(t, func(ht *hegel.T) {
		seed := hegel.Draw(ht, pbt.Spanning[uint64](0, math.MaxUint64))
		rng := rand.New(rand.NewPCG(seed, 0x5e1ec7))
		neighbors := make([]*neighborState, hegel.Draw(ht, pbt.Spanning(1, 9)))
		for i := range neighbors {
			neighbors[i] = &neighborState{peer: &netstack.Peer{ID: string(rune('a' + i))}}
			makeNeighborReachable(neighbors[i])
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

			before, routes := entry.selected, len(entry.routes)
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
			starved := make(map[starveRequest]bool)
			for _, request := range rt.starved {
				starved[request] = true
			}
			if len(rt.starved) != len(want.starved) || !maps.Equal(starved, want.starved) {
				fail("the seqno requests", rt.starved, want.starved)
			}
			var refresh []refreshRequest
			if want.refreshed {
				refresh = []refreshRequest{{key: key, neighbor: want.selected}}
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
			rt.starved, rt.refresh = nil, nil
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
