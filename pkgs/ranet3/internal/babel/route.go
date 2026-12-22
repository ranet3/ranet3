// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"time"
)

// An invalid source denotes an ordinary route. Source-specific routes are
// independent entries, resolved by destination first at the forwarding table.
type routeKey struct {
	source netip.Prefix
	dest   netip.Prefix
}

// advertisement is the (router-id, seqno, metric) triple an Update TLV carries
// for one prefix, RFC 8966 section 3.7.
type advertisement struct {
	routerID [8]byte
	seqno    uint16
	metric   uint16
}

// routeInfo is one route table entry, RFC 8966 section 3.2.6, indexed by
// (routeKey, neighbor). rxMetric is the metric the neighbor advertised, the
// one the feasibility condition compares. The link cost is added only when
// computing this route's own metric.
type routeInfo struct {
	routerID  [8]byte
	seqno     uint16
	rxMetric  uint16
	hold      time.Duration
	expiresAt time.Time
	// refreshAt is when the route's refresh request falls due. An overdue value
	// is kept while unselected and cleared once a request is queued.
	refreshAt time.Time
	// smoothed is ms(R) of RFC 8966 Appendix A.3. It only damps selection and
	// is never advertised. smoothedCost is the cost the sample at smoothedAt
	// read, which smooth takes to hold until the next sample.
	smoothed     float64
	smoothedAt   time.Time
	smoothedCost uint16
}

// A selection is a value, independent of mutable candidate and neighbor state.
type routeSelection struct {
	neighbor *neighborState
	cost     uint16
	routerID [8]byte
	seqno    uint16
}

type keyEntry struct {
	routes map[*neighborState]*routeInfo
	// selected excludes direct links so their costs never enter the advertised
	// feasibility distance (RFC 8966 sections 3.5.1 and 3.7.3).
	selected routeSelection
	// settled is set by selectRoute when it selected a route and no route of
	// the key, feasible or not, cost less than the selected one. Only a cheaper
	// route can replace a selection, see wins, so while it holds a link cost
	// moving on a neighbor whose route is not selected changes the selection
	// only if that route now costs less. recomputeNeighbor reads it.
	settled bool
	// The origin of the last selected route, so a withdrawal can be advertised
	// as an explicit retraction instead of going silent. All zeroes until a
	// route is selected, which no stored route's router-id is.
	retractID    [8]byte
	retractSeqno uint16
}

// starveRequest is one seqno request the route table wants sent, RFC 8966
// sections 3.8.2.1 and 3.8.2.2. The Speaker owns transmission and duplicate
// suppression.
type starveRequest struct {
	key      routeKey
	neighbor *neighborState
	routerID [8]byte
	seqno    uint16
	// once is a request the Speaker does not repeat
	once bool
	// link is the direct neighbor whose link the request is for, and nil where a node without one would make it too
	link *neighborState
}

// refreshRequest is one Route Request the route table wants sent to the neighbor of a selected route
type refreshRequest struct {
	key      routeKey
	neighbor *neighborState
}

// refreshAfter is how long after an update that holds its route for hold the route is asked for again, refreshHalves of the half intervals hold is made of, as BIRD does
// RFC 8966 section 3.8.2.3: "shortly before a selected route expires, a Babel node SHOULD send a unicast route request to the neighbour that advertised this route", so a route whose periodic updates were lost is answered for before it goes
func refreshAfter(hold time.Duration) time.Duration { return hold / holdHalves * refreshHalves }

// Speaker.mu owns the route table, the source table AND forwarding-table
// publication. No selection may escape that critical section and later
// overwrite a newer one.
//
// Selected routes are re-advertised, so this is no longer the loop-free-by-
// construction stub of RFC 8966 Appendix E: the feasibility condition in
// source.go keeps the mesh loop free, and every advertisement this node
// sends must pass through observe.
type routeTable struct {
	entries map[routeKey]*keyEntry
	// Only keys forwarding over a direct link have a second selection.
	direct map[*keyEntry]routeSelection
	// directOnly is every key all of whose routes or offers are direct. One of them
	// gives up its place in a full table to an ordinary key, see makeRoom.
	directOnly map[routeKey]struct{}
	// offers is, for each key this node owns, the route each neighbor offers
	// for it, kept outside selection: while the key is owned none is selected,
	// installed or advertised. Its keys and those of entries count together
	// against maxRouteKeys, so moving a key's offers into entries never
	// overfills the table.
	offers  map[routeKey]map[*neighborState]*routeInfo
	sources map[sourceKey]*sourceEntry
	// retracted is, for each neighbor a wildcard retraction has swept, the keys
	// it has sent a finite metric for since, at most maxKeysSinceRetraction.
	// Its other routes are all at infinity and it holds no other offer, so its
	// next wildcard retraction reads these keys alone. A neighbor past the
	// bound has no entry, and its next one walks the whole table.
	retracted map[*neighborState][]routeKey
	// originsPerKey is how many distinct origins each prefix has spent of
	// maxOriginsPerPrefix, so one prefix cannot fill the whole source table.
	originsPerKey map[routeKey]int
	// originsBy is one neighbor's share of that, and sourcesByPeer its share
	// of the whole table. See maxOriginsPerPrefixPerNeighbor.
	originsBy     map[originShare]int
	sourcesByPeer map[string]int
	// dirty collects keys whose advertisement changed, for the triggered
	// updates of RFC 8966 section 3.7.2, and starved collects seqno requests.
	// Both are drained by the Speaker, which owns all transmission.
	dirty   map[routeKey]struct{}
	starved []starveRequest
	// starvedDirect lists the requests a node without a direct link would not make: to a direct neighbor, or to anyone once forwarding alone has starved
	starvedDirect []starveRequest
	// refresh collects the route requests of RFC 8966 section 3.8.2.3, at most one per selected key for each update its neighbor sent
	refresh []refreshRequest
	// tau is the hysteresis time constant of Appendix A.3. Zero keeps each
	// smoothed metric at the route's current one, which margin still weighs.
	// trigger is how much worse a selected route must get before it is worth
	// a triggered update.
	tau     time.Duration
	trigger uint16
	// margin is cap.babel.margin, see wins
	margin uint16
	// cost carries the round-trip parameters into selection, since RFC 9616
	// section 4.2 feeds its penalty to the metric computation a node runs on
	// its own routes rather than to what it advertises.
	cost CostParams
	// clock is the hold-clock reading of the packet or pass in progress, which
	// every route cost weighed for it takes as the present, and 0 outside one,
	// where holdClock reads the clock itself. See at.
	clock time.Duration
	// weighed counts the route costs selection has weighed, the work a packet
	// does under the speaker's lock, see weigh
	weighed int
	// judged counts the routes feasible and usable have judged, map reads under the same lock
	judged int
	// swept counts the keys wildcard retractions have read, see retractNeighbor
	swept int
	// install publishes a selection whose next hop changed, with the next hop
	// it replaces, nil for none
	install func(key routeKey, sel routeSelection, previous *neighborState)
	// forget writes the forwarding entry of a key the table has no route
	// for, unreachable while held is true and none otherwise
	forget func(key routeKey, held bool)
	// answers reports whether seqno, which a selected route now carries for
	// key under routerID, answers a seqno request the Speaker forwarded or is
	// still retrying
	answers func(key routeKey, routerID [8]byte, seqno uint16, now time.Time) bool
	// updateExpiry is how long an update this node sends now stays selectable
	// at a neighbor: RFC 8966 Appendix B's route expiry of the interval the
	// update carries, plus one Hello interval for its transit
	updateExpiry time.Duration
	// advertisedUntil is, for each key, the latest time any finite update this
	// node built for it would expire at a neighbor. A retraction moves nothing,
	// since it is sent once and never acknowledged, and a neighbor that missed
	// it may route the key through this node until then.
	advertisedUntil map[routeKey]time.Time
	// held is every key that lost its last route before its advertisedUntil,
	// the end of the hold of RFC 8966 section 3.5.4, which no route table entry
	// at infinity is left to carry. A key can be held while this node owns it
	// again, since its own entry ends nothing a neighbor was told.
	held map[routeKey]struct{}

	overfullWarning, droppedWarning, originsWarning spacedLog
	// refusedPrefixes and refusedOrigins count all that the warnings speak for, see Stats.PrefixesRefused
	refusedPrefixes, refusedOrigins uint64
	// log is the queue the Speaker's lines leave through as well, so the lines of both keep one order
	log *logQueue

	// nextExpiryAt is the earliest route.expiresAt, route.refreshAt or end of a hold in the
	// table, the deadline the run loop sleeps on, kept rather than recomputed
	// by a walk of the whole table on every pass. Only ever moved earlier
	// between sweeps, so dropping a route or a hold leaves it early rather
	// than late: one pass that finds nothing due, where late would miss an
	// expiry. sweepExpired recomputes it exactly.
	nextExpiryAt time.Time
}

func newRouteTable(install func(key routeKey, sel routeSelection, previous *neighborState)) *routeTable {
	return &routeTable{
		entries:         make(map[routeKey]*keyEntry),
		offers:          make(map[routeKey]map[*neighborState]*routeInfo),
		sources:         make(map[sourceKey]*sourceEntry),
		retracted:       make(map[*neighborState][]routeKey),
		originsPerKey:   make(map[routeKey]int),
		originsBy:       make(map[originShare]int),
		sourcesByPeer:   make(map[string]int),
		dirty:           make(map[routeKey]struct{}),
		advertisedUntil: make(map[routeKey]time.Time),
		held:            make(map[routeKey]struct{}),
		install:         install,
		log:             &logQueue{},
		forget:          func(routeKey, bool) {},
		answers:         func(routeKey, [8]byte, uint16, time.Time) bool { return false },
	}
}

// update applies the route acquisition procedure of RFC 8966 section 3.5.3 to
// one advertised route and reruns selection.
func (rt *routeTable) update(n *neighborState, key routeKey, adv advertisement, hold time.Duration, now time.Time) {
	if adv.metric != MetricInfinity {
		rt.noteFinite(n, key)
	}
	feasible := rt.usable(key, adv, n)
	// An unfeasible update has a distance recorded for its source, or was
	// refused because the source table had no room for one. A refused update
	// leaves no route from its neighbor: it creates none, and it retracts the
	// route it replaces.
	refused := !feasible && rt.sources[sourceKey{route: key, routerID: adv.routerID}] == nil
	if refused {
		why, limit := rt.originRefusal(key, n.peer.ID)
		rt.tooManyOrigins(key, adv.routerID, why, limit, now)
	}
	entry := rt.entries[key]
	var route *routeInfo
	if entry != nil {
		route = entry.routes[n]
	}
	switch {
	case refused && route != nil:
		adv, feasible = advertisement{routerID: route.routerID, seqno: route.seqno, metric: MetricInfinity}, true
	case refused:
		return
	}
	if route == nil {
		// A retraction for a route we do not know about and an update that
		// expires on arrival create nothing. Any other unfeasible update is
		// kept as a candidate, which a later loss of the selected route
		// starves on.
		if adv.metric == MetricInfinity || hold <= 0 {
			return
		}
		if entry == nil {
			if !rt.makeRoom(n, now) {
				// A peer chooses how many prefixes it sends, and each key
				// costs a map of its own plus a trie node and a source entry.
				// Without a ceiling one misbehaving or compromised neighbor
				// decides how much memory this node uses, and the per-wake
				// selection sweep is linear in the same number.
				rt.overfull(key, now)
				return
			}
			entry = &keyEntry{routes: make(map[*neighborState]*routeInfo)}
			rt.entries[key] = entry
		}
		route = &routeInfo{}
		entry.routes[n] = route
	}
	direct := n.direct != nil && rt.direct[entry].neighbor == n
	// The first request below is for the ordinary choice. One for a direct
	// route follows the selection.
	selected := entry.selected.neighbor == n
	// The hold of section 3.5.4 starts when the route is retracted, and runs
	// for the interval of the update it replaces. Reading the retraction's own
	// would let the neighbor choose how long this node answers with an error,
	// section 4.6.9 forbidding a zero one of a finite update only, and running
	// it again on each retraction would let a neighbor repeating one pin the
	// prefix for as long as it likes. Without any of it a retraction arriving
	// a moment before the old deadline holds for that moment, and the packet
	// falls through to the ::/0 an exit announces and bounces until its hop
	// limit is spent.
	retracting := adv.metric == MetricInfinity && route.rxMetric != MetricInfinity
	route.routerID, route.seqno, route.rxMetric = adv.routerID, adv.seqno, adv.metric
	switch {
	case adv.metric != MetricInfinity:
		route.hold, route.expiresAt = hold, now.Add(hold)
		route.refreshAt = now.Add(refreshAfter(hold))
	case retracting && route.hold > 0:
		route.expiresAt = now.Add(route.hold)
	}
	// Section 3.8.2.2: an unfeasible update for the selected route unselects
	// it, so ask its origin for a sequence number that makes it usable again
	// rather than waiting for the route to expire.
	if !feasible && selected {
		rt.starve(key, n, adv, nil)
	}
	rt.selectRoute(key, entry, now)
	// Section 3.8.2.2 includes the displaced forwarding incumbent even
	// when hysteresis would keep it from winning back the route.
	if !feasible && !selected && (direct || rt.wouldWin(key, entry, n, now)) {
		// The last route may have been the direct one, and selectRoute asks nobody whose link has run out since the last pass.
		lost := direct && rt.forwarding(entry).neighbor == nil
		rt.ask(starveRequest{key: key, neighbor: n, routerID: adv.routerID, seqno: rt.requestSeqno(key, adv), once: !lost, link: n.ifDirect()})
	}
}

// makeRoom reports whether the table takes one more key from n. A key known
// over direct links alone makes way for an ordinary one, so that a direct link
// never keeps this node from a prefix it would advertise without the link.
func (rt *routeTable) makeRoom(n *neighborState, now time.Time) bool {
	if len(rt.entries)+len(rt.offers) < maxRouteKeys {
		return true
	}
	if n.direct != nil {
		return false
	}
	for key := range rt.directOnly {
		if entry := rt.entries[key]; entry != nil {
			for d := range entry.routes {
				rt.dropRoute(d, key, entry, now)
			}
		} else {
			delete(rt.offers, key)
			delete(rt.directOnly, key)
		}
		rt.refusedPrefixes++
		if dropped, ok := rt.droppedWarning.due(now, refusalLogInterval); ok {
			rt.log.say(slog.LevelWarn, "babel route table is full, dropping direct routes for ordinary ones",
				"limit", maxRouteKeys, "dropped", key.dest, "dropped_since_last", dropped)
		}
		return true
	}
	return false
}

func directOnly(routes map[*neighborState]*routeInfo) bool {
	for n := range routes {
		if n.direct == nil {
			return false
		}
	}
	return len(routes) != 0
}

func (rt *routeTable) noteDirectOnly(key routeKey, only bool) {
	if !only {
		delete(rt.directOnly, key)
		return
	}
	if rt.directOnly == nil {
		rt.directOnly = make(map[routeKey]struct{})
	}
	rt.directOnly[key] = struct{}{}
}

// RFC 8966 section 3.5.3
func (rt *routeTable) offer(n *neighborState, key routeKey, adv advertisement, hold time.Duration, now time.Time) {
	offers := rt.offers[key]
	if adv.metric == MetricInfinity {
		if offers[n] == nil {
			return // the key can be one this node does not own, with a route of n
		}
		if delete(offers, n); len(offers) == 0 {
			delete(rt.offers, key)
		}
		rt.noteDirectOnly(key, directOnly(offers))
		return
	}
	rt.noteFinite(n, key)
	route := offers[n]
	if route == nil {
		if hold <= 0 {
			return
		}
		if offers == nil {
			if !rt.makeRoom(n, now) {
				rt.overfull(key, now)
				return
			}
			offers = make(map[*neighborState]*routeInfo)
			rt.offers[key] = offers
		}
		route = &routeInfo{}
		offers[n] = route
		rt.noteDirectOnly(key, directOnly(offers))
	}
	route.routerID, route.seqno, route.rxMetric = adv.routerID, adv.seqno, adv.metric
	route.hold, route.expiresAt = hold, now.Add(hold)
	route.refreshAt = now.Add(refreshAfter(hold))
}

func (rt *routeTable) dropOffers(gone func(*neighborState, *routeInfo) bool) {
	for key, offers := range rt.offers {
		if maps.DeleteFunc(offers, gone); len(offers) == 0 {
			delete(rt.offers, key)
		}
		rt.noteDirectOnly(key, directOnly(offers))
	}
}

func (rt *routeTable) dropOffersOf(n *neighborState) {
	rt.dropOffers(func(neighbor *neighborState, _ *routeInfo) bool { return neighbor == n })
}

// setAside keeps key's routes that have not expired as its offers, for this node to take the key as its own, and reports whether one of them was selected
func (rt *routeTable) setAside(key routeKey, now time.Time) bool {
	entry := rt.entries[key]
	if entry == nil {
		return false
	}
	sel := entry.selected
	if sel.neighbor != nil {
		rt.releaseReservation(sourceKey{route: key, routerID: sel.routerID})
	}
	delete(rt.entries, key)
	if maps.DeleteFunc(entry.routes, func(_ *neighborState, route *routeInfo) bool {
		return route.rxMetric == MetricInfinity || !now.Before(route.expiresAt)
	}); len(entry.routes) != 0 {
		rt.offers[key] = entry.routes
	}
	rt.noteDirectOnly(key, directOnly(entry.routes))
	forward := rt.forwarding(entry)
	rt.forgetDirect(entry)
	return forward.neighbor != nil
}

// restore makes the offers for key, which this node no longer owns, that have
// not expired its routes and runs selection on them at once, and reports
// whether it selected one. With no ordinary one selected, each unfeasible one
// is asked for a seqno: this node has lost its own route, RFC 8966 section
// 3.8.2.1, and a direct one cannot stand for it.
func (rt *routeTable) restore(key routeKey, now time.Time) bool {
	routes := rt.offers[key]
	delete(rt.offers, key)
	delete(rt.directOnly, key)
	if maps.DeleteFunc(routes, func(_ *neighborState, route *routeInfo) bool { return !now.Before(route.expiresAt) }); len(routes) == 0 {
		return false
	}
	entry := &keyEntry{routes: routes}
	rt.entries[key] = entry
	rt.selectRoute(key, entry, now)
	if entry.selected.neighbor != nil {
		return true
	}
	forwards := rt.forwarding(entry).neighbor != nil
	for n, route := range routes {
		if (n.direct == nil || !forwards) && !rt.usable(key, route.advertised(), n) {
			rt.starve(key, n, route.advertised(), n.ifDirect())
		}
	}
	return forwards
}

// wouldWin reports whether selection would take n's route for key were it
// feasible, weighed with every feasible route selectRoute weighs, by the same
// order and the same rule.
func (rt *routeTable) wouldWin(key routeKey, entry *keyEntry, n *neighborState, now time.Time) bool {
	route := entry.routes[n]
	clock := rt.holdClock()
	cost := rt.weigh(route, n, clock)
	if cost == MetricInfinity {
		return false
	}
	// A direct route competes with the ordinary choice, and an ordinary one with no direct route.
	choice, current := routeChoice{best: n, bestCost: cost, bestSmoothed: route.smoothed}, entry.selected.neighbor
	var ordinary routeChoice
	if n.direct != nil {
		current = rt.forwarding(entry).neighbor
	}
	for other, candidate := range entry.routes {
		if other == n || n.direct == nil && other.direct != nil {
			continue
		}
		cost := rt.weigh(candidate, other, clock)
		if cost == MetricInfinity || !rt.usable(key, candidate.advertised(), other) {
			continue
		}
		if n.direct != nil && other.direct == nil {
			ordinary.consider(other, cost, candidate, entry.selected.neighbor)
		} else {
			choice.consider(other, cost, candidate, current)
		}
	}
	if selected := ordinary.choose(rt, entry); selected.neighbor != nil {
		choice.consider(selected.neighbor, selected.cost, entry.routes[selected.neighbor], current)
	}
	return choice.choose(rt, entry).neighbor == n
}

// onlyCandidates reports whether every route entry holds for key is
// unfeasible, a candidate kept to starve on rather than a route selection may
// take as soon as its link carries it.
func (rt *routeTable) onlyCandidates(key routeKey, entry *keyEntry) bool {
	for n, route := range entry.routes {
		if rt.usable(key, route.advertised(), n) {
			return false
		}
	}
	return true
}

// goesBefore reports whether n's route at cost comes before best's at bestCost
// in the order selection weighs routes in: the lower cost first, and a tie to
// the peer ID that sorts first, so map iteration cannot affect the choice.
func goesBefore(n *neighborState, cost uint16, best *neighborState, bestCost uint16) bool {
	return best == nil || cost < bestCost || cost == bestCost && n.peer.ID < best.peer.ID
}

func (rt *routeTable) forwarding(entry *keyEntry) routeSelection {
	if rt.direct != nil {
		if selected, ok := rt.direct[entry]; ok {
			return selected
		}
	}
	return entry.selected
}

func (rt *routeTable) forgetDirect(entry *keyEntry) {
	delete(rt.direct, entry)
	if len(rt.direct) == 0 {
		rt.direct = nil
	}
}

// recheckDirect gives up the direct route in use when the advertisement just
// observed has raised the distance past it, and reports whether it did. The
// advertised route is always better than its own distance, so it can carry the
// packets. The ordinary choice stays as it is, and it takes a pass to weigh
// another direct route.
func (rt *routeTable) recheckDirect(key routeKey) bool {
	entry := rt.entries[key]
	sel, ok := rt.direct[entry]
	if !ok || rt.usable(key, entry.routes[sel.neighbor].advertised(), sel.neighbor) {
		return false
	}
	rt.forgetDirect(entry)
	rt.install(key, entry.selected, sel.neighbor)
	return true
}

// Both choices use the same feasible candidates and hysteresis. Only the
// forwarding choice can take a direct route (RFC 8966 section 3.6).
type routeChoice struct {
	best, incumbent         *neighborState
	bestCost, incumbentCost uint16
	bestSmoothed            float64
	incumbentRoute          *routeInfo
}

func (c *routeChoice) consider(n *neighborState, cost uint16, route *routeInfo, current *neighborState) {
	if n == current {
		c.incumbent, c.incumbentCost, c.incumbentRoute = n, cost, route
	}
	if goesBefore(n, cost, c.best, c.bestCost) {
		c.best, c.bestCost, c.bestSmoothed = n, cost, route.smoothed
	}
}

func (c *routeChoice) choose(rt *routeTable, entry *keyEntry) routeSelection {
	if c.best == nil {
		return routeSelection{}
	}
	if c.incumbent != nil && c.incumbent != c.best && !rt.wins(c.bestCost, c.bestSmoothed, c.incumbentRoute, c.incumbentCost) {
		return entry.selectionFor(c.incumbent, c.incumbentCost)
	}
	return entry.selectionFor(c.best, c.bestCost)
}

func (rt *routeTable) selectRoute(key routeKey, entry *keyEntry, now time.Time) {
	var ordinary, direct routeChoice
	before := rt.forwarding(entry)
	var unfeasible []*neighborState
	flushed, anyDirect, anyOrdinary := false, false, false
	// floor is the lowest finite cost of any route, feasible or not, which is
	// what settled is read from
	floor := MetricInfinity
	clock := rt.holdClock()
	for n, route := range entry.routes {
		anyDirect = anyDirect || n.direct != nil
		if !now.Before(route.expiresAt) {
			// RFC 8966 section 3.5.3 expires a route to infinity before flushing it
			if route.rxMetric == MetricInfinity {
				delete(entry.routes, n)
				flushed = true
				continue
			}
			route.rxMetric = MetricInfinity
			route.expiresAt = now.Add(route.hold)
		}
		anyOrdinary = anyOrdinary || n.direct == nil
		// a retracted route still needs a wake to flush it when its hold runs out
		rt.noteExpiry(route.expiresAt)
		if now.Before(route.refreshAt) {
			rt.noteExpiry(route.refreshAt)
		}
		cost := rt.weigh(route, n, clock)
		if cost == MetricInfinity {
			// smoothing infinity would delay reuse of a recovered route
			continue
		}
		floor = min(floor, cost)
		route.smooth(cost, now, rt.tau)
		if n.direct == nil && n != entry.selected.neighbor && !goesBefore(n, cost, ordinary.best, ordinary.bestCost) {
			continue
		}
		if !rt.usable(key, route.advertised(), n) {
			// A stored route can turn unfeasible after receipt.
			unfeasible = append(unfeasible, n)
			continue
		}
		if n.direct != nil {
			direct.consider(n, cost, route, before.neighbor)
		} else {
			ordinary.consider(n, cost, route, entry.selected.neighbor)
		}
	}

	selected := ordinary.choose(rt, entry)
	forward := selected
	if direct.best != nil {
		if selected.neighbor != nil {
			direct.consider(selected.neighbor, selected.cost, entry.routes[selected.neighbor], before.neighbor)
		}
		forward = direct.choose(rt, entry)
	}
	if forward.neighbor != nil && forward.neighbor.direct != nil {
		if rt.direct == nil {
			rt.direct = make(map[*keyEntry]routeSelection)
		}
		rt.direct[entry] = forward
		rt.refreshRoute(key, entry, forward.neighbor, now)
	} else if before.neighbor != nil && before.neighbor.direct != nil {
		rt.forgetDirect(entry)
	}

	previous := entry.selected
	if previous.neighbor != nil && (selected.neighbor != previous.neighbor || selected.routerID != previous.routerID) {
		rt.releaseReservation(sourceKey{route: key, routerID: previous.routerID})
	}
	if selected.neighbor != nil {
		rt.reserveSource(key, selected.routerID, selected.neighbor.peer.ID)
	}
	if forward.neighbor != before.neighbor {
		if forward.neighbor != nil {
			// RFC 8966 section 3.5.4 ends the hold when a finite route is selected
			delete(rt.held, key)
		}
		rt.install(key, forward, before.neighbor)
	}
	if rt.significant(key, previous, selected, now) {
		rt.dirty[key] = struct{}{}
	}
	entry.selected = selected
	entry.settled = direct.best == nil && selected.neighbor != nil && floor >= selected.cost
	if selected.neighbor != nil {
		entry.retractID, entry.retractSeqno = selected.routerID, selected.seqno
		rt.refreshRoute(key, entry, selected.neighbor, now)
	}
	// RFC 8966 section 3.8.2.1 asks on starvation, not on every pass while starved
	if lost := before.neighbor != nil && forward.neighbor == nil; selected.neighbor == nil && (previous.neighbor != nil || lost) {
		for _, n := range unfeasible {
			if previous.neighbor != nil && n.direct == nil {
				rt.starve(key, n, entry.routes[n].advertised(), nil)
			} else if lost {
				rt.starve(key, n, entry.routes[n].advertised(), cmp.Or(before.neighbor.ifDirect(), n))
			}
		}
	}
	if anyDirect {
		rt.noteDirectOnly(key, !anyOrdinary)
		if !anyOrdinary {
			// without a direct route the entry would be gone, and with it the origin to retract under
			entry.retractID, entry.retractSeqno = [8]byte{}, 0
		}
	}
	if len(entry.routes) == 0 {
		delete(rt.entries, key)
		delete(rt.directOnly, key)
		rt.dirty[key] = struct{}{} // a flushed prefix may still need retracting
		rt.lose(key, now)
	} else if flushed {
		rt.loseToCandidates(key, entry, now)
	}
}

func (rt *routeTable) refreshRoute(key routeKey, entry *keyEntry, n *neighborState, now time.Time) {
	route := entry.routes[n]
	if !route.refreshAt.IsZero() && !now.Before(route.refreshAt) {
		rt.refresh = append(rt.refresh, refreshRequest{key: key, neighbor: n})
		route.refreshAt = time.Time{}
	}
}

// loseToCandidates settles the forwarding entry of a key with no route selected
// whose routes are now all unfeasible candidates, as lose does when the last
// route goes. A retracted route still in its hold counts as a route, so a key
// beside one is left alone until that route is flushed. The candidates are kept
// to starve on, and the hold ends as the sweep ends it, through onlyCandidates.
func (rt *routeTable) loseToCandidates(key routeKey, entry *keyEntry, now time.Time) {
	if rt.forwarding(entry).neighbor == nil && rt.onlyCandidates(key, entry) {
		rt.lose(key, now)
	}
}

// wins reports whether a route at cost and smoothed takes the selection from
// incumbent, the selected route at incumbentCost, or nil where none is
// selectable. Appendix A.3 leaves the selected route only for one better on
// both the instantaneous and the smoothed metric, and section 3.6 lets this
// node ask the smoothed one to be better by more than the margin, so two routes
// whose costs jitter around one value stop trading places.
func (rt *routeTable) wins(cost uint16, smoothed float64, incumbent *routeInfo, incumbentCost uint16) bool {
	return incumbent == nil || cost < incumbentCost && smoothed+float64(rt.margin) < incumbent.smoothed
}

// lose settles the forwarding entry of a key that has just lost its last
// route, and reports whether it is held. RFC 8966 section 3.5.4 maintains a
// retracted prefix "at least until it is guaranteed that no neighbour has
// selected the current node as next hop for prefix P", and a neighbor may
// have, until every finite update this node built for it would have expired
// there. That holds for every way a key loses its last route, a flush at the
// route's own expiry among them. A key whose updates have all expired, or that
// no update ever named, loses its entry, so a covering route may serve it again.
func (rt *routeTable) lose(key routeKey, now time.Time) bool {
	if end := rt.advertisedUntil[key]; now.Before(end) {
		rt.held[key] = struct{}{}
		rt.noteExpiry(end)
	}
	return rt.flush(key)
}

// noteAdvertised records a finite update for key built at now. The time only
// ever moves later. A neighbor that receives a later update resets its expiry
// timer from that update's interval (RFC 8966 section 3.5.3), but an update is
// sent once and never acknowledged, so a neighbor that missed a later one
// under a shorter interval still counts toward the expiry of the one before,
// which can fall after the later one's.
func (rt *routeTable) noteAdvertised(key routeKey, now time.Time) {
	if until := now.Add(rt.updateExpiry); until.After(rt.advertisedUntil[key]) {
		rt.advertisedUntil[key] = until
	}
}

// flush writes the forwarding entry of a key the table has no route for,
// unreachable while it is held, and reports whether it is. The sweep is the
// one place a hold ends by time.
func (rt *routeTable) flush(key routeKey) bool {
	_, held := rt.held[key]
	rt.forget(key, held)
	return held
}

// significant decides whether a selection change earns a triggered update,
// RFC 8966 section 3.7.2: a move to or from unreachable, a new router-id, a
// cost risen by the trigger threshold or more, and a new seqno that answers a
// request. The section has a node not trigger when the next hop changes alone
// or to propagate a new seqno otherwise, and an improvement waits for the
// periodic dump: advertising a smaller metric lowers this node's feasibility
// distance, which can make routes it already holds unselectable.
func (rt *routeTable) significant(key routeKey, old, new routeSelection, now time.Time) bool {
	switch {
	case (old.neighbor == nil) != (new.neighbor == nil):
		return true
	case new.neighbor == nil:
		return false
	case old.routerID != new.routerID:
		return true
	case new.cost > old.cost && uint32(new.cost)-uint32(old.cost) >= uint32(rt.trigger):
		return true
	default:
		return old.seqno != new.seqno && rt.answers(key, new.routerID, new.seqno, now)
	}
}

func (entry *keyEntry) selectionFor(n *neighborState, cost uint16) routeSelection {
	route := entry.routes[n]
	return routeSelection{neighbor: n, cost: cost, routerID: route.routerID, seqno: route.seqno}
}

func (r *routeInfo) advertised() advertisement {
	return advertisement{routerID: r.routerID, seqno: r.seqno, metric: r.rxMetric}
}

// cost is M(c, m) of RFC 8966 section 3.5.2 with the recommended additive
// metric, strictly monotonic because linkCost is at least 1.
// clock is the hold-clock reading linkCost judges the link at.
func (r *routeInfo) cost(n *neighborState, clock time.Duration, cost CostParams) uint16 {
	if d := n.direct; d != nil && (d.waiting || d.forbidden || !d.until.IsZero()) {
		return MetricInfinity
	}
	return saturatingAdd(n.linkCost(clock, cost), r.rxMetric)
}

// at makes the hold-clock reading the present for every route cost weighed
// until the returned func restores the one before, so a packet or a pass reads
// the boot clock once however many routes it weighs. A call inside one takes
// holdClock, the outer reading, and changes nothing.
func (rt *routeTable) at(reading time.Duration) (restore func()) {
	previous := rt.clock
	rt.clock = reading
	return func() { rt.clock = previous }
}

// weigh is r's cost through n at the hold-clock reading clock, counted in
// weighed
func (rt *routeTable) weigh(r *routeInfo, n *neighborState, clock time.Duration) uint16 {
	rt.weighed++
	return r.cost(n, clock, rt.cost)
}

// holdClock is the hold-clock reading of the packet or pass in progress, or a
// fresh one outside any or with no table
func (rt *routeTable) holdClock() time.Duration {
	if rt != nil && rt.clock != 0 {
		return rt.clock
	}
	return neighborHoldNow()
}

// smooth maintains ms(R) of RFC 8966 Appendix A.3 as an exponentially smoothed
// average of the route's metric, sampled whenever selection weighs the route,
// so at irregular intervals. The cost a sample reads is taken to hold until the
// next sample: ms(R) decays toward it from that sample on, and the new cost
// applies from the moment it is read. ms(R) at a given time is then the same
// however often the route was sampled before it, so it does not depend on how
// often other neighbors' packets reselect its prefix.
//
// An increase is not smoothed: ms(R) is the worst this route has been over the
// last few time constants, a departure from Appendix A.3 the protocol
// deviations page gives with its reason under Updates and requests.
func (r *routeInfo) smooth(cost uint16, now time.Time, tau time.Duration) {
	if r.smoothedAt.IsZero() || tau <= 0 {
		r.smoothed, r.smoothedAt, r.smoothedCost = float64(cost), now, cost
		return
	}
	// ms(R) never sits below the cost its last sample read, and at that cost
	// it has nothing to decay toward. That skips math.Exp, which selectRoute
	// would otherwise run once per route per pass, in the steady state, where
	// a converged mesh reports the same cost every time.
	if held := float64(r.smoothedCost); r.smoothed > held {
		if elapsed := now.Sub(r.smoothedAt); elapsed > 0 {
			r.smoothed = held + (r.smoothed-held)*math.Exp(-float64(elapsed)/float64(tau))
		}
	}
	r.smoothed, r.smoothedAt, r.smoothedCost = max(r.smoothed, float64(cost)), now, cost
}

// starve asks n's origin for a seqno past the distance the source table holds
// for it. A route kept from before the table filled, whose origin the table
// has no distance for, has no seqno to ask past.
func (rt *routeTable) starve(key routeKey, n *neighborState, adv advertisement, link *neighborState) {
	if rt.sources[sourceKey{route: key, routerID: adv.routerID}] == nil {
		return
	}
	rt.ask(starveRequest{key: key, neighbor: n, routerID: adv.routerID, seqno: rt.requestSeqno(key, adv), link: link})
}

func (rt *routeTable) ask(request starveRequest) {
	if request.link != nil {
		rt.starvedDirect = append(rt.starvedDirect, request)
	} else {
		rt.starved = append(rt.starved, request)
	}
}

func (rt *routeTable) route(n *neighborState, key routeKey) *routeInfo {
	entry := rt.entries[key]
	if entry == nil {
		return nil
	}
	return entry.routes[n]
}

// recomputeNeighbor runs route selection, after n's link cost may have moved,
// for each key whose selection that can change, RFC 8966 sections 3.4.1 and
// 3.4.2. A key n holds no route for keeps its selection, and so does a settled
// key whose selected route is another neighbor's, still unexpired, feasible and
// at the cost it was selected at, when n's route does not now cost less than
// it: selectRoute would weigh the same routes and keep the same one. The other
// keys, those n's route is selected for among them, are reselected in full.
//
// Each selection walks every neighbor's route for its key, so reselecting every
// key n holds would cost a Hello neighbors x prefixes route costs on a transit
// node whose neighbors all offer the whole table, under the speaker's lock that
// every session's receive path takes for each babel packet it delivers.
func (rt *routeTable) recomputeNeighbor(n *neighborState, now time.Time) {
	if n.direct != nil {
		for key := range n.direct.keys {
			if entry := rt.entries[key]; entry != nil && entry.routes[n] != nil {
				rt.selectRoute(key, entry, now)
			}
		}
		return
	}
	for key, entry := range rt.entries {
		if route, ok := entry.routes[n]; ok && !rt.keepsSelection(key, entry, n, route, now) {
			rt.selectRoute(key, entry, now)
		}
	}
}

// keepsSelection reports whether selectRoute would keep key's selection after
// n's link cost moved, reading only n's route and the selected one, and
// smooths n's route as selectRoute would. Every other route's cost is where
// selection last found it or higher: a neighbor's cost falls only through its
// own packets, which run recomputeNeighbor for it, or in a run-loop pass, which
// reselects every key, and it rises to infinity on its own as a hold runs out.
func (rt *routeTable) keepsSelection(key routeKey, entry *keyEntry, n *neighborState, route *routeInfo, now time.Time) bool {
	selected := entry.selected
	if !entry.settled || selected.neighbor == nil || selected.neighbor == n || !now.Before(route.expiresAt) {
		return false
	}
	clock := rt.holdClock()
	incumbent := entry.routes[selected.neighbor]
	switch {
	case incumbent == nil, !now.Before(incumbent.expiresAt):
		return false
	case !incumbent.refreshAt.IsZero() && !now.Before(incumbent.refreshAt):
		// the refresh request is selectRoute's to queue
		return false
	case rt.weigh(incumbent, selected.neighbor, clock) != selected.cost:
		return false
	case !rt.feasible(key, incumbent.advertised(), selected.neighbor.peer.ID):
		return false
	}
	cost := rt.weigh(route, n, clock)
	switch {
	case cost == MetricInfinity:
		return true
	case cost < selected.cost:
		return false
	}
	route.smooth(cost, now, rt.tau)
	return true
}

// expireNeighbor discards a neighbor's routes and offers outright. It is for a
// peer that is gone, not for one that merely stopped answering: an unreachable
// neighbor keeps its routes, which an infinite link cost already makes
// unselectable, until their own expiry timers run out.
func (rt *routeTable) expireNeighbor(n *neighborState, now time.Time) {
	delete(rt.retracted, n)
	rt.dropOffersOf(n)
	for key, entry := range rt.entries {
		if _, ok := entry.routes[n]; ok {
			rt.dropRoute(n, key, entry, now)
		}
	}
}

func (rt *routeTable) dropRoute(n *neighborState, key routeKey, entry *keyEntry, now time.Time) {
	delete(entry.routes, n)
	rt.selectRoute(key, entry, now)
	if rt.entries[key] != nil {
		rt.loseToCandidates(key, entry, now)
	}
}

// retractNeighbor applies a wildcard retraction, RFC 8966 section 4.6.9 read
// with RFC 9079 section 5.2: every route from this neighbor,
// whatever its source prefix, goes to infinity through the ordinary
// acquisition path, so the prefixes are held rather than vanishing, and
// every offer it holds goes.
//
// The TLV is twelve bytes, so a neighbor can put a hundred in one packet, or
// alternate them with finite updates. In a packet of defaultPacketSize only the
// first walks the table, see retracted. One reassembled from fragments holds
// more updates, and each retraction behind more than maxKeysSinceRetraction of
// them walks it again.
func (rt *routeTable) retractNeighbor(n *neighborState, now time.Time) {
	since, swept := rt.retracted[n]
	rt.retracted[n] = since[:0]
	if swept {
		rt.swept += len(since)
		for _, key := range since {
			rt.offer(n, key, advertisement{metric: MetricInfinity}, 0, now)
			if entry := rt.entries[key]; entry != nil {
				rt.retract(n, key, entry, now)
			}
		}
		return
	}
	rt.swept += len(rt.entries) + len(rt.offers)
	rt.dropOffersOf(n)
	for key, entry := range rt.entries {
		rt.retract(n, key, entry, now)
	}
}

// retract takes n's route for key to infinity, and leaves one already there as
// it is. As in update, the hold starts at the retraction and runs for the
// interval of the update it replaces.
func (rt *routeTable) retract(n *neighborState, key routeKey, entry *keyEntry, now time.Time) {
	route := entry.routes[n]
	if route == nil || route.rxMetric == MetricInfinity {
		return
	}
	if route.hold > 0 {
		route.expiresAt = now.Add(route.hold)
	}
	route.rxMetric = MetricInfinity
	rt.selectRoute(key, entry, now)
}

// noteFinite is called wherever a neighbor advertises a finite metric for key,
// which its next wildcard retraction has to take back.
func (rt *routeTable) noteFinite(n *neighborState, key routeKey) {
	since, swept := rt.retracted[n]
	switch {
	case !swept:
	case len(since) < maxKeysSinceRetraction:
		rt.retracted[n] = append(since, key)
	default:
		delete(rt.retracted, n)
	}
}

func (rt *routeTable) sweepExpired(now time.Time) {
	// Cleared first and rebuilt by the walk: this is the one pass that reads
	// every route, so it is the one place the minimum can be made exact again
	// after the removals that left it early.
	rt.nextExpiryAt = time.Time{}
	for key, entry := range rt.entries {
		rt.selectRoute(key, entry, now)
	}
	for key := range rt.held {
		if end := rt.advertisedUntil[key]; now.Before(end) {
			rt.noteExpiry(end)
			continue
		}
		delete(rt.held, key)
		// a key with routes keeps the entry their selection wrote, until the
		// last of them goes, but unfeasible candidates kept to starve on do
		// not lengthen the hold
		if entry := rt.entries[key]; entry == nil || rt.onlyCandidates(key, entry) {
			rt.flush(key)
		}
	}
	for key, end := range rt.advertisedUntil {
		if !now.Before(end) {
			delete(rt.advertisedUntil, key)
		}
	}
	rt.dropOffers(func(_ *neighborState, offer *routeInfo) bool { return !now.Before(offer.expiresAt) })
	rt.sweepSources(now)
}

// noteExpiry folds one route's expiry into the table's minimum.
func (rt *routeTable) noteExpiry(at time.Time) {
	rt.nextExpiryAt = earlier(rt.nextExpiryAt, at)
}

func (rt *routeTable) nextExpiry() time.Time { return rt.nextExpiryAt }

// takeDirty returns the keys whose advertisement changed since the last call.
func (rt *routeTable) takeDirty() []routeKey {
	if len(rt.dirty) == 0 {
		return nil
	}
	keys := make([]routeKey, 0, len(rt.dirty))
	for key := range rt.dirty {
		keys = append(keys, key)
	}
	clear(rt.dirty)
	return keys
}

func (rt *routeTable) takeStarved() []starveRequest {
	requests := rt.starved
	rt.starved = nil
	return requests
}

func (rt *routeTable) takeRefresh() []refreshRequest {
	requests := rt.refresh
	rt.refresh = nil
	return requests
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// Babel sequence numbers wrap at 16 bits (RFC 8966 section 3.2.1).
func seqnoGT(a, b uint16) bool { return int16(a-b) > 0 }

func (rt *routeTable) overfull(key routeKey, now time.Time) {
	rt.refusedPrefixes++
	if refused, ok := rt.overfullWarning.due(now, refusalLogInterval); ok {
		rt.log.say(slog.LevelWarn, "babel route table is full, refusing new prefixes",
			"limit", maxRouteKeys, "refused", key.dest, "refused_since_last", refused)
	}
}

func (rt *routeTable) tooManyOrigins(key routeKey, routerID [8]byte, why string, limit int, now time.Time) {
	rt.refusedOrigins++
	if refused, ok := rt.originsWarning.due(now, refusalLogInterval); ok {
		rt.log.say(slog.LevelWarn, "babel is refusing a new origin: "+why,
			"limit", limit, "prefix", key.dest, "refused", fmt.Sprintf("%x", routerID), "refused_since_last", refused)
	}
}
