// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/trust"
)

type directOwners struct {
	local   identity.Identity
	index   *trust.Index
	overlay map[netip.Prefix]struct{}
	nodes   map[identity.Identity]struct{}
}

type directPath struct {
	peer string
	node identity.Identity
}

// Only the outage and its backoff survive a change of session.
type directHistory struct {
	last     time.Time
	duration time.Duration
	waiting  bool
}

func (h directHistory) keep(now time.Time) bool {
	return h.waiting || !h.last.IsZero() && now.Sub(h.last) < directReset
}

type echoWindow struct {
	marked bool
	next   int
	sent   [echoHistory]time.Duration
}

type directLink struct {
	directHistory
	echoWindow
	// Includes offers and retracted routes until flushed. Stale keys are pruned on admission.
	keys     map[routeKey]struct{}
	until    time.Time
	timedOut bool
	// forbidden lasts until this registration ends, and the next one at the path does not inherit it.
	forbidden bool
}

type HandoffStats struct {
	Holddowns               uint64
	Signaled, RoutesRefused map[string]uint64
}

func (h HandoffStats) snapshot() HandoffStats {
	h.Signaled = maps.Clone(h.Signaled)
	h.RoutesRefused = maps.Clone(h.RoutesRefused)
	return h
}

// AddDirectPeer applies the direct route policy from the session's first packet.
// The caller authenticates remote, verifies current authorization and supplies the signed allocations through SetDirectOwners.
// It assigns one stable peer.ID per path and must bound the total number of IDs for remote.Node() over each period of continuous signed membership, including serial changes.
// A caller unable to enforce this bound must first provide explicit retirement of permanently discarded paths.
//
// The caller serializes Unselect, MarkLinkUp and Ready per handle and calls MarkLinkUp even when the link is already up at registration.
// It discards outstanding evidence on Unselect, MarkLinkUp, replacement and close.
func (s *Speaker) AddDirectPeer(peer *netstack.Peer, remote identity.Identity) *PeerHandle {
	return s.addPeer(peer, remote, &directLink{keys: make(map[routeKey]struct{})})
}

// SetDirectOwners replaces the complete signed snapshot and withdraws routes and offers that lost their signed owner before returning.
// A nil index withdraws all membership and must never stand in for a reload in progress.
// Node membership does not authenticate a peer. The caller must retire revoked sessions before readmission.
// The caller holds the session set lock, calls this method, then publishes after the speaker lock is released.
// Never acquire republishMu under the speaker lock.
func (s *Speaker) SetDirectOwners(local identity.Identity, index *trust.Index) {
	owners := directOwners{local: local.Node(), index: index}
	if index != nil {
		owners.overlay = make(map[netip.Prefix]struct{}, len(index.Overlay()))
		for _, prefix := range index.Overlay() {
			owners.overlay[prefix] = struct{}{}
		}
		nodes := index.Nodes()
		owners.nodes = make(map[identity.Identity]struct{}, len(nodes))
		for _, node := range nodes {
			owners.nodes[node] = struct{}{}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owners = owners
	now, clock := s.clock.read()
	defer s.routes.at(clock)()
	for path, history := range s.detached {
		if _, listed := owners.nodes[path.node]; !listed || !history.keep(now) {
			delete(s.detached, path)
		}
	}
	for _, n := range s.neighbors {
		if n.direct == nil {
			continue
		}
		for key := range n.direct.keys {
			if owners.owns(n.identity, key.dest.Addr()) {
				continue
			}
			delete(n.direct.keys, key)
			switch {
			case s.routes.offers[key][n] != nil:
				s.routes.offer(n, key, advertisement{metric: MetricInfinity}, 0, now)
			case s.routes.route(n, key) != nil:
				s.routes.dropRoute(n, key, s.routes.entries[key], now)
			default:
				continue
			}
			s.events.Emit("handoff.unbound", n.peer.ID, slog.String("trigger", "allocation"), slog.String("route", describeRoute(key)))
		}
		for key := range n.advertised {
			if _, originated := s.originate[key]; originated && owners.exports(key) {
				continue
			}
			n.owed[key] = struct{}{}
		}
		for key := range s.originate {
			if _, sent := n.advertised[key]; sent {
				continue
			}
			if owners.exports(key) {
				n.owed[key] = struct{}{}
			}
		}
	}
	s.wake()
}

func (o *directOwners) owns(id identity.Identity, addr netip.Addr) bool {
	if o.index == nil {
		return false
	}
	owner, ok := o.index.Owner(addr)
	return ok && owner == id.Node()
}

func (o *directOwners) exports(key routeKey) bool {
	return !key.source.IsValid() && key.dest.IsSingleIP() && o.owns(o.local, key.dest.Addr())
}

func (o *directOwners) inside(prefix netip.Prefix) bool {
	// Bound the lookup by address width even for a large signed overlay.
	for bits := prefix.Bits(); bits >= 0; bits-- {
		if _, ok := o.overlay[netip.PrefixFrom(prefix.Addr(), bits).Masked()]; ok {
			return true
		}
	}
	return false
}

// RFC 8966 Appendix C permits discarding learned routes. Retractions always
// reach the acquisition path, including when there is no space for a new key.
func (s *Speaker) directRefusal(n *neighborState, key routeKey, metric uint16) string {
	switch {
	case key.source.IsValid():
		return "source_specific"
	case key.dest.Bits() == 0:
		return "default"
	case key.dest.IsSingleIP() && metric == 0 && s.owners.owns(n.identity, key.dest.Addr()):
		// A signed allocation is inside the overlay by construction.
	case !s.owners.inside(key.dest):
		if metric == 0 {
			return "exit"
		}
		return "outside"
	case !key.dest.IsSingleIP():
		return "covering"
	case metric != 0:
		return "third_party"
	default:
		return "unbound"
	}
	keys := n.direct.keys
	if _, known := keys[key]; !known && len(keys) == maxDirectRoutes {
		for k := range keys {
			if s.routes.route(n, k) == nil && s.routes.offers[k][n] == nil {
				delete(keys, k)
			}
		}
		if len(keys) == maxDirectRoutes {
			return "limit"
		}
	}
	keys[key] = struct{}{}
	return ""
}

func (s *Speaker) directLimit(peer string, now time.Time) {
	if s.directLimits == nil {
		s.directLimits = make(map[string]*spacedLog)
	}
	refusals := s.directLimits[peer]
	if refusals == nil {
		refusals = &spacedLog{}
		s.directLimits[peer] = refusals
	}
	if count, due := refusals.due(now, refusalLogInterval); due {
		s.events.Emit("handoff.route.limit", peer, slog.Int("limit", maxDirectRoutes), slog.Int("count", count))
	}
}

// HostRouteExcludingHandoff returns the exact ordinary host route the exchange
// can use without depending on a direct session, even while one is preferred.
func (s *Speaker) HostRouteExcludingHandoff(addr netip.Addr) (RouteStat, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dest := netip.PrefixFrom(addr, addr.BitLen())
	entry := s.routes.entries[routeKey{dest: dest}]
	if entry == nil || entry.selected.neighbor == nil {
		return RouteStat{}, false
	}
	sel := entry.selected
	return RouteStat{Destination: dest, Via: sel.neighbor.peer.ID, RouterID: sel.routerID, Seqno: sel.seqno, Metric: sel.cost}, true
}

func (s *Speaker) detachDirect(n *neighborState, now time.Time, clock time.Duration) {
	if n.alive && !n.isAlive(clock) {
		s.directTimeout(n, now)
	}
	path := directPath{n.peer.ID, n.identity.Node()}
	if _, listed := s.owners.nodes[path.node]; !listed || !n.direct.keep(now) {
		return
	}
	if s.detached == nil {
		s.detached = make(map[directPath]directHistory)
	}
	s.detached[path] = n.direct.directHistory
}

func (s *Speaker) attachDirect(n *neighborState, now time.Time) {
	path := directPath{n.peer.ID, n.identity.Node()}
	history := s.detached[path]
	delete(s.detached, path)
	if !history.keep(now) {
		return
	}
	n.direct.directHistory = history
	if until := history.last.Add(history.duration); now.Before(until) {
		n.direct.until = until
	}
}

// LinkLoss is the reason for Unselect, a confirmed local loss on the session's interface or a trust document or configuration that forbids the session.
type LinkLoss uint8

func (s *Speaker) holdDirect(n *neighborState, now time.Time) {
	d := n.direct
	if d.waiting {
		return
	}
	if d.last.IsZero() || now.Sub(d.last) >= directReset {
		d.duration = directHold
	} else {
		d.duration = min(2*d.duration, maxDirectHold)
	}
	d.last, d.until = now, now.Add(d.duration)
	s.handoff.Holddowns++
	s.events.Emit("handoff.holddown", n.peer.ID, slog.Duration("duration", d.duration))
}

// A packet can detect a missed Hello hold before the next timer pass.
func (s *Speaker) directTimeout(n *neighborState, now time.Time) {
	if d := n.direct; d != nil && !d.timedOut {
		d.timedOut = true
		s.holdDirect(n, now)
	}
}

func (h *PeerHandle) directLocked() *directLink {
	if h.speaker.neighbors[h.state.peer.ID] != h.state {
		return nil
	}
	return h.state.direct
}

// Unselect withdraws this end's direct routes immediately. Further notices
// before readiness invalidate any echo evidence but share the same hold.
// SessionForbidden is no loss of the link. The link's hold and evidence stay as they are, and this handle's routes stay out of use until it closes.
func (h *PeerHandle) Unselect(loss LinkLoss) {
	s, n := h.speaker, h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	d := h.directLocked()
	if d == nil {
		return
	}
	causes := [...]string{"link_down", "address_removed", "session_forbidden"}
	if int(loss) >= len(causes) {
		return
	}
	cause := causes[loss]
	s.handoff.Signaled[cause]++
	s.events.Emit("handoff.unselected", n.peer.ID, slog.String("cause", cause))
	now, clock := s.clock.read()
	defer s.routes.at(clock)()
	if loss == SessionForbidden {
		d.forbidden = true
	} else {
		s.holdDirect(n, now)
		d.waiting = true
		d.echoWindow = echoWindow{}
	}
	s.routes.recomputeNeighbor(n, now)
	s.wake()
}

// HoldsOwnedRoute reports whether the neighbor's session brought a finite, unexpired route to a host its node owns, or an offer of one.
// One that a hold or its cost keeps out of use counts, and a closed or replaced handle has none.
func (h *PeerHandle) HoldsOwnedRoute() bool { return h.DirectStat().Hosts > 0 }

// DirectStat counts the hosts of a direct neighbor and tells how the last loss of its link holds them back.
type DirectStat struct {
	// Hosts counts the hosts HoldsOwnedRoute looks for, and InUse those this node sends to over the link.
	Hosts, InUse int
	// Hold is the length the next loss doubles, and Left what remains of it.
	Hold, Left time.Duration
	// Waiting is whether the link has yet to prove itself since a signaled loss.
	Waiting bool
}

// DirectStat is empty for a closed or replaced handle.
func (h *PeerHandle) DirectStat() (stat DirectStat) {
	s, n := h.speaker, h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	d := h.directLocked()
	if d == nil {
		return stat
	}
	now := s.clock.now()
	stat.Waiting, stat.Left = d.waiting, max(0, d.until.Sub(now))
	if now.Sub(d.last) < directReset {
		stat.Hold = d.duration
	}
	for key := range d.keys {
		route := s.routes.route(n, key)
		if route == nil {
			route = s.routes.offers[key][n]
		}
		if route != nil && route.rxMetric != MetricInfinity && now.Before(route.expiresAt) {
			stat.Hosts++
		}
		if entry := s.routes.entries[key]; entry != nil && s.routes.forwarding(entry).neighbor == n {
			stat.InUse++
		}
	}
	return stat
}

// MarkLinkUp starts a fresh window of queued Hellos for this outage and has no effect outside a signaled wait.
func (h *PeerHandle) MarkLinkUp() {
	h.speaker.mu.Lock()
	defer h.speaker.mu.Unlock()
	if d := h.directLocked(); d != nil && d.waiting {
		d.echoWindow = echoWindow{marked: true}
	}
}

// Ready records an IKE answer only after MarkLinkUp. The hold must also have ended before selection may use this link.
// The caller must verify the answer belongs to this handle's session and to a request first sent successfully after its latest mark.
func (h *PeerHandle) Ready() {
	s := h.speaker
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := h.directLocked(); d != nil && d.waiting && d.marked {
		now, clock := s.clock.read()
		defer s.routes.at(clock)()
		s.directReady(h.state, "ike_answer", now)
		s.routes.recomputeNeighbor(h.state, now)
		s.wake()
	}
}

func (s *Speaker) directReady(n *neighborState, evidence string, now time.Time) {
	d := n.direct
	d.waiting = false
	d.echoWindow = echoWindow{}
	if !now.Before(d.until) {
		d.until = time.Time{}
	}
	s.events.Emit("handoff.ready", n.peer.ID, slog.String("evidence", evidence))
}

func (w *echoWindow) queued(at time.Duration) {
	w.sent[w.next] = at
	w.next = (w.next + 1) % echoHistory
}

// A stale echo is indistinguishable from a fresh one only if a fresh Hello carries the same wire timestamp.
func (w *echoWindow) echoed(stamp, recv uint32, clock time.Duration) bool {
	return w.marked && validTimestampGap(microDelta(recv, stamp)) && slices.ContainsFunc(w.sent[:], func(sent time.Duration) bool {
		return sent > 0 && microsAt(sent) == stamp && validTimestampGap(clock-sent)
	})
}

// directAsks accounts for the seqno requests that a node without a direct link would not make: those to a direct neighbor, and those for a loss of
// forwarding alone. No ordinary request looks at it, so those are the ones of a node without a direct link.
type directAsks struct {
	// asked and the origins of retries hold maxDirectOrigins at most
	asked   map[directAsked]map[[8]byte]askedSeqno
	retries map[routeKey]directRetries
	// lost counts the rows of retries by their link, maxDirectRoutes at most
	lost map[string]int
}

// directRetries is a host that no route carries packets to since a direct neighbor lost it, the one with peer ID link
type directRetries struct {
	link    string
	origins map[[8]byte]*starveRetry
}

type directAsked struct {
	key      routeKey
	neighbor *neighborState
}

func (a askedSeqno) over(now time.Time) bool { return !now.Before(a.at.Add(seqnoRequestSuppress)) }

// starvedDirectActions builds the first requests, as starvedActions does. It comes after the ordinary ones of the same moment, which serve these too.
func (s *Speaker) starvedDirectActions(now time.Time) []sendAction {
	requests := s.routes.starvedDirect
	s.routes.starvedDirect = nil
	if len(requests) != 0 {
		s.endDirectLosses(now)
	}
	var actions []sendAction
	for _, request := range requests {
		// The repeats go to everyone with a route, so a loss outlives the session of the neighbor to ask first.
		if !request.once && !s.carried(request.key) {
			s.rememberDirectLoss(request, now)
		}
		if n := request.neighbor; s.neighbors[n.peer.ID] == n {
			actions = s.askDirect(actions, n, request.key, request.routerID, request.seqno, now)
		}
	}
	return actions
}

// askDirect adds a request unless its neighbor was asked for as much less than seqnoRequestSuppress ago, on either account.
func (s *Speaker) askDirect(actions []sendAction, n *neighborState, key routeKey, routerID [8]byte, seqno uint16, now time.Time) []sendAction {
	origins := s.directAsks.asked[directAsked{key, n}]
	if len(origins) >= maxDirectOrigins {
		maps.DeleteFunc(origins, func(_ [8]byte, asked askedSeqno) bool { return asked.over(now) })
	}
	asked, known := origins[routerID]
	ordinary := s.askedSeqno[askedKey{sourceKey{route: key, routerID: routerID}, n}]
	if recentRequestCovers(asked.seqno, asked.at, seqno, now) || recentRequestCovers(ordinary.seqno, ordinary.at, seqno, now) ||
		!known && len(origins) >= maxDirectOrigins {
		return actions
	}
	if origins == nil {
		origins = make(map[[8]byte]askedSeqno)
		s.directAsks.asked[directAsked{key, n}] = origins
	}
	origins[routerID] = askedSeqno{at: now, seqno: seqno}
	action := seqnoRequest(n, key, routerID, seqno)
	action.priority = priorityDirect
	return append(actions, action)
}

func (s *Speaker) sweepDirectAsks(now time.Time) {
	for asked, origins := range s.directAsks.asked {
		maps.DeleteFunc(origins, func(_ [8]byte, asked askedSeqno) bool { return asked.over(now) })
		if len(origins) == 0 {
			delete(s.directAsks.asked, asked)
		}
	}
}

// rememberDirectLoss has the request for a loss of forwarding repeated as rememberStarved has one for a loss of the ordinary selection. A host counts for the
// neighbor that lost it first until its repeats end.
func (s *Speaker) rememberDirectLoss(request starveRequest, now time.Time) {
	host, known := s.directAsks.retries[request.key]
	if !known {
		host = directRetries{link: request.link.peer.ID, origins: make(map[[8]byte]*starveRetry)}
		if s.directAsks.lost[host.link] >= maxDirectRoutes {
			return
		}
		s.directAsks.retries[request.key] = host
		s.directAsks.lost[host.link]++
	}
	if host.origins[request.routerID] == nil && len(host.origins) >= maxDirectOrigins {
		return
	}
	retry := &starveRetry{seqno: request.seqno, nextAt: now.Add(seqnoRetryInitial)}
	host.origins[request.routerID] = retry
	s.nextStarveRetry = earlier(s.nextStarveRetry, retry.nextAt)
}

func (s *Speaker) forgetDirectLoss(key routeKey) {
	link := s.directAsks.retries[key].link
	delete(s.directAsks.retries, key)
	if s.directAsks.lost[link]--; s.directAsks.lost[link] == 0 {
		delete(s.directAsks.lost, link)
	}
}

// carried reports whether a route carries packets to key or this node owns it, which ends the repeats for a loss of it.
func (s *Speaker) carried(key routeKey) bool {
	entry := s.routes.entries[key]
	return entry != nil && s.routes.forwarding(entry).neighbor != nil || s.ownsLocked(key)
}

// endDirectLosses gives back the places of losses that are over, by carried or with the wait after the last repeat. It runs before a new loss is counted.
func (s *Speaker) endDirectLosses(now time.Time) {
	for key, host := range s.directAsks.retries {
		maps.DeleteFunc(host.origins, func(_ [8]byte, retry *starveRetry) bool {
			return retry.attempts >= seqnoRequestRetries && !now.Before(retry.nextAt)
		})
		if len(host.origins) == 0 || s.carried(key) {
			s.forgetDirectLoss(key)
		}
	}
}

// retryDirectLocked asks everyone with a route again, direct or not, until forwarding has one that is feasible. A pass calls it after retryStarvedLocked,
// which starts nextStarveRetry anew.
func (s *Speaker) retryDirectLocked(now time.Time) []sendAction {
	s.endDirectLosses(now)
	var actions []sendAction
	for key, host := range s.directAsks.retries {
		for routerID, retry := range host.origins {
			if !now.Before(retry.nextAt) {
				retry.attempts++
				retry.nextAt = now.Add(seqnoRetryInitial << (retry.attempts - 1))
				for _, n := range s.neighbors {
					if n.alive && s.routes.route(n, key) != nil {
						actions = s.askDirect(actions, n, key, routerID, retry.seqno, now)
					}
				}
			}
			s.nextStarveRetry = earlier(s.nextStarveRetry, retry.nextAt)
		}
	}
	return actions
}
