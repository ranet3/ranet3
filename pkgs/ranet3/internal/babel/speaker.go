// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

// Package babel implements RFC 8966 over ESP tunnels. It originates local
// prefixes, learns ordinary and source-specific routes, and re-advertises the
// routes it selects. Control packets bypass the TUN.
//
// Re-advertising learned routes makes this node transit, so loop freedom rests
// on the feasibility condition of RFC 8966 section 3.5.1 and the source table
// in source.go, not on the structural argument of Appendix E. The invariant
// that keeps it is that every finite update leaves through Speaker.advertiseTo,
// which records the feasibility distance before the packet is built.
//
// The deliberate departures from RFC 8966 and RFC 9616 are listed, with their
// reasons, on the protocol deviations page,
// pkgs/raweb3/pages/docs/design/protocol-deviations.md.
package babel

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

var multicastGroup = netip.MustParseAddr("ff02::1:6")

// pendingSeqno is one entry of the table of pending seqno requests, RFC 8966
// section 3.2.7, extended by RFC 9079 section 3.3 with the source prefix that
// sourceKey already carries.
type pendingSeqno struct {
	seqno  uint16
	sentAt time.Time
	// asker is the peer whose request created this entry, or empty for one
	// this node sent on its own behalf. It is the peer's name rather than its
	// state, so an entry left behind cannot pin a retired neighbor.
	asker string
	// ownSeqno and ownSentAt are the last request this node sent on its own
	// behalf, and the entry did not already cover, while the entry of a
	// forwarded one was kept. A covered one still goes out but is not
	// recorded. They are held beside the forward's fields, which that request
	// leaves as they are, so it still holds back a request it makes redundant.
	ownSeqno  uint16
	ownSentAt time.Time
}

// covers reports whether a request for seqno at now is redundant against the
// entry, RFC 8966 section 3.8.1.2: the request the entry records, or this
// node's own one held beside it, was sent inside seqnoRequestSuppress for a
// seqno no smaller.
func (p pendingSeqno) covers(seqno uint16, now time.Time) bool {
	return recentRequestCovers(p.seqno, p.sentAt, seqno, now) || recentRequestCovers(p.ownSeqno, p.ownSentAt, seqno, now)
}

func recentRequestCovers(sent uint16, sentAt time.Time, seqno uint16, now time.Time) bool {
	return now.Before(sentAt.Add(seqnoRequestSuppress)) && !seqnoGT(seqno, sent)
}

// askedKey indexes a seqno request this node sent on its own behalf.
type askedKey struct {
	source   sourceKey
	neighbor *neighborState
}

// askedSeqno is when this node last asked under an askedKey, and for which seqno
type askedSeqno struct {
	at    time.Time
	seqno uint16
}

// starveRetry is one prefix waiting for a seqno that has not arrived.
type starveRetry struct {
	key      routeKey
	routerID [8]byte
	seqno    uint16
	attempts int
	nextAt   time.Time
	// asker is the neighbor whose route starved, so the share it spent can be
	// given back. It is the peer's name rather than its state, so an entry
	// left behind cannot pin a retired neighbor.
	asker string
}

// Speaker.mu serializes all protocol state and forwarding-table changes.
// Places in a peer's order are taken under it, and their packets are sealed
// by Send after unlocking, so no seal runs under the lock every neighbor's
// receive path takes. The one Send under it is ReserveRawOrDrop's own, for a
// place whose sequence range the SA refused, which carries nothing to seal.
type Speaker struct {
	// the intervals, the cost and its extra as resolved, defaults filled in, which SetConfig replaces under s.mu
	// hello is also written under lostMu, which noteLost reads it under
	// the runtime and whether this node relays are read-only for the life of the speaker
	// except routerID, which SetOrigin sets once under s.mu before Run
	hello, update time.Duration
	cost          CostParams
	extra         ExtraCost
	organization  string
	routerID      [8]byte
	linkLocal     netip.Addr
	packetSize    int
	noTransit     bool
	events        *events.Bus
	probeAcked    func(peer *netstack.Peer, nonce uint16)

	mesh *netstack.Mesh

	// clock is the one the speaker's protocol timers and its run loop's wake are set from and checked against
	clock speakerClock

	mu        sync.Mutex
	neighbors map[string]*neighborState
	originate map[routeKey]struct{}
	// assigned is the host key of every address cap.table assigns this node,
	// each owned as an originated key is, and announced only if it is
	// originated too.
	assigned     map[routeKey]struct{}
	routes       *routeTable
	pendingSeqno map[sourceKey]pendingSeqno
	// pendingByAsker is how much of pendingSeqno each neighbor is holding, so
	// one of them cannot spend the whole table.
	pendingByAsker map[string]int
	// askedSeqno is the same suppression for requests this node originates,
	// but indexed by neighbor as well. RFC 8966 section 3.8.2.1 wants every
	// neighbor holding an unfeasible route asked, and pendingSeqno's index has
	// no neighbor in it, so it cannot tell "already asked this one" from
	// "already asked somebody".
	askedSeqno    map[askedKey]askedSeqno
	starveRetries map[sourceKey]*starveRetry
	// starveBy is how much of that each neighbor is holding.
	starveBy    map[string]int
	originSeqno uint16
	// seqnoLimit is the limit originSeqno never passes where persist is set, the one last saved or SetOrigin's for a new router id
	seqnoLimit uint16
	// persist saves the next limit, see saveLimitLocked
	persist func(Origin) error
	// saving is a save under way, limitUnsaved one that failed with none succeeding since, and nextSave when the next may start
	saving, limitUnsaved bool
	nextSave             time.Time
	// ran marks a speaker whose Run has started, see startRunLocked
	ran bool
	// raiseOwed is the raise not yet made, see raiseOwedLocked
	raiseOwed owedRaise
	// lastRequestRaise bounds request-driven raises across all neighbors and prefixes.
	lastRequestRaise time.Time
	updatePending    bool
	// routeLog, malformedLog and badUpdateLog space the selection-change line, the malformed packet warning and the bad Update warning
	// each is touched only under s.mu
	routeLog, malformedLog, badUpdateLog spacedLog
	// log takes every line said under s.mu or on a goroutine that sends or receives
	log *logQueue

	changed chan struct{}

	// observePass, which only tests set, is called under s.mu as each pass of
	// the run loop ends, with the clock reading the pass ran at
	observePass func(now time.Time)

	// lost holds the undos of packets a peer's sender queued and then could
	// not transmit. The sender reports them from its own goroutine, so they
	// are collected under a lock of their own and applied by the next pass
	// rather than taken straight into the protocol state. See noteLost.
	lostMu   sync.Mutex
	lost     []lostUndo
	lostWoke time.Time
	// nextHello and nextUpdate are the run loop's own timers, and sleepUntil
	// is the deadline it is currently waiting on. They are loop state kept on
	// the Speaker rather than in Run so the receive path can tell whether an
	// arriving packet moved a deadline earlier than the one already set. All
	// three are touched only under s.mu.
	nextHello  time.Time
	nextUpdate time.Time
	sleepUntil time.Time
	// nextRequestSweep is the earliest end, of a seqnoRequestSuppress window
	// in askedSeqno or of a seqnoForwardExpiry in pendingSeqno, that has
	// still to be cleaned up, kept the way the route table keeps its expiry
	// minimum. Without it the two tables are swept at the loop's next other
	// deadline, which can be a hello interval away, and their per-neighbor
	// budgets are held that long by entries that serve nothing. Only ever
	// moved earlier between sweeps. sweepRequestsLocked rebuilds it exactly.
	nextRequestSweep time.Time
	// lastSweep is when sweepExpiredLocked last caught every neighbor's missed Hellos up, see missWakesPerHello
	lastSweep time.Time
	// routeChanges counts the moves of a prefix off or onto a next hop, see Stats.RouteChanges
	routeChanges uint64
	owners       directOwners
	detached     map[directPath]directHistory
	handoff      HandoffStats
	directAsks   directAsks
	// A peer replacing its session keeps the same event interval.
	directLimits map[string]*spacedLog
	// passes counts what wakeForPacketLocked exists to keep down: one pass is
	// a reselection of the whole route table. Kept because the decision is
	// otherwise unobservable from outside (a test can watch the wake
	// channel, but nothing else can tell whether Run actually recorded the
	// deadline it slept on), and one increment per pass costs nothing.
	passes uint64
	// retryAt is when a pass that could not send everything it built tries
	// again. See noteSendRetryLocked.
	retryAt time.Time
	// nextStarveRetry is the earliest deadline in starveRetries and directAsks,
	// kept the way the route table keeps its own: deadlineLocked runs on the receive path, and
	// walking up to maxStarveRetries entries there would hand a neighbor that
	// walk per packet. Only ever moved earlier between passes, so it can be
	// early (one pass that finds nothing due) and never late.
	// retryStarvedLocked rebuilds it exactly.
	nextStarveRetry time.Time
}

// PeerHandle owns one exact registration. Closing a stale handle cannot
// disturb a new session that reused the same peer ID.
type PeerHandle struct {
	speaker *Speaker
	state   *neighborState
	once    sync.Once
}

func (h *PeerHandle) Close() {
	if h != nil {
		h.once.Do(func() { h.speaker.removePeer(h.state) })
	}
}

// SetHelloInterval gives the neighbor a Hello interval of its own, which its Hellos and their IHUs name and its schedule runs on, or the speaker's again for 0
// the other neighbors keep the speaker's, and a reload of cap.babel leaves this one's alone
// a change sends the neighbor a Hello and an IHU at once, RFC 8966 sections 3.4.1 and 3.4.2, and a longer interval keeps the shorter one's schedule while the neighbor may still hold this node by it, see neighborState.holdPeriod
// that Hello is sealed and sent on the caller's goroutine once the speaker's lock is released, so the caller must hold no lock the send path takes
// a handle whose registration was closed or replaced changes nothing
func (h *PeerHandle) SetHelloInterval(interval time.Duration) error {
	if interval != 0 && !validInterval(interval, maxInterval) {
		return fmt.Errorf("babel: a neighbor's hello interval must be a whole number of centiseconds between 10ms and %s, not %s", maxInterval, interval)
	}
	s := h.speaker
	s.mu.Lock()
	// read under the lock, so after any pass the change waited for, see announceLocked
	now := s.clock.now()
	send := func() {}
	if s.neighbors[h.state.peer.ID] == h.state {
		send = s.setHelloIntervalLocked(h.state, interval, now)
	}
	s.mu.Unlock()
	send()
	return nil
}

// setHelloIntervalLocked gives n the interval of SetHelloInterval at now and returns the send of the Hello announcing it, which runs after s.mu is released
func (s *Speaker) setHelloIntervalLocked(n *neighborState, interval time.Duration, now time.Time) func() {
	if n.sendHello == interval {
		return func() {}
	}
	n.sendHello = interval
	send := s.emitLocked([]sendAction{s.announceLocked(n, now)})
	s.wakeForPacketLocked()
	return send
}

// announceLocked builds the Hello that announces to n at now the interval its Hellos name from then on, whether its own or the speaker's changed
// a shorter interval is in force at once. A longer one is named from that Hello on, and while the neighbor may still hold this node by the last interval a Hello its session took named, for 3.5 times that interval after the change, the Hellos keep that interval's schedule
// that Hello may leave long after the pass that built it began, and the neighbor's hold starts when it does, so the hold is counted from the change. One that left before it is held no longer than that, and one still waiting leaves ahead of every Hello built from the change on, since a peer sends in the order places were taken
func (s *Speaker) announceLocked(n *neighborState, now time.Time) sendAction {
	if n.lastNamed != 0 && s.helloIntervalOf(n) > n.lastNamed {
		if n.holdPeriod == 0 {
			n.holdPeriod = n.lastNamed
		}
		n.holdUntil = now.Add(deadTimeout(n.lastNamed))
	}
	if period := n.schedulePeriod(); period != 0 {
		n.nextHello = s.phaseLocked(n, period, now)
	}
	return s.helloAction(n, now)
}

// helloIntervalOf is the interval of the Hellos and IHUs this node sends n
func (s *Speaker) helloIntervalOf(n *neighborState) time.Duration {
	if n.sendHello != 0 {
		return n.sendHello
	}
	return s.hello
}

// retryIntervalOf is the interval a quarter of which a send refused to n waits before it is tried again, see sendRetriesPerHello
// while n's Hellos keep the schedule of a shorter interval than the one they name it is that one, so the retries fit inside the hold the neighbor may still keep this node by
func (s *Speaker) retryIntervalOf(n *neighborState) time.Duration {
	interval := s.helloIntervalOf(n)
	if n.holdPeriod != 0 {
		interval = min(interval, n.holdPeriod)
	}
	return interval
}

// New builds the speaker from the two capabilities that configure it and the
// runtime the caller resolved.
func New(cfg Config, routes Routes, rt Runtime, mesh *netstack.Mesh) (*Speaker, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := routes.Validate(); err != nil {
		return nil, err
	}
	rt, err := rt.resolve()
	if err != nil {
		return nil, err
	}
	s := &Speaker{
		routerID: rt.RouterID, linkLocal: rt.LinkLocalAddr, packetSize: rt.PacketSize,
		noTransit: rt.NoTransit, events: rt.Events, probeAcked: rt.ProbeAcked,
		extra: cfg.Cost.Extra, organization: rt.Organization,
		mesh: mesh,

		directAsks:     directAsks{asked: make(map[directAsked]map[[8]byte]askedSeqno), retries: make(map[routeKey]directRetries), lost: make(map[string]int)},
		handoff:        HandoffStats{Signaled: make(map[string]uint64), RoutesRefused: make(map[string]uint64)},
		neighbors:      make(map[string]*neighborState),
		originate:      make(map[routeKey]struct{}),
		assigned:       make(map[routeKey]struct{}),
		pendingSeqno:   make(map[sourceKey]pendingSeqno),
		pendingByAsker: make(map[string]int),
		askedSeqno:     make(map[askedKey]askedSeqno),
		starveRetries:  make(map[sourceKey]*starveRetry),
		starveBy:       make(map[string]int),
		originSeqno:    1,
		changed:        make(chan struct{}, 1),
	}
	s.routes = newRouteTable(s.installRoute)
	s.log = s.routes.log
	s.routes.forget, s.routes.answers = s.unrouteLocked, s.answersRequestLocked
	s.applyEffective(cfg.Effective())
	s.SetOriginated(routes.Originated())
	return s, nil
}

// applyEffective installs the intervals and the cost and what selection derives from them
func (s *Speaker) applyEffective(effective Effective) {
	s.lostMu.Lock()
	s.hello = effective.Hello
	s.lostMu.Unlock()
	s.update, s.cost = effective.Update, effective.Cost
	s.routes.cost, s.routes.margin = s.cost, effective.Margin
	// RFC 8966 Appendix A.3 recommends a hysteresis time constant of a small
	// multiple of the Hello interval. One link's base cost is the scale at
	// which a metric change is worth a triggered update rather than a wait for
	// the next periodic dump.
	s.routes.tau, s.routes.trigger = hysteresisHellos*s.hello, s.cost.RxCost
	// A neighbor resets a route's expiry timer to "a small multiple of the
	// interval value included in the update" (RFC 8966 section 3.5.3), counted
	// from its arrival. This covers a neighbor that takes the multiple Appendix
	// B suggests, "Route Expiry time:  3.5 times the advertised update
	// interval", as this node's own receive does, for an update carrying
	// s.update. One Hello interval more covers that update's transit.
	s.routes.updateExpiry = deadTimeout(s.update) + s.hello
}

// SetConfig applies a reloaded cap.babel, which config.Load has validated
// a config the speaker already runs changes nothing and sends nothing
// otherwise every neighbor is sent a Hello with its IHU and the whole table at once
// so a longer Hello or IHU interval is announced before it is in force, RFC 8966 sections 3.4.1 and 3.4.2, and a neighbor that may still hold this node by the shorter one is sent Hellos on it until that hold ends, see announceLocked
// and a longer update interval reaches a neighbor before the route expiry it last derived runs out, Appendix B
// the sequence number and every neighbor's Hello history are kept, and selection reruns on the new cost and margin, sections 3.4.3 and 3.6
func (s *Speaker) SetConfig(cfg Config) {
	s.mu.Lock()
	// read under the lock, so after any pass the change waited for, see announceLocked
	now, clock := s.clock.read()
	send := s.setConfigLocked(cfg, now, clock)
	s.mu.Unlock()
	send()
}

// setConfigLocked is SetConfig at now, taken from the hold-clock reading clock, and returns the send of what the change announces, which runs after s.mu is released
func (s *Speaker) setConfigLocked(cfg Config, now time.Time, clock time.Duration) func() {
	effective := cfg.Effective()
	if effective == (Effective{Hello: s.hello, Update: s.update, Cost: s.cost, Margin: s.routes.margin}) && cfg.Cost.Extra.Equal(s.extra) {
		return func() {}
	}
	defer s.routes.at(clock)()
	s.applyEffective(effective)
	s.extra = cfg.Cost.Extra
	// A pace set under the old intervals ends no later than the new pace from
	// now, so a shorter Hello interval bounds the next triggered update at once.
	pace := now.Add(s.triggerPace())
	for _, n := range s.neighbors {
		s.chargeLocked(n)
		if n.nextTriggered.After(pace) {
			n.nextTriggered = pace
		}
	}
	s.sweepExpiredLocked(now)
	actions := make([]sendAction, 0, 2*len(s.neighbors))
	for _, n := range s.neighbors {
		actions = append(actions, s.announceLocked(n, now))
	}
	actions = append(actions, s.updateActions(now)...)
	s.updatePending = false
	s.nextHello, s.nextUpdate = now.Add(sendPeriod(s.hello)), now.Add(sendPeriod(s.update))
	send := s.emitLocked(actions)
	s.wakeForPacketLocked()
	s.events.Emit("babel.config.applied", "",
		slog.Duration("hello", s.hello), slog.Duration("update", s.update),
		slog.String("quality", s.cost.Quality.String()), slog.Int("rx", int(s.cost.RxCost)),
		slog.Int("rtt_weight", int(s.cost.RTT.Weight)),
		slog.Duration("rtt_min", s.cost.RTT.Min.Duration()), slog.Duration("rtt_max", s.cost.RTT.Max.Duration()),
		slog.Int("margin", int(s.routes.margin)))
	return send
}

// AddPeer registers the session peer as a neighbor, remote being the identity its IKE_AUTH proved, which selects its cap.babel cost.extra
func (s *Speaker) AddPeer(peer *netstack.Peer, remote identity.Identity) *PeerHandle {
	return s.addPeer(peer, remote, nil, 0)
}

// addPeer takes hello for a direct neighbor alone
func (s *Speaker) addPeer(peer *netstack.Peer, remote identity.Identity, direct *directLink, hello time.Duration) *PeerHandle {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := &neighborState{peer: peer, identity: remote, direct: direct,
		advertised: make(map[routeKey]struct{}), owed: make(map[routeKey]struct{})}
	if old := s.neighbors[peer.ID]; old != nil || direct != nil {
		now, clock := s.clock.read()
		if old != nil {
			s.detachPeerLocked(old, now, clock)
		}
		if direct != nil {
			s.attachDirect(n, now)
			if n.sendHello = hello; hello != 0 {
				n.nextHello = s.phaseLocked(n, hello, now)
			}
		}
	}
	s.chargeLocked(n)
	s.neighbors[peer.ID] = n
	// the newcomer alone lacks the table, and it goes as a triggered update to it alone
	if direct == nil {
		for _, key := range s.advertisableKeys() {
			n.owed[key] = struct{}{}
		}
	} else {
		for key := range s.originate {
			if s.owners.exports(key) {
				n.owed[key] = struct{}{}
			}
		}
	}
	s.wake()
	return &PeerHandle{speaker: s, state: n}
}

func (s *Speaker) chargeLocked(n *neighborState) {
	extra := s.extra.For(s.organization, n.identity)
	if extra == n.extra {
		return
	}
	s.events.Emit("babel.neighbor.extra", n.peer.ID, slog.Int("from", int(n.extra)), slog.Int("extra", int(extra)))
	n.extra = extra
}

func (s *Speaker) removePeer(n *neighborState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.neighbors[n.peer.ID] != n {
		return
	}
	delete(s.neighbors, n.peer.ID)
	// Dropping this neighbor's suppression entries with it keeps a retired
	// neighborState from being pinned until the next sweep, and lets the next
	// session for the same peer ask immediately rather than inheriting a
	// window it never opened.
	for index := range s.askedSeqno {
		if index.neighbor == n {
			delete(s.askedSeqno, index)
		}
	}
	maps.DeleteFunc(s.directAsks.asked, func(asked directAsked, _ map[[8]byte]askedSeqno) bool { return asked.neighbor == n })
	now, clock := s.clock.read()
	s.detachPeerLocked(n, now, clock)
	s.wake()
}

func (s *Speaker) detachPeerLocked(n *neighborState, now time.Time, clock time.Duration) {
	if n.direct != nil {
		s.detachDirect(n, now, clock)
	}
	if n.alive {
		s.neighborDownLocked(n)
	}
	defer s.routes.at(clock)()
	s.routes.expireNeighbor(n, now)
}

// Receive consumes every packet whose fixed IPv6 header is followed directly by a UDP header to the Babel port or by a Fragment header, sent from a link-local address to the group or to this speaker, RFC 8966 section 4
// it does so whichever session the packet came through and whether or not it parses, see receiveFragment for a fragment
// only the neighbor registered for peer, the exact session, reads a packet, and only one that parses
// every other packet, one whose fixed header is followed by another extension header among them, is returned to the caller for normal IP delivery
func (s *Speaker) Receive(peer *netstack.Peer, raw []byte) bool {
	babel, fragment := isBabelPacket(raw)
	if !babel {
		return fragment && s.receiveFragment(peer, raw)
	}
	src, dst := addresses(raw)
	if !forSpeaker(src, dst, s.linkLocal) {
		return false
	}
	now, clock := s.clock.read()
	payload, err := parsePacket(raw)
	if err != nil {
		s.mu.Lock()
		s.malformedLocked(src, err, now)
		s.mu.Unlock()
		return true
	}
	s.receive(peer, src, payload, now, clock)
	return true
}

// malformedLocked warns of a packet from src the speaker consumed and could not parse, at most once per refusalLogInterval
func (s *Speaker) malformedLocked(src netip.Addr, err error, now time.Time) {
	if refused, ok := s.malformedLog.due(now, refusalLogInterval); ok {
		s.log.say(slog.LevelWarn, "babel dropped a malformed packet", "from", src, "err", err, "refused_since_last", refused)
	}
}

// receive hands the payload of one Babel packet from src, read off the network stack at now, to the neighbor registered for peer
// now and clock, the hold-clock reading now was taken from, are read before s.mu, since RFC 9616 section 3.2 takes the receive timestamp "just after the packet is received from the network stack"
// clock is also the present of every route cost the packet weighs, so the packet reads the boot clock once, see routeTable.at
func (s *Speaker) receive(peer *netstack.Peer, src netip.Addr, payload []byte, now time.Time, clock time.Duration) {
	s.mu.Lock()
	n := s.neighbors[peer.ID]
	if n == nil || n.peer != peer {
		s.mu.Unlock()
		return // never deliver a retired session's control traffic to TUN
	}
	restore := s.routes.at(clock)
	actions, acked := s.handlePacketLocked(n, src, payload, now, microsAt(clock))
	send := s.emitLocked(actions)
	s.wakeForPacketLocked()
	restore()
	s.mu.Unlock()
	send()
	for _, nonce := range acked {
		s.probeAcked(peer, nonce)
	}
}

// Probe sends a padded Ack Request through the registered session. Completion
// reports transport acceptance or failure, possibly before Probe returns.
// The path search starts its loss deadline only after acceptance.
func (s *Speaker) Probe(peer *netstack.Peer, size int, nonce uint16, complete func(error)) error {
	if size < smallestProbe || size > largestProbe {
		return fmt.Errorf("babel: a probe of %d bytes is outside %d to %d", size, smallestProbe, largestProbe)
	}
	s.mu.Lock()
	n := s.neighbors[peer.ID]
	if n == nil || n.peer != peer {
		s.mu.Unlock()
		return fmt.Errorf("babel: peer %s is not a session this speaker holds", peer.ID)
	}
	place := s.reserveTo(n, n.destination(), probeTLVs(nonce, size))
	s.mu.Unlock()
	if place == nil {
		return fmt.Errorf("babel: peer %s refused a probe", peer.ID)
	}
	place.MarkProbe()
	place.OnResult(complete)
	return place.Send()
}

// adoptOwnLocked takes over a key this node now owns, a prefix it
// announces or an address cap.table assigns it. What it had learned for the
// key leaves the route table for the key's offers. A learned route left
// selected keeps advertiseTo's split horizon comparing its next hop against
// nil, so it never fires and the node advertises the prefix at metric 0 back
// to the neighbor it is still forwarding to, which is a loop until the entry
// expires. An entry left in the route table would also write its next
// selection over the forwarding entry, and its flush would remove it.
//
// The forwarding entry is this node's whether or not anything was learned, and
// receive keeps every later update for the key among its offers, so no
// learned route replaces it. With no entry at all, a packet for an address in
// the prefix falls through to a covering route, and on a node holding one that
// is straight back out to a neighbor which learned this prefix from here at
// metric 0 and returns it.
//
// an assigned address or an unsourced local host route covers every source
// a sourced host origination covers only its own source
// each learned route it moves off its next hop counts as a route change, as giving the key back counts the one it selects again, see Stats.RouteChanges
func (s *Speaker) adoptOwnLocked(key routeKey, now time.Time) {
	if s.routes.setAside(key, now) {
		s.routeChanges++
	}
	if key.dest.IsSingleIP() && s.ownsHostLocked(key.dest) {
		for learned, entry := range s.routes.entries {
			if learned.dest == key.dest {
				if selected := entry.selected; selected.neighbor != nil {
					s.routes.releaseReservation(sourceKey{route: learned, routerID: selected.routerID})
				}
				if s.routes.forwarding(entry).neighbor != nil {
					s.routeChanges++
				}
				// what the table keeps of a direct route beside its entry
				s.routes.forgetDirect(entry)
				delete(s.routes.directOnly, learned)
				delete(s.routes.entries, learned)
				s.mesh.Routes.Remove(learned.source, learned.dest)
			}
		}
	}
	s.mesh.Routes.Set(key.source, key.dest, s.ownEntryLocked(key))
}

// releaseOwnLocked gives a key back once this node owns it in neither way, so
// a route to it can be learned from a neighbor again rather than staying
// behind the entry adoptOwnLocked installed, and reports whether the key is
// held. A key given back takes its offers as its routes, selected at once.
// With none selected it loses its last route, and is held until the latest
// time any finite update this node built for it would expire at a neighbor,
// however long ago it stopped being announced. A key this node still owns the
// other way keeps an entry of this node's, the one ownEntryLocked names for it
// now.
// An unsourced local host route retains catch-all protection when released.
func (s *Speaker) releaseOwnLocked(key routeKey, now time.Time) bool {
	if !s.ownsLocked(key) {
		if key.dest.IsSingleIP() && s.ownsHostLocked(key.dest) {
			delete(s.routes.offers, key)
		}
		return !s.routes.restore(key, now) && s.routes.lose(key, now)
	}
	s.mesh.Routes.Set(key.source, key.dest, s.ownEntryLocked(key))
	return false
}

// unrouteLocked writes the forwarding entry of a key the route table has no
// route for, unreachable while it is held and none otherwise. A key this node
// owns keeps the entry its owner wrote, which the end of a hold leaves alone.
func (s *Speaker) unrouteLocked(key routeKey, held bool) {
	if s.ownsLocked(key) {
		return
	}
	if held {
		s.mesh.Routes.Set(key.source, key.dest, netstack.Unreachable)
		return
	}
	s.mesh.Routes.Remove(key.source, key.dest)
}

// ownEntryLocked is the forwarding entry of a key this node owns:
// Local for one it originates, whether cap.table assigns it too or not, and
// Assigned for an address cap.table assigns and nothing originates.
func (s *Speaker) ownEntryLocked(key routeKey) *netstack.Peer {
	if _, originated := s.originate[key]; originated {
		return netstack.Local
	}
	return netstack.Assigned
}

// ownsLocked reports a key this node owns, one it originates or the host key
// of an address cap.table assigns it.
func (s *Speaker) ownsLocked(key routeKey) bool {
	_, originated := s.originate[key]
	_, assigned := s.assigned[key]
	return originated || assigned
}

// ownsHostLocked reports whether a host prefix belongs to this node for every source
func (s *Speaker) ownsHostLocked(dest netip.Prefix) bool {
	if _, assigned := s.assigned[routeKey{dest: dest}]; assigned {
		return true
	}
	_, originated := s.originate[routeKey{dest: dest}]
	return originated
}

// SetOriginated replaces the whole originated set, as a
// configuration reload needs: a prefix that is no longer configured has to be
// retracted rather than announced forever, and adding one at a time cannot
// express a removal. Each element is a destination and an optional source
// prefix.
func (s *Speaker) SetOriginated(routes []OriginatedRoute) {
	wanted := make(map[routeKey]struct{}, len(routes))
	for _, route := range routes {
		key, ok := originatedKey(route.Destination, route.Source)
		if !ok {
			continue
		}
		wanted[key] = struct{}{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.originate
	s.originate = wanted
	maps.DeleteFunc(s.raiseOwed.asked, func(key routeKey, _ struct{}) bool {
		_, kept := wanted[key]
		return !kept
	})
	now, clock := s.clock.read()
	defer s.routes.at(clock)()
	s.replaceOwnLocked("originated", previous, wanted, now)
}

// SetAssigned replaces the addresses cap.table assigns this node. Each is this
// node's own at its host route, and announced only if it is originated too. A
// route request for one that is not is answered as RFC 8966 section 3.8.1.1
// has a node answer one for a prefix it has no selected route to: "if such a
// route does not exist, it MUST send a retraction for that prefix".
func (s *Speaker) SetAssigned(addresses []netip.Addr) {
	wanted := make(map[routeKey]struct{}, len(addresses))
	for _, address := range addresses {
		wanted[routeKey{dest: netip.PrefixFrom(address, address.BitLen())}] = struct{}{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.assigned
	s.assigned = wanted
	now, clock := s.clock.read()
	defer s.routes.at(clock)()
	s.replaceOwnLocked("assigned", previous, wanted, now)
}

// replaceOwnLocked carries out the change of one set of this node's own keys,
// the one named set, from previous to wanted, which its caller has just made
// the set. Each key that leaves it is released, and a neighbor told of one
// hears the retraction the next advertisement carries, since advertiseTo
// reports an unknown route as infinity. Each key of wanted is adopted. The
// change is recorded once, and the same set again changes nothing.
func (s *Speaker) replaceOwnLocked(set string, previous, wanted map[routeKey]struct{}, now time.Time) {
	if maps.Equal(previous, wanted) {
		return
	}
	var added, removed, held []routeKey
	for key := range previous {
		if _, kept := wanted[key]; !kept {
			removed = append(removed, key)
			if s.releaseOwnLocked(key, now) {
				held = append(held, key)
			}
		}
	}
	for key := range wanted {
		if _, known := previous[key]; !known {
			added = append(added, key)
		}
		s.adoptOwnLocked(key, now)
	}
	s.noteOwnLocked(set, added, removed, held)
	s.updatePending = true
	s.wake()
}

// noteOwnLocked records a change to the keys this node originates or to the
// addresses cap.table assigns it, each set of keys in route order
func (s *Speaker) noteOwnLocked(set string, added, removed, held []routeKey) {
	attrs := []slog.Attr{slog.String("set", set)}
	for _, named := range []struct {
		name string
		keys []routeKey
	}{{"added", added}, {"removed", removed}, {"held", held}} {
		if len(named.keys) == 0 {
			continue
		}
		slices.SortFunc(named.keys, func(a, b routeKey) int { return compareKey(a.dest, a.source, b.dest, b.source) })
		described := make([]string, len(named.keys))
		for i, key := range named.keys {
			described[i] = describeRoute(key)
		}
		attrs = append(attrs, slog.String(named.name, strings.Join(described, ", ")))
	}
	s.events.Emit("babel.own.changed", "", attrs...)
}

// OriginatedRoute is one configured announcement, an ordinary prefix when
// Source is zero.
type OriginatedRoute struct {
	Destination netip.Prefix
	Source      netip.Prefix
}

// originatedKey is the forwarding key one configured announcement takes.
func originatedKey(dest, source netip.Prefix) (routeKey, bool) {
	if !dest.IsValid() {
		return routeKey{}, false
	}
	key := routeKey{dest: dest.Masked()}
	if source.IsValid() && source.Bits() > 0 {
		if source.Addr().Is4() != dest.Addr().Is4() {
			// The Source Prefix sub-TLV is read under the destination's address
			// encoding, so the pair cannot even be expressed on the wire.
			slog.Warn("babel ignoring source-specific origination across address families",
				"route", dest, "from", source)
			return routeKey{}, false
		}
		key.source = source.Masked()
	}
	return key, true
}

// Passes is how many times the run loop has reselected the whole route table.
// Only tests read it, babel's and internal/client's reload tests.
func (s *Speaker) Passes() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.passes
}

func (s *Speaker) wake() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// wakeForPacketLocked wakes the run loop for a packet that left it something
// to do, and leaves it asleep for one that did not.
//
// A pass reselects the whole route table under the lock every neighbor's
// receive path takes, so a wake for every arriving packet would let one
// neighbor charge this node a pass per Hello. A packet that left no work
// pending and moved no deadline earlier leaves the loop asleep.
//
// An arriving packet is not free: a packet with a Hello or an IHU this node
// accepts recomputes its neighbor's routes, once for the packet and under the
// same lock, as RFC 8966 sections 3.4.1 and 3.4.2 have a node recompute the
// link's cost and run route selection after receiving one. maxRouteKeys has no
// per-neighbor share, so one neighbor can fill the table and then charge that.
func (s *Speaker) wakeForPacketLocked() {
	if s.pendingWorkLocked() || s.sleepUntil.IsZero() || s.deadlineLocked().Before(s.sleepUntil) {
		s.wake()
	}
}

// pendingWorkLocked reports whether untried update work or queued requests
// need a run-loop pass. A refresh is queued only once its time has passed, and
// the deadline Run sleeps to folds only a refresh time still ahead, so no timer
// wakes Run for a refresh queued outside it.
func (s *Speaker) pendingWorkLocked() bool {
	return s.updatePending || len(s.routes.dirty) != 0 || len(s.routes.starved)+len(s.routes.starvedDirect) != 0 || len(s.routes.refresh) != 0
}

// noteSendRetryLocked schedules the retry for a pass that built something it
// could not send, interval being the shortest retryIntervalOf of a neighbor it
// could not send to. The rollback has put the work back, and nothing else will
// pick it up: a Hello is retried by `!n.sentHello` and a triggered update by
// the neighbor's own `owed`, both on the next pass, whenever that is. The
// retry interval's reason is given at sendRetriesPerHello.
func (s *Speaker) noteSendRetryLocked(now time.Time, interval time.Duration) {
	s.retryAt = earlier(s.retryAt, now.Add(interval/sendRetriesPerHello))
}

// sendRetryInterval is how long a pass waits before trying again what it could
// not send to a neighbor on the speaker's Hello interval. hello is written under both s.mu and lostMu, so the sender
// goroutine may ask too, holding lostMu.
func (s *Speaker) sendRetryInterval() time.Duration {
	return s.hello / sendRetriesPerHello
}

// deadlineLocked is when the run loop next has to do something on its own,
// with nothing arriving. Run sets the timer from it and records it as
// sleepUntil, and the receive path recomputes it to decide whether a packet
// brought that moment forward.
func (s *Speaker) deadlineLocked() time.Time {
	deadline := earlier(earlier(s.nextHello, s.nextUpdate), s.routes.nextExpiry())
	if s.saveAwaitedLocked() {
		deadline = earlier(deadline, s.nextSave)
	}
	deadline = earlier(earlier(deadline, s.nextStarveRetry), s.retryAt)
	deadline = earlier(deadline, s.nextRequestSweep)
	missFloor := s.lastSweep.Add(max(s.hello/missWakesPerHello, minMissWait))
	for _, n := range s.neighbors {
		if n.direct != nil {
			deadline = earlier(deadline, n.direct.until)
		}
		if n.schedulePeriod() != 0 {
			deadline = earlier(deadline, n.nextHello)
		}
		if n.alive {
			deadline = earlier(deadline, n.helloExpiry())
			// RFC 8966 section 3.4.1 has a missed Hello recompute the cost and
			// run selection. With every Hello in the history missed, ETX costs
			// the link infinity and quality none reads no history, and one more
			// changes neither, so none is waited for. Short of that a miss
			// wakes a pass no sooner than missFloor, and the pass counts every
			// one due by then. A neighbor held up by its Unicast Hellos could
			// otherwise have every route weighed again each time the interval
			// its Multicast Hellos name passes, 10 ms at the shortest, for as
			// long as one of them arrives now and then.
			if !n.nextHelloDue.IsZero() && n.multicastHistory.bits != 0 {
				due := n.nextHelloDue
				if due.Before(missFloor) {
					due = missFloor
				}
				deadline = earlier(deadline, due)
			}
		}
		if n.haveReportedCost {
			deadline = earlier(deadline, n.ihuExpiry)
		}
		if len(n.owed) != 0 {
			deadline = earlier(deadline, n.nextTriggered)
		}
		// Carried separately from ihuExpiry, because the two only move
		// together while RTT samples keep arriving. A neighbor that stops
		// sending Timestamp sub-TLVs, or whose clock steps so
		// validTimestampGap refuses every sample, keeps refreshing ihuExpiry
		// and leaves this one where it was. Without a term of its own the
		// sweep that drops the stale measurement waits for whatever pass comes
		// next, and the advertised rxcost keeps moving to a measurement that
		// has already expired.
		if n.haveRTT {
			deadline = earlier(deadline, n.rttExpiry)
		}
	}
	return deadline
}

// sendPeriod is how long after a Hello or a periodic update the next one goes: the interval the last one named, less the sendAheadShare of it that is the margin
func sendPeriod(interval time.Duration) time.Duration { return interval - interval/sendAheadShare }

// tickAfter is the first time after now of the schedule that passes through next and steps by the sendPeriod of period
// a schedule kept this way stays on its phase whenever its passes run, so neighbors put on one phase stay on it
func tickAfter(next time.Time, period time.Duration, now time.Time) time.Time {
	if next.After(now) {
		return next
	}
	step := sendPeriod(period)
	return next.Add((now.Sub(next)/step + 1) * step)
}

// phaseLocked is when n, put on a schedule of period at now, is next sent a scheduled Hello, which is when the other neighbors on that period are, so one pass serves them all, or a period from now where there are none
// joining them sends early, as RFC 8966 section 3.4.1 allows, since each of them is due within a period from now
func (s *Speaker) phaseLocked(n *neighborState, period time.Duration, now time.Time) time.Time {
	next := now.Add(sendPeriod(period))
	for _, other := range s.neighbors {
		if other == n || other.schedulePeriod() != period {
			continue
		}
		if at := tickAfter(other.nextHello, period, now); at.Before(next) {
			next = at
		}
	}
	return next
}

// Run owns the timers and waits for all of its work before returning.
// Remote Hello, IHU and Update deadlines are independent of our send intervals.
func (s *Speaker) Run(ctx context.Context) error {
	defer s.log.flush(logFlushWait)
	timer := time.NewTimer(0)
	defer timer.Stop()
	s.mu.Lock()
	s.startRunLocked()
	s.startTimersLocked()
	s.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now, clock := s.clock.read()
		s.mu.Lock()
		restore := s.routes.at(clock)
		// Cleared before the pass and set again by emitLocked if this pass
		// also fails to send what it builds, so it always names the most
		// recent attempt rather than an old one.
		s.retryAt = time.Time{}
		s.passes++
		s.applyLostLocked()
		s.sweepExpiredLocked(now)
		if s.saveAwaitedLocked() {
			s.saveLimitLocked(now)
		}
		actions := s.scheduledHellosLocked(now)
		if !now.Before(s.nextUpdate) || s.updatePending {
			actions = append(actions, s.updateActions(now)...)
			s.updatePending = false
			if !now.Before(s.nextUpdate) {
				s.nextUpdate = now.Add(sendPeriod(s.update))
			}
		} else {
			actions = append(actions, s.triggeredActions(now)...)
		}
		actions = append(actions, s.starvedActions(now)...)
		actions = append(actions, s.refreshActions()...)
		actions = append(actions, s.retryStarvedLocked(now)...)
		actions = append(actions, s.starvedDirectActions(now)...)
		actions = append(actions, s.retryDirectLocked(now)...)
		// Emitted before the deadline is computed: emitLocked is where a
		// refused packet is learned about, and the retry it schedules for that is
		// a term of the deadline. Recorded as sleepUntil before the lock goes,
		// so a packet arriving between here and the select compares against
		// the deadline this pass settled on.
		send := s.emitLocked(actions)
		deadline := s.deadlineLocked()
		s.sleepUntil = deadline
		if s.observePass != nil {
			s.observePass(now)
		}
		restore()
		s.mu.Unlock()
		send()
		timer.Reset(max(0, deadline.Sub(s.clock.now())))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.changed:
		case <-timer.C:
		}
	}
}

// scheduledHellosLocked builds the Hellos a pass at now owes: one to each neighbor whose interval is due, and one to each not yet sent one
// a neighbor with a schedule of its own, see neighborState.schedulePeriod, is due on its own timer, every other on the speaker's
func (s *Speaker) scheduledHellosLocked(now time.Time) []sendAction {
	// RFC 8966 section 3.1's jitter and spacing are left out, for the
	// reason the protocol deviations page gives under Sending and link cost
	helloDue := !now.Before(s.nextHello)
	if helloDue {
		s.nextHello = now.Add(sendPeriod(s.hello))
	}
	var actions []sendAction
	for _, n := range s.neighbors {
		due := helloDue
		if period := n.schedulePeriod(); period != 0 {
			if due = !now.Before(n.nextHello); due {
				n.nextHello = tickAfter(n.nextHello, period, now)
			}
		}
		if due || !n.sentHello {
			actions = append(actions, s.helloAction(n, now))
		}
	}
	return actions
}

// installRoute publishes one selection to the forwarding table, previous
// being the next hop it replaces, nil for none, and counts it in
// routeChanges. Called only with s.mu held, after route selection, so the log
// line and the forwarding entry see the same immutable selection.
func (s *Speaker) installRoute(key routeKey, sel routeSelection, previous *neighborState) {
	s.routeChanges++
	desc := describeRoute(key)
	peer := ""
	if sel.neighbor != nil {
		peer = sel.neighbor.peer.ID
		s.mesh.Routes.Set(key.source, key.dest, sel.neighbor.peer)
		s.log.say(slog.LevelDebug, "babel route installed", "route", desc, "peer", peer, "metric", sel.cost)
		attrs := append(make([]slog.Attr, 0, 3), slog.String("route", desc), slog.Int("metric", int(sel.cost)))
		if previous != nil {
			attrs = append(attrs, slog.String("from", previous.peer.ID))
		}
		s.events.Emit("babel.route.selected", peer, attrs...)
	} else {
		// Held as unreachable rather than removed. The entry still exists,
		// RFC 8966 section 3.5.4, and until it is flushed a packet for this
		// prefix must not follow a shorter one instead.
		s.mesh.Routes.Set(key.source, key.dest, netstack.Unreachable)
		s.log.say(slog.LevelDebug, "babel route retracted", "route", desc)
		s.events.Emit("babel.route.retracted", "", slog.String("route", desc))
	}
	changes, ok := s.routeLog.due(time.Now(), routeLogInterval)
	if !ok {
		return
	}
	if sel.neighbor != nil {
		s.log.say(slog.LevelInfo, "babel route installed", "route", desc, "peer", peer,
			"metric", sel.cost, "changes_since_last", changes)
	} else {
		s.log.say(slog.LevelInfo, "babel route retracted", "route", desc, "changes_since_last", changes)
	}
}

// describeRoute names a route key as the logs and the events do, a destination and any source prefix
func describeRoute(key routeKey) string {
	if key.source.IsValid() {
		return fmt.Sprintf("%s from %s", key.dest, key.source)
	}
	return key.dest.String()
}

// neighborDownLocked takes a live neighbor down, whether its Hellos stopped or its session went
func (s *Speaker) neighborDownLocked(n *neighborState) {
	s.log.say(slog.LevelInfo, "babel neighbor down", "peer", n.peer.ID)
	s.events.Emit("babel.neighbor.down", n.peer.ID)
	n.alive, n.haveReportedCost = false, false
	n.forgetLink()
	s.routes.dropOffersOf(n)
}

func (s *Speaker) timeoutNeighborLocked(n *neighborState) {
	s.neighborDownLocked(n)
	n.helloTimedOut = true
	s.events.Emit("babel.neighbor.timeout", n.peer.ID)
}

func (s *Speaker) sweepExpiredLocked(now time.Time) {
	clock := s.routes.holdClock()
	defer s.routes.at(clock)()
	s.lastSweep = now
	for _, n := range s.neighbors {
		// The timer half of RFC 8966 Appendix A.1, before liveness, so a
		// neighbor going quiet writes zeros into its history on the way down
		// rather than keeping the quality of its last Hello.
		n.missHellos(now)
		if d := n.direct; d != nil && !now.Before(d.until) {
			d.until = time.Time{}
		}
		if n.alive && !n.isAlive(clock) {
			s.directTimeout(n, now)
			s.timeoutNeighborLocked(n)
		}
		if n.haveReportedCost && !freshNeighborDeadline(clock, n.ihuHoldExpiry) {
			n.haveReportedCost = false
		}
		if n.haveRTT && !now.Before(n.rttExpiry) {
			n.haveRTT = false
		}
		n.reassembly.expire(now)
	}
	for path, history := range s.detached {
		if !history.keep(now) {
			delete(s.detached, path)
		}
	}
	for peer, refusals := range s.directLimits {
		if n := s.neighbors[peer]; (n == nil || n.direct == nil) && now.Sub(refusals.said) >= refusalLogInterval {
			delete(s.directLimits, peer)
		}
	}
	// Unreachable neighbors keep their routes until the routes themselves expire.
	s.routes.sweepExpired(now)
	s.sweepRequestsLocked(now)
}

// allowSeqnoRequest applies the duplicate suppression of RFC 8966 section
// 3.8.1.2: a request is redundant while a recent one for the same source
// carried a sequence number that is no smaller.
func (s *Speaker) allowSeqnoRequest(index sourceKey, seqno uint16, asker string, now time.Time) bool {
	pending, known := s.pendingSeqno[index]
	if known && pending.covers(seqno, now) {
		return false
	}
	// The share is checked whether or not the index already exists: taking
	// over an entry another neighbor created would otherwise be free, and one
	// neighbor could hold the whole table through entries it never made.
	if s.pendingByAsker[asker] >= maxPendingSeqnoPerNeighbor && (!known || pending.asker != asker) {
		return false // see maxPendingSeqno
	}
	if !known && len(s.pendingSeqno) >= maxPendingSeqno {
		return false
	}
	s.recordSeqnoRequest(index, seqno, asker, now)
	return true
}

// answersRequestLocked reports whether seqno, which a selected route now
// carries for key under routerID, satisfies a seqno request this node forwarded
// inside seqnoForwardExpiry or one it is still retrying, the one new seqno RFC
// 8966 section 3.7.2 has a triggered update carry.
func (s *Speaker) answersRequestLocked(key routeKey, routerID [8]byte, seqno uint16, now time.Time) bool {
	index := sourceKey{route: key, routerID: routerID}
	if pending, ok := s.pendingSeqno[index]; ok && pending.asker != "" &&
		now.Before(pending.sentAt.Add(seqnoForwardExpiry)) && !seqnoGT(pending.seqno, seqno) {
		return true
	}
	retry, ok := s.starveRetries[index]
	return ok && !seqnoGT(retry.seqno, seqno)
}

// recordSeqnoRequest records one request in the suppression table, keeping the
// per-asker counts in step with it.
func (s *Speaker) recordSeqnoRequest(index sourceKey, seqno uint16, asker string, now time.Time) {
	if previous, known := s.pendingSeqno[index]; known {
		// This node's own request over the entry of one it forwarded and still
		// keeps leaves the forward's fields as they are, its asker, seqno and
		// time: the seqno that answers the forwarded request is still sent on as
		// a triggered update, and a repeat from its asker is judged against the
		// forward. The own request is held beside them, so it holds back what it
		// makes redundant until the entry goes at the forward's expiry. It goes
		// out whatever the entry holds.
		if asker == "" && previous.asker != "" && now.Before(previous.sentAt.Add(seqnoForwardExpiry)) {
			previous.ownSeqno, previous.ownSentAt = seqno, now
			s.pendingSeqno[index] = previous
			return
		}
		s.releaseSeqnoRequest(previous)
	}
	s.pendingSeqno[index] = pendingSeqno{seqno: seqno, sentAt: now, asker: asker}
	s.pendingByAsker[asker]++
	s.nextRequestSweep = earlier(s.nextRequestSweep, now.Add(seqnoForwardExpiry))
}

func (s *Speaker) releaseSeqnoRequest(entry pendingSeqno) {
	if s.pendingByAsker[entry.asker] <= 1 {
		delete(s.pendingByAsker, entry.asker)
		return
	}
	s.pendingByAsker[entry.asker]--
}

// noteRequestSweep folds one suppression window into the sweep deadline.
func (s *Speaker) noteRequestSweep(at time.Time) {
	s.nextRequestSweep = earlier(s.nextRequestSweep, at.Add(seqnoRequestSuppress))
}

func (s *Speaker) sweepRequestsLocked(now time.Time) {
	// Cleared first and rebuilt by the walk, which is the one pass that reads
	// every window, so the kept minimum is exact again afterward.
	s.nextRequestSweep = time.Time{}
	// A pending entry suppresses a repeat for seqnoRequestSuppress and is kept
	// for seqnoForwardExpiry, so the seqno that answers a forwarded request
	// still triggers when it comes back late.
	for index, pending := range s.pendingSeqno {
		expiry := pending.sentAt.Add(seqnoForwardExpiry)
		if !now.Before(expiry) {
			s.releaseSeqnoRequest(pending)
			delete(s.pendingSeqno, index)
			continue
		}
		s.nextRequestSweep = earlier(s.nextRequestSweep, expiry)
	}
	// askedSeqno entries are kept seqnoRequestSuppress alone. The table is
	// keyed by router id, which the peer chooses, and by neighbor pointer, so
	// an entry left behind pins a retired neighborState and everything it
	// advertised.
	for index, asked := range s.askedSeqno {
		if !now.Before(asked.at.Add(seqnoRequestSuppress)) {
			delete(s.askedSeqno, index)
			continue
		}
		s.noteRequestSweep(asked.at)
	}
	s.sweepDirectAsks(now)
}

// NeighborStat is one neighbor as an operator sees it: what `birdc show babel
// neighbors` reports, plus the packets this node's own dataplane could not
// hand to that peer, which BIRD has no equivalent of.
type NeighborStat struct {
	Peer string
	// Addr is the neighbor's link-local address inside the tunnel, which is
	// the address BIRD prints in its first column.
	Addr     netip.Addr
	Alive    bool
	TimedOut bool
	// Cost includes Extra, the amount cap.babel cost.extra charges this neighbor, which this node's IHU adds to its rxcost too
	Cost  uint16
	Extra uint16
	// ReportedCost is the rxcost the neighbor last sent back in an IHU, and
	// HaveReportedCost is false until one has arrived. Cost is this node's
	// view of the link and this is the neighbor's, so a link that carries in
	// one direction only can be told from one that carries in neither.
	ReportedCost     uint16
	HaveReportedCost bool
	// RTT is the round trip RFC 9616 measured, valid only when HaveRTT is.
	RTT     time.Duration
	HaveRTT bool
	// Expires is how long the neighbor has left before its Hello deadline
	// passes, zero once it already has.
	Expires time.Duration
	Routes  int
	// Dropped counts the packets the dataplane did not send to this neighbor
	// on purpose, both its control traffic and whatever the mesh was forwarding
	// through it.
	Dropped uint64
	// DelayDropped is the part of Dropped the dataplane dropped from the head of a queue whose delay had stood above its target
	// never one of this speaker's own packets, which the delay control leaves alone
	DelayDropped uint64
	// SendFailed counts the packets the transport lost after this node had
	// sealed them, which is the link failing rather than this node running
	// out of room.
	SendFailed uint64
	// Fragments counts what became of the Babel packets this neighbor's session sent in fragments
	Fragments FragmentStats
}

// Stats is a consistent snapshot of the speaker for a metrics endpoint. It
// takes the same lock the protocol runs under, so it is a point in time rather
// than a set of independently sampled counters.
type Stats struct {
	Handoff   HandoffStats
	Neighbors []NeighborStat
	Selected  int
	// Prefixes is every key this speaker knows, the ones RouteDump lists, so a
	// node whose routes are all retracted can be told from one that has heard
	// nothing at all.
	Prefixes   int
	Originated int
	// RouteChanges counts, since the speaker started, each time selection
	// moved a prefix to another next hop, to none or from none, each recorded
	// as one babel.route.selected or babel.route.retracted event, and each
	// selected learned route this node moved off its next hop by taking a
	// prefix as its own: the route to that key and, for a host address it is
	// assigned or originates with no source, the route to it from each
	// source. Those are counted without an event of their own. The one
	// babel.own.changed event of the change names the keys it added, not the
	// routes it displaced.
	RouteChanges uint64
	// LogDropped counts the log lines dropped since the speaker started, each said while maxWaitingLines waited for a log that took none
	LogDropped uint64
	// PrefixesRefused counts the routes and offers refused since the speaker started because the table held maxRouteKeys prefixes, with the prefixes known over direct links alone that made way for an ordinary route or offer, and OriginsRefused the routes refused because the source table had no room for their origin
	// the log warns of refused routes and offers, of prefixes that made way and of refused origins, each at most once a refusalLogInterval
	PrefixesRefused, OriginsRefused uint64
}

func (s *Speaker) Stats() Stats {
	now, clock := s.clock.read()
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := Stats{
		Handoff:         s.handoff.snapshot(),
		Neighbors:       make([]NeighborStat, 0, len(s.neighbors)),
		Originated:      len(s.originate),
		RouteChanges:    s.routeChanges,
		LogDropped:      s.log.refusedLines(),
		PrefixesRefused: s.routes.refusedPrefixes,
		OriginsRefused:  s.routes.refusedOrigins,
	}
	received := make(map[*neighborState]int, len(s.neighbors))
	for _, entry := range s.routes.entries {
		if s.routes.forwarding(entry).neighbor != nil {
			stats.Selected++
		}
		for neighbor := range entry.routes {
			received[neighbor]++
		}
	}
	s.eachKnownKeyLocked(func(routeKey) { stats.Prefixes++ })
	for _, neighbor := range s.neighbors {
		// read before Dropped, which the dataplane raises first
		// so a snapshot never holds more delay drops than drops
		delayDropped := neighbor.peer.DelayDropped()
		stats.Neighbors = append(stats.Neighbors, NeighborStat{
			Peer:             neighbor.peer.ID,
			Addr:             neighbor.addr,
			Alive:            neighbor.isAlive(clock),
			TimedOut:         neighbor.helloTimedOut && !neighbor.alive,
			Cost:             neighbor.linkCost(clock, s.cost),
			Extra:            neighbor.extra,
			ReportedCost:     neighbor.reportedCost,
			HaveReportedCost: neighbor.haveReportedCost,
			RTT:              neighbor.measuredRTT,
			HaveRTT:          neighbor.haveRTT,
			Expires:          remaining(now, neighbor.helloExpiry()),
			Routes:           received[neighbor],
			Dropped:          neighbor.peer.Dropped(),
			DelayDropped:     delayDropped,
			SendFailed:       neighbor.peer.SendFailed(),
			Fragments:        neighbor.reassembly.stats,
		})
	}
	sort.Slice(stats.Neighbors, func(i, j int) bool { return stats.Neighbors[i].Peer < stats.Neighbors[j].Peer })
	return stats
}

// remaining is how long is left until deadline, and zero once it has passed or
// was never set. A negative duration in an operator's "expires" column reads
// as a bug in the column rather than as a neighbor that is already late.
func remaining(now, deadline time.Time) time.Duration {
	if deadline.IsZero() || !now.Before(deadline) {
		return 0
	}
	return deadline.Sub(now)
}

// Originated is every prefix this node announces itself, as configured and as
// the speaker holds it. A caller comparing it against the config file is
// comparing what took effect against what was asked for.
func (s *Speaker) Originated() []OriginatedRoute {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]OriginatedRoute, 0, len(s.originate))
	for key := range s.originate {
		out = append(out, OriginatedRoute{Destination: key.dest, Source: key.source})
	}
	slices.SortFunc(out, func(a, b OriginatedRoute) int {
		return compareKey(a.Destination, a.Source, b.Destination, b.Source)
	})
	return out
}

// SelectedOrigin is the router-id of the route the speaker selected for dest
// with no source prefix, false where it selected none
func (s *Speaker) SelectedOrigin(dest netip.Prefix) ([8]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.routes.entries[routeKey{dest: dest.Masked()}]
	if entry == nil || s.routes.forwarding(entry).neighbor == nil {
		return [8]byte{}, false
	}
	return s.routes.forwarding(entry).routerID, true
}

// OfferedOrigin is the router-id of an offer a neighbor holds for dest with no
// source prefix, a key this node owns, that has not expired, false where none
// has: of several, the one selection weighs first
func (s *Speaker) OfferedOrigin(dest netip.Prefix) ([8]byte, bool) {
	now, clock := s.clock.read()
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *neighborState
	var bestCost uint16
	var origin [8]byte
	for n, offer := range s.routes.offers[routeKey{dest: dest.Masked()}] {
		if cost := offer.cost(n, clock, s.routes.cost); now.Before(offer.expiresAt) && goesBefore(n, cost, best, bestCost) {
			best, bestCost, origin = n, cost, offer.routerID
		}
	}
	return origin, best != nil
}

// compareKey orders two route keys by destination and then by source prefix,
// on the addresses rather than on their text. Comparing the text puts
// 10.0.0.0/8 before 9.0.0.0/8, and it allocates two strings per comparison,
// which at the route table's own limit is where a whole dump's cost goes.
func compareKey(aDest, aSource, bDest, bSource netip.Prefix) int {
	if c := comparePrefix(aDest, bDest); c != 0 {
		return c
	}
	return comparePrefix(aSource, bSource)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

// RouteStat is one prefix of the Babel route table as an operator reads it:
// the selected route, where it points, and how many neighbors offered one.
// Via is empty for a prefix held unreachable, which a retraction leaves behind
// so a packet does not follow a shorter prefix instead, and for a key this
// node owns, which Originated or Assigned names.
type RouteStat struct {
	Destination netip.Prefix
	// Source is invalid on an ordinary route and set on a source-specific one,
	// where the pair is the key rather than the destination alone.
	Source     netip.Prefix
	Via        string
	Metric     uint16
	RouterID   [8]byte
	Seqno      uint16
	Candidates int
	Originated bool
	// Assigned is the host route of an address cap.table assigns this node,
	// this node's own and announced only where Originated says so too.
	Assigned bool
}

// RouteDump is every prefix this speaker knows, taken under the same lock the
// protocol runs under so the table is a moment rather than a walk across
// several. It is the diagnostic BIRD answered with `show route`, and it is
// deliberately the route table rather than the forwarding table: a prefix with
// no usable route still appears, which is the case an operator is looking for.
func (s *Speaker) RouteDump() []RouteStat {
	out := s.routeStats()
	// Ordered outside the lock. The walk has to be one moment and an ordering
	// of its result does not, and at maxRouteKeys the sort is an order of
	// magnitude more work than the walk, so holding s.mu across it stops every
	// neighbor's receive path for as long as a reader takes.
	slices.SortFunc(out, func(a, b RouteStat) int {
		return compareKey(a.Destination, a.Source, b.Destination, b.Source)
	})
	return out
}

func (s *Speaker) routeStats() []RouteStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RouteStat, 0, len(s.originate)+len(s.assigned)+len(s.routes.entries)+len(s.routes.held))
	s.eachKnownKeyLocked(func(key routeKey) {
		_, originated := s.originate[key]
		_, assigned := s.assigned[key]
		stat := RouteStat{
			Destination: key.dest,
			Source:      key.source,
			Metric:      MetricInfinity,
			Originated:  originated,
			Assigned:    assigned,
		}
		if originated || assigned {
			stat.Metric = 0
		}
		if entry := s.routes.entries[key]; entry != nil {
			stat.Candidates = len(entry.routes)
			if sel := s.routes.forwarding(entry); sel.neighbor != nil {
				stat.Via = sel.neighbor.peer.ID
				stat.Metric = sel.cost
				stat.RouterID = sel.routerID
				stat.Seqno = sel.seqno
			}
		}
		out = append(out, stat)
	})
	return out
}

// eachKnownKeyLocked calls do once for each key this speaker knows: this
// node's own keys, the learned ones, and the keys under the hold of RFC 8966
// section 3.5.4 that no route table entry is left for. A key can be
// originated and assigned at the same time, and under the hold while it is
// either, but the route table has no entry for a key of this node's own,
// since adoptOwnLocked takes it out and receive keeps it out.
func (s *Speaker) eachKnownKeyLocked(do func(routeKey)) {
	for key := range s.originate {
		do(key)
	}
	for key := range s.assigned {
		if _, originated := s.originate[key]; !originated {
			do(key)
		}
	}
	for key := range s.routes.entries {
		do(key)
	}
	for key := range s.routes.held {
		if _, learned := s.routes.entries[key]; !learned && !s.ownsLocked(key) {
			do(key)
		}
	}
}
