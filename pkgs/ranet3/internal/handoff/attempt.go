// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

// Want classifies a demand.
type Want int

const (
	// Asks is a demand Ask serves, at once or when Next says.
	Asks Want = iota
	// UnderWay is a demand for a node an attempt is held with, in either role.
	UnderWay
	// Delayed is a demand before the delay or another wait has passed.
	Delayed
	// Full is a demand for a node the table has no room for.
	Full
)

// Answer classifies the reply to the question of an exchange that arrived.
type Answer int

const (
	// Addresses is the answer Choose finds.
	Addresses Answer = iota
	ConfiguredSession
	Busy
)

// Attempt is one attempt with another node, or an arrived exchange that gets a refusal.
// Each gets one outcome, by Fail, Refused, Adopt or Cancel, and then Release once its exchange is closed.
type Attempt struct {
	Node identity.Identity
	// Destination is the last one demanded before this end asked, and invalid where the other end did.
	Destination netip.Addr
	Answer      Answer
	// Limited is whether the attempt went without a public address since its node had its share of such attempts, or since a full publicLimit does not know it.
	Limited bool

	// entry is nil where a full table refuses the exchange
	entry *node
	asked bool
	// address is the one Pick chose, and invalid before
	address netip.Addr
	// questioned is whether the other end's question arrived
	questioned bool
	// listed is the addresses this end's question names, each on its interface, and outers the outer ones behind them
	listed []local
	outers []Outer
	// own is this end's address of the pair, once there is one
	own local
	// outer stands in its place at the other end where no link joins the two, and is invalid elsewhere
	outer netip.Addr
	// over is set by the first outcome, and no later one counts
	over     bool
	released bool
	// until is the least time the place lasts
	until time.Duration
}

// counted is the address of this end that the outcome of a counts for
func (a *Attempt) counted() netip.Addr {
	if a.outer.IsValid() {
		return a.outer
	}
	return a.own.prefix.Addr()
}

// gone is when the place of a is free
func (a *Attempt) gone() time.Duration {
	if !a.released {
		return never
	}
	return a.until
}

// Session is a direct session from Adopt to End, and keeps what is known of its node for as long.
type Session struct {
	entry *node
	own   netip.Addr
	began time.Duration
}

// Ending is how a direct session ended.
type Ending int

const (
	// Dropped is an end by another session, a change of the network, a new trust document, a reload, a redial or the stop of this node.
	Dropped Ending = iota
	// Unused is an end by itself without payload, or without a route.
	Unused
	// Used is an end by itself after payload.
	Used
)

// node holds the state this node keeps of another one
type node struct {
	holdoff Holdoff
	// absent paces the attempts whose answer named an address this host had no longer
	// they are no failures, and a change of the network ends the wait
	absent Holdoff
	// dialed is whether the last dial between a pair was this end's and failed
	dialed bool
	// wait is a time before which this end asks nothing
	// it follows a refusal, and the proof of an exchange whose place the other end can still hold
	wait        time.Duration
	destination netip.Addr
	// failed is the signed addresses of the node this end's attempts at failed since they last led to a session, the longest ago first
	failed []netip.Addr
	// recent is how long the last demand counts
	recent time.Duration
	// demand and change are when a demand and a network change ask, or never
	// both end with the last demand that counts
	demand, change time.Duration
	// changed is the least time of the next attempt for a network change
	changed  time.Duration
	failures failures
	sessions int
}

func (n *node) hold(until time.Duration) { n.wait = max(n.wait, until) }

// waits is how long a demand still comes too early
func (n *node) waits(now time.Duration) time.Duration {
	delayed := now
	if n.dialed {
		delayed -= dialedDelay
	}
	return max(n.wait-now, n.holdoff.Remaining(delayed), n.absent.Remaining(now))
}

// due is when this end asks, or never
func (n *node) due() time.Duration { return max(min(n.demand, n.change), n.wait) }

// idle reports whether a node without an attempt can go from the table
func (n *node) idle(now time.Duration) bool {
	return n.sessions == 0 && now >= max(n.recent, n.wait, n.changed) && !n.holdoff.live(now) && !n.absent.live(now)
}

// Table holds the attempts of this node, one with each other node at most, and the state it keeps between them.
type Table struct {
	self   identity.Identity
	nodes  map[identity.Identity]*node
	places map[identity.Identity]*Attempt
	public publicLimit
	// refusals counts the arrived exchanges that get a refusal and are not released
	refusals int
}

func NewTable(self identity.Identity) *Table {
	return &Table{self: self, nodes: make(map[identity.Identity]*node), places: make(map[identity.Identity]*Attempt), public: make(publicLimit)}
}

// node returns the entry of id, a new one where it has none, and nil where none of a full table can go for it
func (t *Table) node(id identity.Identity, now time.Duration) *node {
	if n := t.nodes[id]; n != nil {
		return n
	}
	for other, n := range t.nodes {
		if len(t.nodes) < maxNodes {
			break
		}
		if t.places[other] == nil && n.idle(now) {
			delete(t.nodes, other)
		}
	}
	if len(t.nodes) >= maxNodes {
		return nil
	}
	n := &node{demand: never, change: never}
	t.nodes[id] = n
	return n
}

func (t *Table) clear(now time.Duration) {
	maps.DeleteFunc(t.places, func(_ identity.Identity, a *Attempt) bool { return a.gone() <= now })
}

// Demand records that traffic of this host wants destination, which id owns.
// It is called without regard to a session with id or to this host's addresses, which ready of Ask looks at.
// A change of the network would otherwise find no demand once the session is gone.
func (t *Table) Demand(id identity.Identity, destination netip.Addr, now time.Duration) Want {
	t.clear(now)
	id = id.Node()
	n := t.node(id, now)
	if n == nil {
		return Full
	}
	if now >= n.recent {
		n.demand, n.change = never, never
	}
	n.destination, n.recent = destination, now+demandLife
	switch {
	case t.places[id] != nil:
		return UnderWay
	case n.waits(now) > 0:
		return Delayed
	case n.demand != never:
	case n.dialed:
		n.demand = now + dialedWait
	default:
		n.demand = now
	}
	return Asks
}

// free is when there is room for a further place, or never
func (t *Table) free() time.Duration {
	if len(t.places) < maxPlaces {
		return 0
	}
	free := never
	for _, a := range t.places {
		free = min(free, a.gone())
	}
	return free
}

// asks is when this end asks the node id, whose entry is n, with room for a further place from free on, or never
func (t *Table) asks(id identity.Identity, n *node, free, now time.Duration) time.Duration {
	due := max(n.due(), free)
	if a := t.places[id]; a != nil {
		due = max(due, a.gone())
	}
	if max(due, now) >= n.recent {
		return never
	}
	return due
}

// next returns the node whose ask comes first and when, or never
func (t *Table) next(now time.Duration) (identity.Identity, time.Duration) {
	t.clear(now)
	var first identity.Identity
	at, free := never, t.free()
	for id, n := range t.nodes {
		if due := t.asks(id, n, free, now); due < at || due == at && identity.Compare(id, first) < 0 {
			first, at = id, due
		}
	}
	return first, at
}

// Next returns when to call Ask again if no other call comes before, and false where nothing waits.
func (t *Table) Next(now time.Duration) (time.Duration, bool) {
	_, at := t.next(now)
	return at, at != never
}

// Ask takes a place for the next attempt this end begins, and returns nil where none is to begin now.
// ready reports whether this host has an address to list and holds no session with a node.
func (t *Table) Ask(now time.Duration, ready func(identity.Identity) bool) *Attempt {
	for {
		id, at := t.next(now)
		if at > now {
			return nil
		}
		n := t.nodes[id]
		change := n.change != never
		n.demand, n.change = never, never
		if !ready(id) {
			continue
		}
		if change {
			n.changed = now + changeInterval
		}
		a := &Attempt{Node: id, Destination: n.destination, entry: n, asked: true}
		t.places[id] = a
		return a
	}
}

// Admit takes the exchange of a requester that has proved to be id.
// configured is whether a configured session with that node is held.
// arrived is nil where the exchange has to be closed at once, and ended is this end's own attempt that gives way to it.
func (t *Table) Admit(id identity.Identity, configured bool, now time.Duration) (arrived, ended *Attempt) {
	t.clear(now)
	id = id.Node()
	n := t.node(id, now)
	// where n is nil this proof is lost, and this end can ask later while the other one still has its place
	// that exchange draws a Busy, or counts as a failure where the other end has no refusal free
	// the demand can end in the wait after it, and a change of the network then asks nothing
	if n != nil {
		n.hold(now + answeredPlace)
	}
	held := t.places[id]
	a := &Attempt{Node: id, entry: n}
	switch {
	case configured:
		a.Answer = ConfiguredSession
	case n == nil || held == nil && len(t.places) >= maxPlaces:
		a.Answer = Busy
	case held == nil:
	case held.asked && identity.Compare(id, t.self) < 0:
		if !held.over {
			held.over, ended = true, held
		}
	default:
		a.Answer = Busy
	}
	if a.Answer != Addresses {
		if t.refusals >= maxRefusals {
			return nil, nil
		}
		t.refusals++
		a.over = true
		return a, nil
	}
	n.demand = never
	a.until = now + leastPlace
	t.places[id] = a
	return a, ended
}

// Pick returns the address of its node the exchange of a goes to, of those this host has a route to, of which there is at least one.
// That is Destination and then the others in their order, and one whose attempt failed comes after each other, the longest ago first.
// A failure counts for as long as there is a route to its address, and one that is back may come first again.
func (t *Table) Pick(a *Attempt, routed []netip.Addr) netip.Addr {
	n := a.entry
	n.failed = slices.DeleteFunc(n.failed, func(failed netip.Addr) bool { return !slices.Contains(routed, failed) })
	rank := func(address netip.Addr) int {
		if at := slices.Index(n.failed, address); at >= 0 {
			return at + 1
		}
		if address == a.Destination {
			return -1
		}
		return 0
	}
	a.address = slices.MinFunc(routed, func(x, y netip.Addr) int { return cmp.Compare(rank(x), rank(y)) })
	return a.address
}

// forget drops address from those that failed
func (n *node) forget(address netip.Addr) {
	n.failed = slices.DeleteFunc(n.failed, func(failed netip.Addr) bool { return failed == address })
}

// Refused ends an attempt the other end answered with ConfiguredSession or Busy.
func (t *Table) Refused(a *Attempt, now time.Duration) {
	if a.over {
		return
	}
	a.over = true
	a.entry.hold(now + refusedWait)
}

// Fail ends an attempt that made no session.
func (t *Table) Fail(a *Attempt, now time.Duration) {
	if a.over {
		return
	}
	a.over = true
	if !a.asked && !a.questioned {
		return
	}
	a.entry.holdoff.Fail(now)
	if a.address.IsValid() {
		a.entry.forget(a.address)
		a.entry.failed = append(a.entry.failed, a.address)
	}
	if a.own.prefix.IsValid() {
		a.entry.dialed = a.asked
		a.entry.failures.add(a.counted())
	}
}

// Adopt ends an attempt that made a session, and returns nil where that session may not be held.
// The caller keeps the Session beside its own and calls End for it, whatever ends it.
func (t *Table) Adopt(a *Attempt, configured bool, now time.Duration) *Session {
	if a.over || !a.own.prefix.IsValid() {
		return nil
	}
	a.over = true
	if configured {
		return nil
	}
	a.entry.dialed = false
	a.entry.forget(a.address)
	a.entry.sessions++
	return &Session{entry: a.entry, own: a.counted(), began: now}
}

// End takes the end of s and reports whether it is the first one, which alone counts.
func (t *Table) End(s *Session, how Ending, now time.Duration) bool {
	n := s.entry
	if n == nil {
		return false
	}
	s.entry = nil
	n.sessions--
	if how == Dropped {
		return true
	}
	n.demand = never
	if n.holdoff.End(now, now-s.began, how == Used) {
		n.failures.forget(s.own)
	} else {
		n.failures.add(s.own)
	}
	return true
}

// Cancel ends the attempt with id without a failure and returns it, or nil where none is under way.
func (t *Table) Cancel(id identity.Identity) *Attempt {
	a := t.places[id.Node()]
	if a == nil || a.over {
		return nil
	}
	a.over = true
	return a
}

// Release frees the place or the refusal a holds, once its exchange is closed.
// An attempt without an outcome ends here without a failure.
// The caller can keep a beside the session it led to, so what its question named goes here.
func (t *Table) Release(a *Attempt) {
	if !a.released && a.Answer != Addresses {
		t.refusals--
	}
	a.over, a.released, a.listed, a.outers = true, true, nil, nil
}

// Change takes a change of the network.
// It returns the attempts whose own address went, which end without a failure,
// and has each node whose last demand counts asked once, regardless of its delay after a failure.
// The caller ends the sessions on lost addresses first, since ready of Ask uses the ask up where one is held.
func (t *Table) Change(h Host, now time.Duration) []*Attempt {
	var ended []*Attempt
	for _, a := range t.places {
		own := a.own.prefix.Addr()
		kept := slices.Contains(h.at(own), a.own) || a.outer.IsValid() && slices.Contains(h.Held, own)
		if !a.over && own.IsValid() && !kept {
			a.over = true
			ended = append(ended, a)
		}
	}
	for _, n := range t.nodes {
		n.failures, n.absent = nil, Holdoff{}
		n.change = max(now, n.changed)
	}
	return ended
}

// Retain drops the entry of every node member does not name.
func (t *Table) Retain(member func(identity.Identity) bool) {
	maps.DeleteFunc(t.nodes, func(id identity.Identity, _ *node) bool { return !member(id) })
}

// Kept is the state of one node in the table.
type Kept struct {
	// Destination is the last one demanded, and invalid where none was.
	Destination netip.Addr
	// Wait is the time to the ask that is due, and where none is, how long a demand still comes too early.
	Wait time.Duration
	// Delay is the last one after a failure, which the next failure doubles. The end that dialed waits dialedDelay longer.
	Delay time.Duration
	// Public is how many attempts at a public address count against publicAttempts.
	Public int
}

// Kept returns each node with an attempt, a session, a demand that counts or a wait,
// each with a failure or a lost address of this host within forgetAfter,
// and each with an attempt at a public address in the last hour.
func (t *Table) Kept(now time.Duration) map[identity.Identity]Kept {
	t.clear(now)
	kept, free := make(map[identity.Identity]Kept), t.free()
	for id, n := range t.nodes {
		if t.places[id] == nil && n.idle(now) {
			continue
		}
		wait := n.waits(now)
		if at := t.asks(id, n, free, now); at != never {
			wait = at - now
		}
		k := Kept{Destination: n.destination, Wait: max(0, wait)}
		if n.holdoff.live(now) {
			k.Delay = n.holdoff.delay
		}
		kept[id] = k
	}
	for id := range t.public {
		if count := t.public.count(id, now); count > 0 {
			k := kept[id]
			k.Public = count
			kept[id] = k
		}
	}
	return kept
}
