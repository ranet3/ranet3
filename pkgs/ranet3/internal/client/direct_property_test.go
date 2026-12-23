// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// directChanges come between two messages of an attempt, each at one of the two nodes
var directChanges = []string{"a shared key", "a moved address", "the first document", "the link address goes", "the link address is back",
	"down", "up", "a configured session", "no configured session", "traffic"}

const (
	// directChange is how often a change comes ahead of a message, and once more after each change, and directLoss how often a message gets lost
	directChange = 0.12
	directAgain  = 0.4
	directLoss   = 0.05
)

// directCase is one case of the property as the test of its mesh, whose cleanup runs with the case
type directCase struct {
	*hegel.T
	ctx      context.Context
	began    time.Time
	cleanups []func()
	steps    []string
}

func (c *directCase) Context() context.Context { return c.ctx }
func (c *directCase) Cleanup(f func())         { c.cleanups = append(c.cleanups, f) }

// says adds a step to what a failure shows
func (c *directCase) says(format string, args ...any) {
	c.steps = append(c.steps, fmt.Sprintf("%v: ", time.Since(c.began).Round(time.Millisecond))+fmt.Sprintf(format, args...))
}

func (c *directCase) Fatalf(format string, args ...any) {
	c.Helper()
	c.T.Fatalf("%s, after\n%s", fmt.Sprintf(format, args...), strings.Join(c.steps, "\n"))
}

// waitingMessage is a message on its way and what has it arrive
type waitingMessage struct {
	exchangeMessage
	arrives func()
}

// modelExchange is an exchange with the handshake on the link after it, as the relay and the wire see them
type modelExchange struct {
	asker int
	// engaged is whether an end holds something of it, proved whether the end signed in it, and stopped whether a change ended it there
	engaged, proved, stopped [2]bool
	// linked is whether an end has its pair, and seen the messages each end sent
	linked [2]bool
	seen   map[exchangeMessage]bool
}

// modelAttempt is the entry of an attempt at one end
type modelAttempt struct {
	exchange *modelExchange
	asked    bool
	// stopped is whether something ended it that is no failure, unsure whether the model cannot tell, and adopted whether it led to a session
	stopped, unsure, adopted bool
	// questioned is whether the other end's question arrived where there is a place for the attempt, which a refusal has none of
	placed, questioned bool
}

// modelNode has what the model knows of one end
type modelNode struct {
	*directNode
	allowed, held, shut, configured bool
	// left is when it went down, and changing whether its last change still waits for a close
	left     time.Time
	changing bool
	attempts map[*directAttempt]*modelAttempt
	live     *liveSession
	// failed is when an attempt failed last, and unsure whether something else may have counted as a failure
	failed time.Time
	unsure bool
	links  map[string]fakeLink
}

// directModel holds two nodes to what the contract of an attempt says of every order of its messages and changes
type directModel struct {
	*directMesh
	c       *directCase
	waiting chan waitingMessage

	// guard is for the rest, which a node that sends reads and no other lock is taken under but the set's
	guard     sync.Mutex
	ends      [2]*modelNode
	exchanges map[uint64]*modelExchange
	// latest is the last exchange each end asked for, whose pair its next handshake on the link is for
	latest [2]*modelExchange
	// last is when an end last held an attempt
	last time.Time
	// broken tells the first thing that broke the model where a node sent it
	broken string
	// halfOpen, attempts, adopted and crossed count what the cases met
	halfOpen, stopped, adopted, crossed int
}

func (m *directModel) index(n *directNode) int { return slices.Index(m.nodes, n) }

// sends takes a message as it leaves its node, whose state no change moves meanwhile
func (m *directModel) sends(message exchangeMessage) {
	m.guard.Lock()
	defer m.guard.Unlock()
	i := m.index(message.by)
	at := m.ends[i]
	x := m.exchanges[message.spi]
	if x == nil {
		if message.link {
			x = m.latest[i]
		} else {
			x = &modelExchange{asker: i, seen: make(map[exchangeMessage]bool)}
			m.latest[i] = x
			if !at.allowed || !at.held || at.shut || at.configured {
				m.breaks("%s asks", at.id)
			}
		}
		m.exchanges[message.spi] = x
	}
	message.at = time.Time{}
	first := !x.seen[message]
	x.seen[message] = true
	x.engaged[i] = true
	bare := message.size <= bareSize
	switch {
	case message.kind == ike.IKE_AUTH && !bare:
		x.proved[i] = true
	case message.kind == ike.INFORMATIONAL && message.answer && !bare:
		x.linked[i] = true
	}
	if !x.stopped[i] || bare || message.kind == ike.INFORMATIONAL && message.link {
		return
	}
	// a request that waits for its answer goes again ahead of the Delete
	if first || message.kind == ike.IKE_SA_INIT || message.kind == ike.IKE_INTERMEDIATE {
		m.breaks("%s sent exchange type %d, an answer: %t, on the link: %t, in what a change had ended", at.id, message.kind, message.answer, message.link)
	}
}

func (m *directModel) breaks(format string, args ...any) {
	if m.broken == "" {
		m.broken = fmt.Sprintf(format, args...)
	}
}

// delivers has message arrive and takes what the end it reaches learns by it
func (m *directModel) delivers(w waitingMessage) {
	m.guard.Lock()
	i := 1 - m.index(w.by)
	at, x := m.ends[i], m.exchanges[w.spi]
	if w.kind == ike.IKE_SA_INIT && !w.answer && !w.link && (!x.engaged[i] || x.stopped[i]) {
		// a repeat of a request whose half-open exchange is gone begins a new one
		x.stopped[i], x.engaged[i], x.proved[i], x.linked[i] = !at.allowed || at.shut, false, false, false
	}
	entry := m.entry(i, x)
	bare := w.size <= bareSize
	if entry != nil && !w.link {
		switch {
		case w.kind == ike.IKE_AUTH && w.answer && !bare && !at.held:
			// there is no address to ask with
			entry.stopped = true
		case w.kind == ike.INFORMATIONAL && w.answer:
			// a refusal is no failure and has a wait of its own, as an address that went since the question has, and a question that found no link is one
			entry.unsure = bare || !at.held
			at.unsure = at.unsure || entry.unsure
			x.linked[i] = !entry.unsure
		case w.kind == ike.INFORMATIONAL && !bare:
			entry.questioned = true
		}
	}
	m.guard.Unlock()
	w.arrives()
	m.looks(x)
}

// entry is the attempt that x is at end i
func (m *directModel) entry(i int, x *modelExchange) *modelAttempt {
	for _, e := range m.ends[i].attempts {
		if e.exchange == x {
			return e
		}
	}
	return nil
}

// stops has a change end what end i has under way, of which where picks the exchanges
func (m *directModel) stops(i int, where func(*modelExchange) bool) {
	at := m.ends[i]
	for _, x := range m.exchanges {
		if x.engaged[i] && where(x) {
			if !x.stopped[i] && x.asker != i && !x.proved[i] {
				m.halfOpen++
			}
			x.stopped[i] = true
		}
	}
	for _, e := range at.attempts {
		if !e.adopted && where(e.exchange) {
			e.stopped = true
			m.stopped++
		}
	}
}

// looks takes what the last message or change led to, x being the exchange of the message
func (m *directModel) looks(x *modelExchange) {
	synctest.Wait()
	m.guard.Lock()
	defer m.guard.Unlock()
	if m.broken != "" {
		m.c.Fatalf("%s", m.broken)
	}
	for i, at := range m.ends {
		at.sessions.mu.Lock()
		now := make(map[*directAttempt]handoff.Answer)
		for _, a := range at.direct.attempts {
			now[a] = a.Answer
			if at.attempts[a] == nil {
				at.attempts[a] = &modelAttempt{exchange: x, asked: a.Destination.IsValid()}
				if at.attempts[a].asked {
					at.attempts[a].exchange = m.latest[i]
				}
			}
		}
		if len(now) > 0 {
			m.last = time.Now()
		}
		live := at.sessions.live[directPath(m.nodes[1-i].id, at.id)]
		at.sessions.mu.Unlock()
		if live != at.live {
			if live != nil {
				e := at.attempts[live.direct.attempt]
				if e == nil || e.stopped || !at.allowed || at.shut || at.configured {
					m.c.Fatalf("%s has a session of an attempt that a change had ended", at.id)
				}
				e.adopted = true
				m.adopted++
			} else if at.allowed && at.held && !at.shut && !at.configured {
				// the other end or a missing route ended it, which can count as a failure
				at.unsure = true
			}
			at.live = live
		}
		places := 0
		for a, e := range at.attempts {
			if answer, open := now[a]; e.placed || !e.asked && (!open || !e.exchange.proved[i] || answer != handoff.Addresses) {
				continue
			}
			e.placed = true
			if e.asked {
				continue
			}
			// it took over from one this end asked for, which may be over by now
			for _, own := range at.attempts {
				if own.asked && !own.stopped && !own.adopted {
					own.stopped, own.exchange.stopped[i] = true, true
					m.crossed++
				}
			}
		}
		for a, e := range at.attempts {
			if _, open := now[a]; open {
				if e.placed && !e.stopped && !e.adopted {
					places++
				}
				continue
			}
			delete(at.attempts, a)
			if !e.stopped && !e.adopted && (e.asked || e.placed && e.questioned) {
				if !e.unsure {
					at.failed = time.Now()
				}
			}
		}
		if places > 1 {
			m.c.Fatalf("%s has %d attempts with one node", at.id, places)
		}
		// an exchange closes with no Delete by then, or had begun its wait for one, while a session's Delete can wait for an answer to a later copy
		gone := time.Since(at.left) - 100*time.Millisecond
		if at.shut && (gone > deleteGrace && len(now) != 0 || gone > deleteGrace+deleteWaitCap && len(at.speaker.neighbors()) != 0) {
			m.c.Fatalf("%s holds %d attempts and hears %q while it is down", at.id, len(now), at.speaker.neighbors())
		}
	}
}

// changes has kind come at end i, and reports whether it can
func (m *directModel) changes(kind string, i, of int) bool {
	at, peer := m.ends[i], m.nodes[1-i]
	m.guard.Lock()
	if at.changing {
		m.guard.Unlock()
		return false
	}
	var change func()
	document := func(records []trustdoc.Node) func() {
		x := signedIndex(m.c, records...)
		return func() { at.serves(x) }
	}
	every := func(*modelExchange) bool { return true }
	switch {
	case kind == "a shared key":
		change, at.allowed = document(append(m.records(), signedRecord(m.c, directThird, m.nodes[of].keys, nil))), false
		m.stops(i, every)
	case kind == "a moved address":
		// to a node that shares its key, and so gets no answer there either
		records := append(m.records(), signedRecord(m.c, directThird, []trustdoc.DeviceSigner{relayKey}, nil))
		records[of].Addresses, records[3].Addresses = nil, records[of].Addresses
		change, at.allowed = document(records), false
		m.stops(i, every)
	case kind == "the first document" && !at.allowed:
		change, at.allowed = document(m.records()), true
	case kind == "the link address goes" && at.held:
		at.held = false
		m.stops(i, func(x *modelExchange) bool { return x.linked[i] })
		change = func() { m.setLinks(at.directNode, nil); at.direct.networkChanged() }
	case kind == "the link address is back" && !at.held:
		at.held = true
		change = func() { m.setLinks(at.directNode, at.links); at.direct.networkChanged() }
	case kind == "down" && !at.shut:
		at.shut, at.configured, at.left = true, false, time.Now()
		m.stops(i, every)
		change = func() { at.sessions.closeAll() }
	case kind == "up" && at.shut:
		at.shut = false
		change = func() {
			at.sessions.open()
			at.hold(m.c, relayPath, func(sealed [][]byte) error { m.carry(sealed); return nil })
		}
	case kind == "a configured session" && !at.configured && !at.shut:
		at.configured = true
		m.stops(i, func(x *modelExchange) bool { return x.asker == i || x.proved[i] })
		change = func() { at.configures(m.c, peer) }
	case kind == "no configured session" && at.configured:
		at.configured = false
		change = func() {
			at.sessions.mu.Lock()
			defer at.sessions.mu.Unlock()
			for path, live := range at.sessions.live {
				if live.direct == nil && live.peer.Node() == peer.id {
					delete(at.sessions.live, path)
				}
			}
		}
	case kind == "traffic":
		change = func() { at.demands <- peer.in6() }
	default:
		m.guard.Unlock()
		return false
	}
	at.changing = true
	m.guard.Unlock()
	m.c.says("%s at %s, of %s", kind, at.id, m.nodes[of].id)
	go func() {
		change()
		m.guard.Lock()
		defer m.guard.Unlock()
		at.changing = false
	}()
	m.looks(nil)
	return true
}

// passes lets time go by for limit, and each message on its way arrive unless before, which runs ahead of it, says that it gets lost
func (m *directModel) passes(limit time.Duration, before func() (lost bool)) {
	for until := time.Now().Add(limit); time.Now().Before(until); {
		select {
		case w := <-m.waiting:
			m.looks(nil)
			lost := before != nil && before()
			m.c.says("exchange type %d with %d octets of %s, an answer: %t, on the link: %t, lost: %t", w.kind, w.size, w.by.id, w.answer, w.link, lost)
			if !lost {
				m.delivers(w)
			}
		case <-time.After(min(time.Until(until), time.Second)):
			m.looks(nil)
		}
	}
}

// whatever order messages, losses and changes come in, what a change ended does not go on once its reason is gone, and never counts as a failure
// each other attempt that led to nothing counts as one, and the two nodes get to a session in the end
func TestAttemptsUnderEveryOrderOfChanges(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var met [4]int
		pbt.Check(t, func(drawing *hegel.T) {
			synctest.Wait()
			before := len(bubbled())
			ctx, cancel := context.WithCancel(t.Context())
			c := &directCase{T: drawing, ctx: ctx, began: time.Now()}
			ends := sync.OnceFunc(func() {
				cancel()
				for _, f := range slices.Backward(c.cleanups) {
					f()
				}
			})
			defer ends()
			specs := nodeSpecs(2)
			for i := range specs {
				// the wire has one address of each, and after two failures an end turns to its next one
				specs[i].link = specs[i].link[:1]
			}
			m := &directModel{directMesh: newDirectMesh(c, specs...), c: c, waiting: make(chan waitingMessage, 4096), exchanges: make(map[uint64]*modelExchange)}
			m.wire(c)
			for i, n := range m.nodes {
				m.ends[i] = &modelNode{directNode: n, allowed: true, held: true, attempts: make(map[*directAttempt]*modelAttempt), links: n.links}
			}
			m.within(func() {
				m.queue = func(message exchangeMessage, arrives func()) {
					m.sends(message)
					m.waiting <- waitingMessage{message, arrives}
				}
			})
			m.runs(c)
			for _, i := range hegel.Draw(drawing, hegel.SampledFrom([][]int{{0}, {1}, {0, 1}, {1, 0}})) {
				m.changes("traffic", i, i)
			}
			m.passes(time.Duration(hegel.Draw(drawing, pbt.Spanning(1, 40)))*time.Second, func() bool {
				for chance := directChange; hegel.Draw(drawing, hegel.WeightedBooleans(chance)); chance = directAgain {
					kind := directChanges[hegel.Draw(drawing, pbt.Spanning(0, len(directChanges)-1))]
					m.changes(kind, hegel.Draw(drawing, hegel.Integers(0, 1)), hegel.Draw(drawing, hegel.Integers(0, 1)))
				}
				return hegel.Draw(drawing, hegel.WeightedBooleans(directLoss))
			})
			c.says("each reason is gone")
			// a close can still wait
			for i := range m.ends {
				for _, kind := range []string{"up", "no configured session", "the first document", "the link address is back"} {
					for m.waitsForAClose(i) {
						m.passes(time.Second, nil)
					}
					m.changes(kind, i, i)
				}
			}
			// each attempt is over and each wait but that after a failure, and traffic of the last minute asks no more
			for time.Since(m.last) < 23*time.Second || m.waits() {
				m.passes(time.Second, nil)
			}
			for i, at := range m.ends {
				at.sessions.mu.Lock()
				want := at.direct.table.Demand(m.nodes[1-i].id, m.nodes[1-i].in6(), at.direct.now())
				at.sessions.mu.Unlock()
				// the model sees an end up to a second late
				if late := time.Since(at.failed) < time.Minute; late && want != handoff.Delayed || at.failed.IsZero() && !at.unsure && want == handoff.Delayed {
					c.Fatalf("%s failed %s ago, may have failed otherwise: %t, and its next ask is %d", at.id, time.Since(at.failed), at.unsure, want)
				}
			}
			// past the end of a session without payload and the longest delay after it
			m.passes(35*time.Minute, nil)
			for range 15 {
				m.changes("traffic", 0, 0)
				m.passes(time.Second, nil)
			}
			near, far := m.ends[0].live, m.ends[1].live
			if near == nil || far == nil || near.session.Child().LocalSPI != far.session.Child().RemoteSPI {
				c.Fatalf("the two nodes hold a session in the end: %t and %t", near != nil, far != nil)
			}
			ends()
			synctest.Wait()
			for _, n := range m.nodes {
				if len(n.direct.peers) != 0 || len(n.direct.attempts) != 0 {
					c.Fatalf("%s holds %d sessions and %d attempts after its end", n.id, len(n.direct.peers), len(n.direct.attempts))
				}
				if started, ended := len(recorded(n.events, "handoff.attempt.started")), len(recorded(n.events, "handoff.attempt.ended")); started == 0 || started != ended {
					c.Fatalf("%s has %d starts of attempts in its events and %d ends", n.id, started, ended)
				}
				if begun, ended := len(recorded(n.events, "ike.session.established")), len(recorded(n.events, "handoff.session.ended")); begun != ended {
					c.Fatalf("%s has %d direct sessions in its events and %d ends", n.id, begun, ended)
				}
			}
			if left := bubbled(); len(left) != before {
				c.Fatalf("%d goroutines are left:\n%s\n", len(left)-before, strings.Join(left, "\n\n"))
			}
			for i, count := range []int{m.halfOpen, m.stopped, m.adopted, m.crossed} {
				met[i] += count
			}
		})
		t.Logf("the cases ended %d half-open exchanges and %d attempts, and met %d sessions and %d crossings", met[0], met[1], met[2], met[3])
		if !testing.Short() && slices.Contains(met[:], 0) {
			t.Error("a kind of change was never met, so the property says nothing of it")
		}
	})(t)
}

// waitsForAClose reports whether the last change at end i is still under way
func (m *directModel) waitsForAClose(i int) bool {
	m.guard.Lock()
	defer m.guard.Unlock()
	return m.ends[i].changing
}

// waits reports whether an end asks again by itself
func (m *directModel) waits() bool {
	return slices.ContainsFunc(m.nodes, func(n *directNode) bool {
		n.sessions.mu.Lock()
		defer n.sessions.mu.Unlock()
		_, waits := n.direct.table.Next(n.direct.now())
		return waits
	})
}
