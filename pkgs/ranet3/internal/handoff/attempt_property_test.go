// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package handoff

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// placeNodes are more nodes than there are places and refusals
const placeNodes = 70

// placed is an attempt or a refusal as its holder sees it
type placed struct {
	attempt *Attempt
	node    int
	asked   bool
	// began is when the attempt was asked or its requester proved
	began    time.Duration
	question bool
	pair     bool
	released bool
}

// kept is a session as its holder sees it
type kept struct {
	session *Session
	began   time.Duration
}

// history records the events with one node, from which the model tells when this end may ask
// a time is negative where nothing happened
type history struct {
	failures []time.Duration
	// gone are the answers with an own address this end had no longer, since the last change of the network
	gone []time.Duration
	// sessions are the ones not ended
	sessions []kept
	// dialed is whether this end's was the last dial, and it failed
	dialed                            bool
	refused, proved, demanded, change time.Duration
	// waiting is the first demand that found the delay over and began no attempt yet
	waiting time.Duration
	// changed is the first change of the network that has an attempt to come
	changed time.Duration
}

// since is wait after at, or 0 where at did not happen
func since(at, wait time.Duration) time.Duration {
	if at < 0 {
		return 0
	}
	return at + wait
}

// stands is when the last refusal and the last place of the other end are over
func (h history) stands() time.Duration {
	return max(since(h.refused, 62*time.Second), since(h.proved, 22*time.Second))
}

// passes is when the delay after events at times is over
func passes(times []time.Duration) time.Duration {
	if len(times) == 0 {
		return 0
	}
	delay := 62 * time.Second
	for n := 1; n < len(times); n++ {
		if times[n]-times[n-1] < time.Hour {
			delay = min(2*delay, 1200*time.Second)
		} else {
			delay = 62 * time.Second
		}
	}
	return times[len(times)-1] + delay
}

// opens is when a demand can begin an attempt again
func (h history) opens() time.Duration {
	delayed := passes(h.failures)
	if h.dialed && delayed > 0 {
		delayed += 30 * time.Second
	}
	return max(delayed, passes(h.gone), h.stands())
}

// idle is whether the table can do without what it knows of a node that has no place
func (h history) idle(now time.Duration) bool {
	for _, times := range [][]time.Duration{h.failures, h.gone} {
		if len(times) > 0 && now-times[len(times)-1] < time.Hour {
			return false
		}
	}
	return len(h.sessions) == 0 && !h.counts(now) && now >= h.stands() && now >= since(h.change, 10*time.Second)
}

// due is when an attempt begins if a demand counts then, or never
func (h history) due() time.Duration {
	at := never
	if h.waiting >= 0 {
		at = h.waiting
		if h.dialed {
			at += 10 * time.Second
		}
	}
	if h.changed >= 0 {
		at = min(at, max(h.changed, since(h.change, 10*time.Second)))
	}
	return max(at, h.stands())
}

// counts is whether there was a demand in the last minute
func (h history) counts(now time.Duration) bool {
	return h.demanded >= 0 && now-h.demanded < time.Minute
}

func TestPlacesProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		self := numbered(placeNodes / 2)
		table := NewTable(self)
		// where the room is for a few, the rest is taken by entries of other nodes that never go
		room := hegel.Draw(ht, hegel.SampledFrom([]int{4, 33, placeNodes, placeNodes}))
		for n := range 1024 - room {
			if room < placeNodes {
				table.node(numbered(placeNodes+n), 0).sessions = 1
			}
		}
		fresh := history{refused: -1, proved: -1, demanded: -1, change: -1, waiting: -1, changed: -1}
		var nodes [placeNodes]history
		for n := range nodes {
			nodes[n] = fresh
		}
		known := make(map[int]bool)
		var held, refusals []*placed
		now := time.Hour

		stands := func(p *placed) bool { return !p.released || !p.asked && now < p.began+10*time.Second }
		with := func(node int) *placed {
			for _, p := range held {
				if p.node == node && stands(p) {
					return p
				}
			}
			return nil
		}
		check := func() {
			held = slices.DeleteFunc(held, func(p *placed) bool { return !stands(p) })
			refusals = slices.DeleteFunc(refusals, func(p *placed) bool { return p.released })
			seen := make(map[int]bool)
			for _, p := range held {
				if seen[p.node] {
					ht.Fatal(fmt.Errorf("two places for node %d at %v", p.node, now))
				}
				seen[p.node] = true
			}
			if len(held) > 32 || len(refusals) > 32 {
				ht.Fatal(fmt.Errorf("%d places and %d refusals at %v", len(held), len(refusals), now))
			}
			table.clear(now)
			if len(table.places) != len(held) || table.refusals != len(refusals) {
				ht.Fatal(fmt.Errorf("the table holds %d places and %d refusals at %v, want %d and %d", len(table.places), table.refusals, now, len(held), len(refusals)))
			}
		}
		// enter has call use the entry of node, and returns whether there is one
		// an entry goes only for another one of a full table, and only where nothing is lost with it
		enter := func(node int, call func()) bool {
			idle := func(n int) bool { return with(n) == nil && nodes[n].idle(now) }
			full := !known[node] && len(known) >= room
			fits := !full
			for n := range known {
				fits = fits || idle(n)
			}
			call()
			for n := range known {
				if table.nodes[numbered(n)] == nil {
					if !full || !idle(n) {
						ht.Fatal(fmt.Errorf("the entry of node %d goes at %v with %+v", n, now, nodes[n]))
					}
					full = false
					nodes[n] = fresh
					delete(known, n)
				}
			}
			if got := table.nodes[numbered(node)] != nil; got != fits || len(table.nodes) > 1024 {
				ht.Fatal(fmt.Errorf("node %d has an entry at %v: %t, want %t among %d", node, now, got, fits, len(table.nodes)))
			}
			if fits {
				known[node] = true
			}
			return fits
		}
		ask := func() {
			check()
			for a := table.Ask(now, always); a != nil; a = table.Ask(now, always) {
				node := 0
				for numbered(node) != a.Node {
					node++
				}
				h := &nodes[node]
				if now < h.due() || !h.counts(now) {
					ht.Fatal(fmt.Errorf("asks node %d at %v after %+v", node, now, *h))
				}
				if p := with(node); p != nil {
					ht.Fatal(fmt.Errorf("asks node %d at %v beside %+v", node, now, *p))
				}
				if h.changed >= 0 {
					h.change = now
				}
				h.waiting, h.changed = -1, -1
				held = append(held, &placed{attempt: a, node: node, asked: true, began: now})
				check()
			}
			for n := range nodes {
				if h := nodes[n]; now >= h.due() && h.counts(now) && with(n) == nil && len(held) < 32 {
					ht.Fatal(fmt.Errorf("asks nothing of node %d at %v after %+v", n, now, h))
				}
			}
		}
		admit := func(node int, configured bool) {
			want := Addresses
			own := with(node)
			var a, ended *Attempt
			entered := enter(node, func() { a, ended = table.Admit(numbered(node), configured, now) })
			gives := own != nil && own.asked && node < placeNodes/2
			switch {
			case configured:
				want = ConfiguredSession
			case gives:
			case !entered || own != nil || len(held) >= 32:
				want = Busy
			}
			// a full table does not keep the proof of a node without an entry
			if entered {
				nodes[node].proved = now
			}
			if want != Addresses && len(refusals) == 32 {
				if a != nil || ended != nil {
					ht.Fatal(fmt.Errorf("a refusal past the limit waits at %v", now))
				}
				return
			}
			if a == nil || a.Answer != want {
				ht.Fatal(fmt.Errorf("node %d at %v got %+v, want %d", node, now, a, want))
			}
			p := &placed{attempt: a, node: node, began: now}
			if want != Addresses {
				refusals = append(refusals, p)
				return
			}
			if gives {
				if ended != nil && ended != own.attempt {
					ht.Fatal(fmt.Errorf("ended %+v, which is not this end's attempt", ended))
				}
				held = slices.DeleteFunc(held, func(p *placed) bool { return p == own })
				table.Release(own.attempt)
			}
			// a demand that waits for its time does not outlast the other end's attempt
			nodes[node].waiting = -1
			held = append(held, p)
		}
		// pair has p find its addresses on a host, and tells the model
		pair := func(p *placed, own, peer Host) {
			h, over := &nodes[p.node], p.attempt.over
			if !p.asked {
				_, ok := table.Choose(p.attempt, peer, officeHost.Held)
				p.question, p.pair = p.question || !over, p.pair || ok
				return
			}
			table.Proved(p.attempt, now)
			table.List(p.attempt, officeHost, now)
			h.proved = now
			_, _, ok := table.Accept(p.attempt, own, officeHost.Held[0], peerHost.Held[0], now)
			if p.pair = p.pair || ok; !over && !own.Usable() {
				h.gone = append(h.gone, now)
			}
		}
		// end has p take one of the ways an attempt goes, and tells the model
		end := func(p *placed) {
			h := &nodes[p.node]
			way := hegel.Draw(ht, pbt.Spanning(0, 7))
			if way > 4 && hegel.Draw(ht, hegel.Booleans()) {
				pair(p, officeHost, peerHost)
			}
			over := p.attempt.over
			switch way {
			case 0:
				if p.asked {
					table.Proved(p.attempt, now)
					h.proved = now
				}
				return
			case 1:
				pair(p, officeHost, peerHost)
				return
			case 2:
				pair(p, emptyHost, emptyHost)
			case 3:
				if p.asked {
					table.Refused(p.attempt, now)
					if !over {
						h.refused = now
					}
				}
			case 4:
				table.Cancel(numbered(p.node))
			case 5:
				table.Fail(p.attempt, now)
				if !over && (p.asked || p.question) {
					h.failures = append(h.failures, now)
					if p.pair {
						h.dialed = p.asked
					}
				}
			default:
				session := table.Adopt(p.attempt, false, now)
				if want := !over && p.pair; (session != nil) != want {
					ht.Fatal(fmt.Errorf("the session of %+v is adopted: %t", *p, !want))
				}
				if session != nil {
					h.dialed = false
					h.sessions = append(h.sessions, kept{session, now})
				}
			}
			if hegel.Draw(ht, hegel.Booleans()) {
				table.Release(p.attempt)
				p.released = true
			}
		}

		for node := range hegel.Draw(ht, hegel.SampledFrom([]int{0, 31, 32})) {
			admit(node, false)
		}
		for node := range hegel.Draw(ht, hegel.SampledFrom([]int{0, 31, 32})) {
			admit(node, true)
		}
		// most events are with one lower and one higher name, so that they build on each other
		few := []int{placeNodes/2 - 1, placeNodes/2 + 1}
		for range hegel.Draw(ht, pbt.Spanning(20, 120)) {
			node := hegel.Draw(ht, hegel.OneOf(hegel.SampledFrom(few), hegel.SampledFrom(few), pbt.Spanning(0, placeNodes-1)))
			h := &nodes[node]
			then := now + hegel.Draw(ht, hegel.SampledFrom([]time.Duration{0, time.Second, 5 * time.Second, 12 * time.Second, 20 * time.Minute}))
			if hegel.Draw(ht, hegel.Booleans()) {
				edge := hegel.Draw(ht, hegel.SampledFrom([]time.Duration{
					h.opens(), h.stands(), since(h.change, 10*time.Second), since(h.proved, 10*time.Second), since(h.demanded, time.Minute),
				}))
				then = max(now, edge-hegel.Draw(ht, hegel.SampledFrom([]time.Duration{0, time.Nanosecond})))
			}
			for at, ok := table.Next(now); ok && at < then; at, ok = table.Next(now) {
				now = max(now, at)
				ask()
			}
			now = then
			check()
			switch hegel.Draw(ht, pbt.Spanning(0, 10)) {
			case 0, 1, 2:
				want := Asks
				switch {
				case with(node) != nil:
					want = UnderWay
				case now < h.opens():
					want = Delayed
				}
				var got Want
				entered := enter(node, func() { got = table.Demand(numbered(node), wanted, now) })
				if !entered {
					want = Full
				}
				if got != want {
					ht.Fatal(fmt.Errorf("a demand for node %d at %v came to %d, want %d after %+v", node, now, got, want, *h))
				}
				if !entered {
					break
				}
				if !h.counts(now) {
					h.waiting, h.changed = -1, -1
				}
				h.demanded = now
				if want == Asks && h.waiting < 0 {
					h.waiting = now
				}
			case 3, 4:
				admit(node, false)
			case 5:
				admit(node, true)
			case 6:
				for n := range nodes {
					h := &nodes[n]
					if h.gone = nil; h.counts(now) && h.changed < 0 {
						h.changed = now
					}
				}
				table.Change(officeHost, now)
			case 7, 8:
				if len(held) > 0 {
					p := with(node)
					if p == nil {
						p = held[hegel.Draw(ht, pbt.Spanning(0, len(held)-1))]
					}
					end(p)
				}
			case 9:
				if len(refusals) > 0 {
					p := refusals[hegel.Draw(ht, pbt.Spanning(0, len(refusals)-1))]
					table.Release(p.attempt)
					p.released = true
				}
			case 10:
				if len(h.sessions) == 0 {
					break
				}
				at := hegel.Draw(ht, pbt.Spanning(0, len(h.sessions)-1))
				ended := h.sessions[at]
				h.sessions = slices.Delete(h.sessions, at, at+1)
				how := hegel.Draw(ht, hegel.SampledFrom([]Ending{Dropped, Unused, Used}))
				table.End(ended.session, how, now)
				table.End(ended.session, Unused, now)
				switch {
				case how == Dropped:
				case how == Used && now-ended.began >= 10*time.Minute:
					h.waiting, h.failures = -1, nil
				default:
					h.waiting, h.failures = -1, append(h.failures, now)
				}
			}
			ask()
		}

		for _, p := range slices.Concat(held, refusals) {
			table.Fail(p.attempt, now)
			table.Release(p.attempt)
			p.released = true
		}
		now += 10 * time.Second
		if check(); len(table.places) != 0 || table.refusals != 0 {
			ht.Fatal(fmt.Errorf("%d places and %d refusals are left", len(table.places), table.refusals))
		}
	})
}

// two ends that ask each other at any two times are left with one attempt between them
func TestCrossingProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		ids := [2]identity.Identity{lower, higher}
		tables := [2]*Table{NewTable(lower), NewTable(higher)}
		others := hegel.Draw(ht, pbt.Spanning(0, 31))
		for _, table := range tables {
			for n := range others {
				table.Admit(numbered(n), false, 0)
			}
		}
		var asks, proofs [2]time.Duration
		for i := range ids {
			asks[i] = hegel.Draw(ht, pbt.Spanning(time.Duration(0), 2*time.Second))
			proofs[i] = asks[i] + hegel.Draw(ht, pbt.Spanning(time.Millisecond, 2*time.Second))
		}
		times := slices.Concat(asks[:], proofs[:])
		slices.Sort(times)
		var own [2]*Attempt
		for _, now := range slices.Compact(times) {
			for i, table := range tables {
				if proofs[i] == now && own[i] != nil && !own[i].over {
					arrived, ended := tables[1-i].Admit(ids[i], false, now)
					if ended != nil {
						if !ended.over {
							ht.Fatal(fmt.Errorf("the attempt that gives way goes on"))
						}
						tables[1-i].Release(ended)
					}
					if arrived.Answer == Busy {
						table.Refused(own[i], now)
						table.Release(own[i])
						tables[1-i].Release(arrived)
					}
				}
				if asks[i] == now {
					table.Demand(ids[1-i], wanted, now)
					own[i] = table.Ask(now, always)
				}
			}
		}
		stand := 0
		for i, a := range own {
			if a != nil && !a.over {
				if stand++; tables[1-i].places[ids[i]] == nil || tables[1-i].places[ids[i]].asked {
					ht.Fatal(fmt.Errorf("the attempt of end %d has no place at the other", i))
				}
			}
		}
		if stand != 1 {
			ht.Fatal(fmt.Errorf("%d attempts stand after asks at %v and proofs at %v", stand, asks, proofs))
		}
		for _, table := range tables {
			if len(table.places) != others+1 || table.refusals != 0 {
				ht.Fatal(fmt.Errorf("%d places and %d refusals, want %d and none", len(table.places), table.refusals, others+1))
			}
		}
	})
}
