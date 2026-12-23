// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// answering configures a responder of this node at hub, whose requests come in family
// both ends go by one endpoint whatever family their hub is of, so each counts as one of the hub's
func (d *direct) answering(hub *transport.Hub, family ike.Family) ike.ResponderConfig {
	cfg := d.client.config()
	local := cfg.LocalFamilies()
	for id := range local {
		local[id] = family
	}
	return ike.ResponderConfig{
		Hub:            hub,
		Local:          local,
		Trust:          directTrust{d, family},
		RekeyTiming:    cfg.Crypto().Timing(),
		Suites:         d.client.suites,
		Events:         d.event,
		Budget:         d.budget,
		InitialContact: d.contact,
	}
}

// directTrust is the trust of a responder answering configures
type directTrust struct {
	d      *direct
	family ike.Family
}

func (t directTrust) Keys(id identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	x := t.d.client.index()
	if _, err := x.Keys(id); err != nil {
		return nil, 0, err
	}
	return ownKeys(x, id.Node()), t.family, nil
}

// answers reports whether source is an overlay address of another node, and each of the two can prove itself to the other
func (d *direct) answers(source netip.Addr) bool {
	x := d.client.index()
	owner, ok := ownerOf(x, source)
	return ok && owner != d.self() && d.proves(x, owner)
}

// exchanges takes the exchange a first message from one address to another begins, or none
// it counts against the owner of from, since the name of its sender comes later, and the document can have changed since answers
func (d *direct) exchanges(ctx context.Context, from, to netip.Addr, end context.CancelFunc) *ike.HalfOpen {
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	owner, _ := ownerOf(d.client.index(), from)
	if set.shut || !d.owns(to) || !d.answers(from) {
		return nil
	}
	if !d.limit.Take(owner, d.now()) {
		d.counted.limited++
		return nil
	}
	a := &directAttempt{Attempt: &handoff.Attempt{Node: owner, Answer: handoff.Busy}, end: end, own: to, other: from}
	d.attempts[a.Attempt] = a
	return &ike.HalfOpen{
		Authority: d.authority(a),
		Accepted:  func(sess *ike.Session, _ ike.Accepted) { d.arrived(ctx, a, sess) },
		Failed: func() {
			set.mu.Lock()
			defer set.mu.Unlock()
			delete(d.attempts, a.Attempt)
		},
	}
}

// arrived takes the exchange of a, whose peer proved to be the node its address is of
// one that nothing is to answer closes at once and without a Delete, whose wait nothing would bound
func (d *direct) arrived(ctx context.Context, a *directAttempt, sess *ike.Session) {
	set := d.client.sessions
	set.mu.Lock()
	delete(d.attempts, a.Attempt)
	a.exchange, a.local, a.remote = sess, nil, nil
	var taken *handoff.Attempt
	var attempt context.Context
	if a.why == notStopped && ctx.Err() == nil && d.stands(d.client.index(), sess, a.Node, a.own, a.other) == nil {
		// with no refusal left the table takes none, and this node turned it away all the same
		if taken, _ = d.table.Admit(a.Node, set.configured(a.Node), d.now()); taken == nil {
			d.counted.results[resultTurnedAway]++
		}
	}
	if taken != nil {
		if taken.Answer == handoff.Addresses {
			// one of this end with the node, over already or not, has no place any more
			for _, own := range d.attempts {
				if own.Node == a.Node && own.Answer == handoff.Addresses {
					d.stop(own, byCrossing)
				}
			}
		}
		attempt, a.end = context.WithCancel(context.WithoutCancel(ctx))
		a.running = attempt
		a.Attempt, d.attempts[taken] = taken, a
		if taken.Answer == handoff.Addresses {
			d.starts(a)
		}
	}
	set.mu.Unlock()
	if taken == nil {
		discard(sess)
		return
	}
	if taken.Answer == handoff.Addresses {
		a.observed = d.observes(attempt)
	}
	sess.AnswerLink(func(question ike.LinkQuestion) ike.LinkAnswer { return d.answer(ctx, attempt, a, question) })
	d.working.Go(func() { d.await(ctx, attempt, a) })
}

// answer picks a pair of link or public addresses for the question of a's exchange and expects the dial it leads to until attempt ends
func (d *direct) answer(ctx, attempt context.Context, a *directAttempt, question ike.LinkQuestion) ike.LinkAnswer {
	switch a.Answer {
	case handoff.ConfiguredSession:
		return ike.LinkAnswer{Result: ike.LinkConfiguredSession}
	case handoff.Busy:
		return ike.LinkAnswer{Result: ike.LinkBusy}
	}
	select {
	case <-a.observed:
	case <-attempt.Done():
	}
	refused := ike.LinkAnswer{Result: ike.LinkRefused}
	host, set := d.host(), d.client.sessions
	set.mu.Lock()
	if a.why != notStopped {
		defer set.mu.Unlock()
		return a.refusal()
	}
	x := d.client.index()
	listed := slices.DeleteFunc(slices.Clone(question.Listed), func(address netip.AddrPort) bool { return !signsAddress(x, a.Node, address) })
	public := slices.DeleteFunc(slices.Clone(question.Listed), func(address netip.AddrPort) bool { return !nameable(x, host, a.Node, address) })
	// the exchange follows its peer nowhere, not even to another address of its node
	if question.From.Addr() != a.other || d.stands(x, a.exchange, a.Node, a.own, a.other) != nil || len(listed)+len(public) == 0 {
		set.mu.Unlock()
		return refused
	}
	addresses := make([]netip.Addr, len(listed))
	for i, address := range listed {
		addresses[i] = address.Addr()
	}
	chosen, ok := d.table.Meet(a.Attempt, host, addresses, public, d.now())
	if !ok {
		set.mu.Unlock()
		return ike.LinkAnswer{Result: ike.LinkNoneShared}
	}
	own, remote := chosen.Own, chosen.Other
	if !own.IsValid() {
		own, remote = netip.AddrPortFrom(chosen.Local, d.client.config().Link.Port), listed[slices.Index(addresses, chosen.Remote)]
	}
	pair, err := d.pair(a, chosen, remote.Port())
	set.mu.Unlock()
	if err != nil {
		return refused
	}
	cfg := d.answering(d.client.hub, linkFamily(chosen.Pair))
	cfg.Authority, cfg.SourceHeld, cfg.Excluded = d.authority(a), func() bool { return d.sourceHeld(a) }, d.excludesAt
	responder, err := ike.NewResponder(cfg)
	if err != nil {
		return refused
	}
	var link *ike.Attempt
	err = d.insists(attempt, a, func() (err error) {
		link, err = responder.Attempt(pair, question.Key)
		return err
	})
	if err != nil {
		slog.Debug("no attempt between the two addresses", "peer", a.Node, "err", err)
		d.refused(a, err)
		return refused
	}
	settled := make(chan struct{})
	set.mu.Lock()
	a.settled = settled
	set.mu.Unlock()
	settle := sync.OnceFunc(func() { close(settled) })
	d.working.Go(func() {
		defer settle()
		sess, accepted, err := link.Serve(attempt)
		if err != nil {
			slog.Debug("an attempt led to no session", "peer", a.Node, "err", err)
			d.refused(a, err)
			return
		}
		d.serve(ctx, a, sess, accepted.Local, accepted.Peer, false, settle)
	})
	// once more, since something can have stopped a after the choice, and what does after this look has the other end dial once in vain
	set.mu.Lock()
	defer set.mu.Unlock()
	if a.why != notStopped {
		return a.refusal()
	}
	return ike.LinkAnswer{Result: ike.LinkPair, Asker: remote, Answerer: own}
}

// refusal is the answer to the question of a once something stopped it, of which a configured session alone is no failure at the end that asks
// the set's mu is held
func (a *directAttempt) refusal() ike.LinkAnswer {
	if a.why == byConfigured {
		return ike.LinkAnswer{Result: ike.LinkConfiguredSession}
	}
	return ike.LinkAnswer{Result: ike.LinkRefused}
}

func linkFamily(pair handoff.Pair) ike.Family {
	if pair.Local.Is4() {
		return ike.IPv4
	}
	return ike.IPv6
}
