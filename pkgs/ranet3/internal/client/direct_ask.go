// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// asking begins an attempt whenever the table has one due, until ctx ends
func (d *direct) asking(ctx context.Context) {
	set, timer := d.client.sessions, time.NewTimer(0)
	defer timer.Stop()
	for ctx.Err() == nil {
		set.mu.Lock()
		at, waits := d.table.Next(d.now())
		set.mu.Unlock()
		if waits && at <= d.now() {
			d.begin(ctx)
			continue
		}
		timer.Stop()
		if waits {
			timer.Reset(at - d.now())
		}
		select {
		case <-ctx.Done():
		case destination := <-d.demands:
			d.demand(destination)
		case <-d.wake:
		case <-timer.C:
		}
	}
}

// elsewhere reports whether the trust document gives address to another node
func (c *Client) elsewhere(address netip.Addr) bool {
	view := c.serving.Load()
	owner, ok := view.index.Owner(address)
	return ok && owner != view.cfg.Node
}

// demand counts traffic of this host to destination, where one other node holds it alone and the two can prove themselves to each other
func (d *direct) demand(destination netip.Addr) {
	x := d.client.index()
	owner, ok := ownerOf(x, destination)
	if !ok || owner == d.self() || !d.proves(x, owner) {
		return
	}
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	// a document that came since may have dropped owner from the table, and the traffic comes again
	if d.client.index() == x {
		d.table.Demand(owner, destination, d.now())
	}
}

// begin starts the next attempt that is due with a node no session is held with
func (d *direct) begin(ctx context.Context) {
	// the links are read last and at most once, since a node is due each second beside a session, and many are at once after a change of the network
	reaches, set := sync.OnceValue(func() bool {
		host := d.linked(d.client.networkState())
		return host.Usable() || len(d.observersLocked(host)) > 0
	}), d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	x := d.client.index()
	next := d.table.Ask(d.now(), func(node identity.Identity) bool {
		// a change of the network asks for a demand that an older document allowed
		return !set.shut && !set.configured(node) && set.live[directPath(node, d.self())] == nil && d.proves(x, node) && reaches()
	})
	if next == nil {
		return
	}
	// the end of ctx comes to it through stop as well
	attempt, end := context.WithCancel(context.WithoutCancel(ctx))
	a := &directAttempt{Attempt: next, asks: true, running: attempt, end: end, settled: make(chan struct{})}
	d.attempts[next] = a
	d.working.Go(func() { d.ask(ctx, attempt, a) })
}

// ask runs a at the end that asks, up to the end of the session it leads to
func (d *direct) ask(ctx, attempt context.Context, a *directAttempt) {
	settle := sync.OnceFunc(func() { close(a.settled); a.end() })
	defer settle()
	x := d.client.index()
	local, here := endpointOf(x, d.self())
	remote, there := endpointOf(x, a.Node)
	routed := d.routed(x, a.Node)
	set := d.client.sessions
	set.mu.Lock()
	switch {
	case !here || !there:
		d.stop(a, byForbidden)
	case len(routed) == 0:
		d.stop(a, byNoRoute)
	default:
		a.other = d.table.Pick(a.Attempt, routed)
		a.own, _ = d.near(x, a.other)
		d.starts(a)
	}
	own, other := a.own, a.other
	set.mu.Unlock()
	if !other.IsValid() {
		d.release(a)
		return
	}
	a.observed = d.observes(attempt)
	exchanging, done := context.WithTimeout(attempt, answerWait)
	defer done()
	exchange, err := ike.InitiateContext(exchanging, d.dialing(a, d.overlay(other), local, remote, transport.Pair{Local: own, Remote: netip.AddrPortFrom(other, transport.OverlayPort)}, nil))
	if err != nil {
		slog.Debug("no exchange with a node this host's traffic goes to", "peer", a.Node, "address", other, "err", err)
		d.unrouted(a, err)
		d.release(a)
		return
	}
	set.mu.Lock()
	a.exchange, a.local, a.remote = exchange, nil, nil
	// before what can still end the attempt, since the other end has a place for it from here on
	d.table.Proved(a.Attempt, d.now())
	set.mu.Unlock()
	d.working.Go(func() { d.await(ctx, attempt, a) })
	pair, key, err := d.learn(exchanging, a)
	if err != nil {
		slog.Debug("an exchange led to no pair of addresses", "peer", a.Node, "err", err)
		return
	}
	dialing, done := context.WithTimeout(attempt, linkDial)
	defer done()
	cfg := d.dialing(a, d.client.hub, local, remote, pair, &key)
	cfg.SourceHeld = func() bool { return d.sourceHeld(a) }
	var sess *ike.Session
	err = d.insists(dialing, a, func() (err error) {
		sess, err = ike.InitiateContext(dialing, cfg)
		return err
	})
	if err != nil {
		d.refused(a, err)
		slog.Debug("a dial led to no session", "peer", a.Node, "err", err)
		return
	}
	d.serve(ctx, a, sess, local, remote, true, settle)
}

// routed is the addresses of node an exchange can go to, over an ordinary route and from an address of this node
func (d *direct) routed(x *trustdoc.Index, node identity.Identity) []netip.Addr {
	return slices.DeleteFunc(addressesOf(x, node), func(to netip.Addr) bool {
		_, err := d.carrier(to)
		_, ok := d.near(x, to)
		return err != nil || !ok
	})
}

// unrouted stops a where its exchange ended with err since a message found no route, whatever became of the route after one that left
// IKE repeats a question whose send failed and in the end says of none why, so pass keeps that
func (d *direct) unrouted(a *directAttempt, err error) {
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	if a.stranded || errors.Is(err, errNoRoute) {
		d.stop(a, byNoRoute)
	}
}

// near is the address of this node an exchange with the one at to comes from
func (d *direct) near(x *trustdoc.Index, to netip.Addr) (netip.Addr, bool) {
	mine := addressesOf(x, d.self())
	at := slices.IndexFunc(mine, func(own netip.Addr) bool { return own.Is4() == to.Is4() })
	if at < 0 {
		return netip.Addr{}, false
	}
	return mine[at], true
}

// overlay is the hub of address's family
func (d *direct) overlay(address netip.Addr) *transport.Hub {
	if address.Is4() {
		return d.ipv4.Hub
	}
	return d.ipv6.Hub
}

// dialing configures a handshake of a on hub, that of an exchange where tag is nil and else the one it leads to
func (d *direct) dialing(a *directAttempt, hub *transport.Hub, local, remote identity.Identity, pair transport.Pair, tag *ike.TagKey) ike.PeerConfig {
	return ike.PeerConfig{
		Hub:            hub,
		Pair:           pair,
		Local:          local,
		Remote:         remote,
		Authority:      d.authority(a),
		RekeyTiming:    d.client.config().Crypto().Timing(),
		Suites:         d.client.suites,
		Events:         d.event,
		Budget:         d.budget,
		InitialContact: d.contact,
		Tag:            tag,
		LinkExchange:   tag == nil,
	}
}

// learn asks the other end of a's exchange for its address on a link the two share or else its public one, and returns the pair to dial there
func (d *direct) learn(ctx context.Context, a *directAttempt) (transport.Pair, ike.TagKey, error) {
	fail := func(err error) (transport.Pair, ike.TagKey, error) { return transport.Pair{}, ike.TagKey{}, err }
	select {
	case <-a.observed:
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	set, network := d.client.sessions, d.client.networkState()
	whole := d.whole(d.client.serving.Load(), network)
	whole.Outer = d.outers(whole, network)
	set.mu.Lock()
	// the list in force by now decides, and one that comes later finds the interfaces the question names
	var listed []netip.AddrPort
	for _, address := range d.table.List(a.Attempt, without(whole, d.excludes), d.now()) {
		listed = append(listed, netip.AddrPortFrom(address, d.client.config().Link.Port))
	}
	listed = append(listed, a.ListPublic()...)
	if len(listed) == 0 && len(d.observersLocked(whole)) == 0 {
		// there was one as the attempt began, so it went or the list came since. An attempt that is over by now has its reason
		why := byLostAddress
		if whole.Usable() {
			why = byForbidden
		}
		d.stop(a, why)
	}
	set.mu.Unlock()
	if len(listed) == 0 {
		return fail(errors.New("no address to name"))
	}
	answer, key, err := a.exchange.AskLink(ctx, listed)
	if err != nil {
		d.unrouted(a, err)
		return fail(err)
	}
	host := d.host()
	set.mu.Lock()
	defer set.mu.Unlock()
	switch answer.Result {
	case ike.LinkPair:
	case ike.LinkConfiguredSession, ike.LinkBusy:
		d.table.Refused(a.Attempt, d.now())
		d.stop(a, byRefusal)
		return fail(errors.New("the other end holds a session or an attempt already"))
	default:
		return fail(fmt.Errorf("the other end names no address, result %d", answer.Result))
	}
	if a.why != notStopped {
		return fail(errAttemptOver)
	}
	if own := answer.Asker.Addr(); d.excludesHolder(own) {
		d.stop(a, byForbidden)
		return fail(fmt.Errorf("%s matches the interface that has %s", config.DirectExcludeKey, own))
	}
	var chosen handoff.Meeting
	var lost, ok bool
	x := d.client.index()
	if signsAddress(x, a.Node, answer.Answerer) {
		chosen.Pair, lost, ok = d.table.Accept(a.Attempt, host, answer.Asker.Addr(), answer.Answerer.Addr(), d.now())
	}
	if !ok && !lost && nameable(x, host, a.Node, answer.Answerer) {
		chosen, lost, ok = d.table.AcceptPublic(a.Attempt, host, answer.Asker, answer.Answerer, d.now())
	}
	if lost {
		d.stop(a, byLostAddress)
	}
	if !ok {
		return fail(fmt.Errorf("%s may not name %s for %s", a.Node, answer.Answerer, answer.Asker))
	}
	pair, err := d.pair(a, chosen, answer.Answerer.Port())
	return pair, key, err
}
