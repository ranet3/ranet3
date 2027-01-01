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
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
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
	usable, set := sync.OnceValue(func() bool { return d.host().Usable() }), d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	x := d.client.index()
	next := d.table.Ask(d.now(), func(node identity.Identity) bool {
		// a change of the network asks for a demand that an older document allowed
		return !set.shut && !set.configured(node) && set.live[directPath(node, d.self())] == nil && d.proves(x, node) && usable()
	})
	if next == nil {
		return
	}
	// the end of ctx comes to it through stop as well
	attempt, end := context.WithCancel(context.WithoutCancel(ctx))
	a := &directAttempt{Attempt: next, asks: true, end: end, settled: make(chan struct{})}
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
	mine := d.announced(x)
	routed := d.routed(x, a.Node, mine)
	set := d.client.sessions
	set.mu.Lock()
	switch {
	case !here || !there:
		d.stop(a, byForbidden)
	case len(routed) == 0:
		d.stop(a, byNoRoute)
	default:
		a.other = d.table.Pick(a.Attempt, routed)
		a.own, _ = near(mine, a.other)
		d.starts(a)
	}
	own, other := a.own, a.other
	set.mu.Unlock()
	if !other.IsValid() {
		d.release(a)
		return
	}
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
	set.mu.Unlock()
	d.working.Go(func() { d.await(ctx, attempt, a) })
	pair, key, err := d.learn(exchanging, a)
	if err != nil {
		slog.Debug("an exchange led to no address on a link", "peer", a.Node, "err", err)
		return
	}
	dialing, done := context.WithTimeout(attempt, linkDial)
	defer done()
	cfg := d.dialing(a, d.client.hub, local, remote, pair, &key)
	cfg.SourceHeld = func() bool { return d.sourceHeld(a) }
	sess, err := ike.InitiateContext(dialing, cfg)
	if err != nil {
		d.refused(a, err)
		slog.Debug("a dial on the link led to no session", "peer", a.Node, "err", err)
		return
	}
	d.serve(ctx, a, sess, local, remote, true, settle)
}

// announced is the addresses of this node that it announces as host routes without a source, the only ones the other end answers to, in the order of its record
func (d *direct) announced(x *trustdoc.Index) []netip.Addr {
	routes := d.speaker.Originated()
	return slices.DeleteFunc(addressesOf(x, d.self()), func(own netip.Addr) bool {
		return !slices.Contains(routes, babel.OriginatedRoute{Destination: netip.PrefixFrom(own, own.BitLen())})
	})
}

// routed is the addresses of node an exchange can go to, over an ordinary route and from one of mine
func (d *direct) routed(x *trustdoc.Index, node identity.Identity, mine []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(addressesOf(x, node), func(to netip.Addr) bool {
		_, err := d.carrier(to)
		_, ok := near(mine, to)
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

// near is the one of mine an exchange with the one at to comes from
func near(mine []netip.Addr, to netip.Addr) (netip.Addr, bool) {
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

// dialing configures a handshake of a on hub, that of an exchange where tag is nil and else the one on the link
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

// learn asks the other end of a's exchange for its address on a link the two share, and returns the pair to dial there
func (d *direct) learn(ctx context.Context, a *directAttempt) (transport.Pair, ike.TagKey, error) {
	fail := func(err error) (transport.Pair, ike.TagKey, error) { return transport.Pair{}, ike.TagKey{}, err }
	set, whole := d.client.sessions, d.whole(d.client.serving.Load())
	set.mu.Lock()
	// the list in force by now decides, and one that comes later finds the interfaces the question names
	addresses := d.table.List(a.Attempt, without(whole, d.excludes), d.now())
	if len(addresses) == 0 {
		// there was one as the attempt began, so it went or the list came since. An attempt that is over by now has its reason
		why := byLostAddress
		if whole.Usable() {
			why = byForbidden
		}
		d.stop(a, why)
	}
	set.mu.Unlock()
	if len(addresses) == 0 {
		return fail(errAttemptOver)
	}
	listed, port := make([]netip.AddrPort, len(addresses)), d.client.config().Link.Port
	for i, address := range addresses {
		listed[i] = netip.AddrPortFrom(address, port)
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
	if !signsAddress(d.client.index(), a.Node, answer.Answerer) {
		return fail(fmt.Errorf("the trust document gives %s no endpoint with the port of %s", a.Node, answer.Answerer))
	}
	if own := answer.Asker.Addr(); d.excludesHolder(own) {
		d.stop(a, byForbidden)
		return fail(fmt.Errorf("%s matches the interface that has %s", config.DirectExcludeKey, own))
	}
	chosen, lost, ok := d.table.Accept(a.Attempt, host, answer.Asker.Addr(), answer.Answerer.Addr(), d.now())
	if lost {
		d.stop(a, byLostAddress)
	}
	if !ok {
		return fail(fmt.Errorf("no link of this host has %s and %s", answer.Asker, answer.Answerer))
	}
	pair, err := d.pair(a, chosen, answer.Answerer.Port())
	return pair, key, err
}
