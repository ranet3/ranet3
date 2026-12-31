// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// observers is the configured sessions with peers beyond the networks of host that say where they see this host
// a host on no network of the peer's family, or on those of excluded interfaces alone, has none, since what it asks then spends the one question its session has for a while
func (d *direct) observers(host handoff.Host) []*ike.Session {
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	return d.observersLocked(host)
}

// observersLocked is observers for a caller that holds the set's mu
func (d *direct) observersLocked(host handoff.Host) (observers []*ike.Session) {
	network := d.client.networkState()
	// the network watch lists each interface that is up, one without an address too, as the loopback mostly is
	leaves := func(links []kernel.Link) bool {
		return slices.ContainsFunc(links, func(link kernel.Link) bool { return len(link.Prefixes) > 0 && !d.excludes(link.Name) })
	}
	ipv4, ipv6 := leaves(network.IPv4.Links), leaves(network.IPv6.Links)
	for _, live := range d.client.sessions.live {
		if live.direct != nil || !live.session.Announced() {
			continue
		}
		endpoint := live.session.Mux().Endpoint()
		if endpoint == nil {
			continue
		}
		address := endpoint.AddrPort().Addr().Unmap()
		if host.Public(address) && (address.Is4() && ipv4 || address.Is6() && ipv6) {
			observers = append(observers, live.session)
		}
	}
	return observers
}

// observes asks up to outerObservers of them in each family, and returns a channel that closes once each answered or seenWait is over
// which ones is the map's choice, so that one that does not answer is not asked each time
func (d *direct) observes(ctx context.Context) <-chan struct{} {
	var asked []seenAsker
	var count [2]int
	for _, session := range d.observers(d.host()) {
		family := 0
		if session.Mux().Endpoint().AddrPort().Addr().Unmap().Is6() {
			family = 1
		}
		if count[family]++; count[family] <= outerObservers {
			asked = append(asked, session)
		}
	}
	return d.told(ctx, asked)
}

// told asks each of asked by itself, so that one that does not answer keeps no other from being asked again
func (d *direct) told(ctx context.Context, asked []seenAsker) <-chan struct{} {
	done := make(chan struct{})
	d.working.Go(func() {
		defer close(done)
		waiting, end := context.WithTimeout(ctx, seenWait)
		defer end()
		var answers sync.WaitGroup
		for _, session := range asked {
			answers.Go(func() { tells(waiting, session) })
		}
		answers.Wait()
	})
	return done
}

// tells asks session where its peer sees this host, again and again while it holds the question back, and returns once the peer answered or ctx is over
func tells(ctx context.Context, session seenAsker) {
	for {
		ask := session.AskSeen(ctx)
		if !ask.Started() && ask.NotAsked != ike.SeenOutstanding && ask.NotAsked != ike.SeenHeld {
			return
		}
		// the probe after a change of the network is a question that holds this one back
		var again <-chan time.Time
		if !ask.Started() {
			again = time.After(outerRetry)
		}
		select {
		case <-ask.Answered:
			return
		case <-ctx.Done():
			return
		case <-again:
		}
	}
}

// outers is the last address of each family that an observer saw this host at since the network last changed and that another host can reach, from a local address that an interface holds and none that link.direct.exclude matches does
// an address that twiceHeld rules out has none, since its attempt would end at once
func (d *direct) outers(host handoff.Host, network kernel.NetworkState) []handoff.Outer {
	links := [2][]kernel.Link{network.IPv4.Links, network.IPv6.Links}
	var last [2]handoff.Outer
	var told [2]time.Time
	for _, session := range d.observers(host) {
		nat, seen := session.SeenState()
		// NAT64 has a peer see an IPv4 address of a host that reaches it from an IPv6 one
		if nat == ike.NATUnknown || !seen.Local.IsValid() || seen.Local.Addr().Is4() != seen.Address.Addr().Is4() {
			continue
		}
		family := 0
		if seen.Local.Addr().Is6() {
			family = 1
		}
		// what the observer saw does not tell by which of several holders the datagrams left
		var holders []string
		for _, link := range links[family] {
			if slices.ContainsFunc(link.Prefixes, func(prefix netip.Prefix) bool { return prefix.Addr() == seen.Local.Addr() }) {
				holders = append(holders, link.Name)
			}
		}
		if len(holders) > 0 && host.Reachable(seen.Address) && !slices.ContainsFunc(holders, d.excludes) && !d.twiceHeld(network.IPv4, seen.Local.Addr()) && seen.At.After(told[family]) {
			last[family], told[family] = handoff.Outer{Address: seen.Address, Link: holders[0], Local: seen.Local}, seen.At
		}
	}
	return slices.DeleteFunc(last[:], func(outer handoff.Outer) bool { return !outer.Address.IsValid() })
}

// networksOf is every network the links of network are on, with the far ends of those between two hosts
func networksOf(network kernel.NetworkState) (networks []netip.Prefix) {
	for _, link := range slices.Concat(network.IPv4.Links, network.IPv6.Links) {
		networks = append(append(networks, link.Prefixes...), link.Peers...)
	}
	return networks
}

// nameable reports whether node, which proved itself, may name address though no link leads there
// no trust document signs the port a NAT picks, and one below leastPublicPort belongs to a service of the host there
func nameable(x *trustdoc.Index, host handoff.Host, node identity.Identity, address netip.AddrPort) bool {
	return host.Public(address.Addr()) && (address.Port() >= leastPublicPort || signsAddress(x, node, address))
}

// interfaceFor is the interface called name that a direct session can leave from, on a link or beyond it
func (d *direct) interfaceFor(name string, beyond bool) (*net.Interface, bool) {
	if !beyond {
		return linkInterface(d.interfaceOf, name)
	}
	iface, err := d.interfaceOf(name)
	return iface, err == nil && iface.Flags&net.FlagUp != 0
}

// insists has begin send the first datagram of a, and again for up to cutWait where a goes to a public address and this host refuses that from an address it holds
// on darwin a mesh route can hold the public address until the pass that meets woke has cut it out
func (d *direct) insists(ctx context.Context, a *directAttempt, begin func() error) error {
	over := time.After(cutWait)
	for {
		err := begin()
		if !a.outer.IsValid() || !errors.Is(err, transport.ErrSourceRefused) || !d.sourceHeld(a) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-over:
			return err
		case <-time.After(cutRetry):
		}
	}
}

// meets records that a goes to a public address, and has the reconciler keep that one out of the mesh's routes where nothing else does, as on darwin
// the set's mu is held
func (d *direct) meets(a *directAttempt, meeting handoff.Meeting) {
	a.outer = meeting.Own
	d.client.noteDialed(a.running, meeting.Other.Addr().AsSlice())
	d.counted.public++
	d.client.events.Emit("handoff.public.chosen", directPath(a.Node, d.self()), slog.String("role", ikeRole(a.asks)),
		slog.String("own", meeting.Own.String()), slog.String("other", meeting.Other.String()))
}
