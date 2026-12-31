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

var (
	// sharedSpace is the addresses between a carrier's NAT and its customers, RFC 6598
	sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
	// globalIPv6 is all that IANA assigns unicast addresses from, without the IPv4-mapped ones and the well-known prefix of NAT64, RFC 6052
	// an operator's own prefix for NAT64 can lie in it
	globalIPv6 = netip.MustParsePrefix("2000::/3")
)

// Outer is the address and port a peer saw datagrams of this host come from, with the interface and the address and port they leave from.
type Outer struct {
	Address netip.AddrPort
	Link    string
	Local   netip.AddrPort
}

// Meeting is a pair with the address and port each end has toward the other, which are invalid where a link joins the two.
type Meeting struct {
	Pair
	Own, Other netip.AddrPort
}

// global reports whether address can be one host's on the whole Internet
func (h Host) global(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.IsPrivate() && !sharedSpace.Contains(address) &&
		(address.Is4() || globalIPv6.Contains(address)) &&
		!slices.ContainsFunc(h.Overlay, func(p netip.Prefix) bool { return p.Contains(address) })
}

// Public reports whether address is beyond every network this host is on, where a node may name one that no trust document signs.
func (h Host) Public(address netip.Addr) bool {
	return h.global(address) && !slices.Contains(h.Held, address) &&
		!slices.ContainsFunc(h.Near, func(p netip.Prefix) bool { return p.Contains(address) })
}

// Reachable reports whether another host can send to seen, where a peer saw this one.
func (h Host) Reachable(seen netip.AddrPort) bool { return seen.Port() != 0 && h.global(seen.Addr()) }

// outers is the outer addresses of this host that another one can reach
func (h Host) outers() []Outer {
	return slices.DeleteFunc(slices.Clone(h.Outer), func(o Outer) bool { return !h.Reachable(o.Address) })
}

// publicLimit is when each attempt of the last publicWindow at a public address began, by the node it is with, whichever end asked.
// That node proved itself in the exchange, from whatever address.
// Time alone takes one away, so no change of the network, no session and no trust document gives a node another attempt.
// It is in memory alone, so a daemon that starts again counts from none.
type publicLimit map[identity.Identity][]time.Duration

func (l publicLimit) count(id identity.Identity, now time.Duration) (count int) {
	for _, at := range l[id] {
		if now-at < publicWindow {
			count++
		}
	}
	return count
}

// left reports whether id gets another attempt, which no node does that a full table does not know
func (l publicLimit) left(id identity.Identity, now time.Duration) bool {
	if l[id] == nil && len(l) >= maxNodes {
		maps.DeleteFunc(l, func(other identity.Identity, _ []time.Duration) bool { return l.count(other, now) == 0 })
		if len(l) >= maxNodes {
			return false
		}
	}
	return l.count(id, now) < publicAttempts
}

func (l publicLimit) take(id identity.Identity, now time.Duration) bool {
	if !l.left(id, now) {
		return false
	}
	l[id] = append(slices.DeleteFunc(l[id], func(at time.Duration) bool { return now-at >= publicWindow }), now)
	return true
}

// outers is the outer addresses this end can name to the node of a
func (t *Table) outers(a *Attempt, h Host, now time.Duration) []Outer {
	outers := h.outers()
	if len(outers) > 0 && !t.public.left(a.Node, now) {
		a.Limited = true
		return nil
	}
	failed := a.entry.failures
	slices.SortStableFunc(outers, func(x, y Outer) int {
		return cmp.Compare(failed.rank(x.Address.Addr()), failed.rank(y.Address.Addr()))
	})
	return outers
}

// ListPublic returns the outer addresses the question of a names behind those the last List returned.
func (a *Attempt) ListPublic() (addresses []netip.AddrPort) {
	if a.over {
		return nil
	}
	for _, o := range a.outers {
		addresses = append(addresses, o.Address)
	}
	return addresses
}

// Meet answers the other end's question with the pair Choose finds in links.
// Where there is none, or its address went behind the others, it pairs one of public with this end's outer address of that family.
// That is the first of public whose family has one that did not go behind the others, or else the one whose went there the longest ago.
// The caller leaves out of public what Public refuses.
func (t *Table) Meet(a *Attempt, h Host, links []netip.Addr, public []netip.AddrPort, now time.Duration) (Meeting, bool) {
	pair, linked := t.Choose(a, h, links)
	if a.over {
		return Meeting{}, false
	}
	outers, failed := h.outers(), a.entry.failures
	rank := func(o Outer) int { return failed.rank(o.Address.Addr()) }
	var own Outer
	var other netip.AddrPort
	for _, named := range public {
		at := slices.IndexFunc(outers, func(o Outer) bool { return o.Address.Addr().Is4() == named.Addr().Is4() })
		if at >= 0 && (!other.IsValid() || rank(outers[at]) < rank(own)) {
			own, other = outers[at], named
		}
	}
	if other.IsValid() && (!linked || rank(own) < failed.rank(pair.Local)) {
		if meeting, ok := t.meets(a, own, other, now); ok {
			return meeting, true
		}
	}
	return Meeting{Pair: pair}, linked
}

// AcceptPublic is Accept for a pair no link joins, whose other end the caller found public.
// own is an outer address this end listed, or one of a link that needs no NAT.
// lost is as for Accept.
func (t *Table) AcceptPublic(a *Attempt, h Host, own, other netip.AddrPort, now time.Duration) (meeting Meeting, lost, ok bool) {
	if a.over || own.Addr().Is4() != other.Addr().Is4() {
		return Meeting{}, false, false
	}
	at := slices.IndexFunc(a.outers, func(o Outer) bool { return o.Address == own })
	switch usable := h.at(own.Addr()); {
	case at >= 0 && slices.Contains(h.Held, a.outers[at].Local.Addr()):
		meeting, ok = t.meets(a, a.outers[at], other, now)
		return meeting, false, ok
	case at < 0 && (!holds(a.listed, own.Addr()) || !h.global(own.Addr())):
		return Meeting{}, false, false
	case at < 0 && len(usable) > 0:
		meeting, ok = t.meets(a, Outer{Address: own, Link: usable[0].link, Local: own}, other, now)
		return meeting, false, ok
	}
	a.over = true
	a.entry.absent.Fail(now)
	return Meeting{}, true, false
}

// meets pairs other with own unless the node of a had its share of such attempts
func (t *Table) meets(a *Attempt, own Outer, other netip.AddrPort, now time.Duration) (Meeting, bool) {
	if !t.public.take(a.Node, now) {
		a.Limited = true
		return Meeting{}, false
	}
	address := own.Local.Addr()
	a.own, a.outer = local{own.Link, netip.PrefixFrom(address, address.BitLen())}, own.Address.Addr()
	return Meeting{Pair{own.Link, address, other.Addr()}, own.Address, other}, true
}
