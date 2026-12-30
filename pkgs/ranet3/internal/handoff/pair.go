// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"cmp"
	"net/netip"
	"slices"
	"time"
)

// Link is an interface a direct session can use, with its addresses of one family in the system's order,
// each under the length of its network.
type Link struct {
	Name     string
	Prefixes []netip.Prefix
}

// Family is the links of one family and the interface of its default route.
// The caller leaves it empty where this node's own record signs no endpoint of the family with its port.
// The record of the other end decides on that end's addresses alone.
// Choose is given the listed ones of a family it signs the port for, and an answer whose port it does not sign is a Fail.
type Family struct {
	Default string
	Links   []Link
}

// Host describes the network of this host.
// Links leaves out the mesh's own interface. Held is every address of the host, that interface's included.
type Host struct {
	IPv4, IPv6 Family
	Held       []netip.Addr
	Overlay    []netip.Prefix
}

// Pair is the two addresses of an attempt and the interface of this end's.
type Pair struct {
	Link          string
	Local, Remote netip.Addr
}

// local is an address of this host under its network, and the zero value is none
type local struct {
	link   string
	prefix netip.Prefix
}

// Usable reports whether this host has an address to list.
func (h Host) Usable() bool {
	for _, link := range slices.Concat(h.IPv4.Links, h.IPv6.Links) {
		if slices.ContainsFunc(link.Prefixes, func(p netip.Prefix) bool { return h.names(p.Addr(), p) }) {
			return true
		}
	}
	return false
}

// own lists the addresses this end can use
// the interface of a family's default route comes first
// each interface gives one address of each family before any gives a second
func (h Host) own() []local {
	families := [...][][]local{h.byLink(h.IPv6), h.byLink(h.IPv4)}
	var out []local
	for turn, more := 0, true; more; turn++ {
		more = false
		for at := range max(len(families[0]), len(families[1])) {
			for _, links := range families {
				if at < len(links) && turn < len(links[at]) {
					out, more = append(out, links[at][turn]), true
				}
			}
		}
	}
	return out
}

func (h Host) byLink(family Family) [][]local {
	var out [][]local
	for _, link := range family.Links {
		var usable []local
		for _, prefix := range link.Prefixes {
			// an interface can hold a stable and several temporary IPv6 addresses on one network
			again := prefix.Addr().Is6() && slices.ContainsFunc(usable, func(l local) bool { return l.prefix.Masked() == prefix.Masked() })
			if !again && h.names(prefix.Addr(), prefix) {
				usable = append(usable, local{link.Name, prefix})
			}
		}
		switch {
		case len(usable) == 0:
		case link.Name == family.Default:
			out = slices.Insert(out, 0, usable)
		default:
			out = append(out, usable)
		}
	}
	return out
}

// names reports whether address can name a host of network outside the overlay
// the first address of a network and the last of an IPv4 one name none, RFC 4291 section 2.6.1 and RFC 1812 section 4.2.2.11
// both addresses of a /31 and a /127 do, RFC 3021 and RFC 6164
func (h Host) names(address netip.Addr, network netip.Prefix) bool {
	edge := address == network.Masked().Addr() || address.Is4() && !network.Contains(address.Next())
	return address.IsGlobalUnicast() && network.Contains(address) &&
		(!edge || network.Bits() == address.BitLen()-1) &&
		!slices.ContainsFunc(h.Overlay, func(p netip.Prefix) bool { return p.Contains(address) })
}

// at lists the interfaces and networks this host can use address on
func (h Host) at(address netip.Addr) []local {
	family := h.IPv6
	if address.Is4() {
		family = h.IPv4
	}
	var out []local
	for _, link := range family.Links {
		for _, prefix := range link.Prefixes {
			if prefix.Addr() == address && h.names(address, prefix) {
				out = append(out, local{link.Name, prefix})
			}
		}
	}
	return out
}

// failures remembers the addresses of this end whose attempts with one node failed
// an address moves to the end when it goes behind the others
type failures []failure

type failure struct {
	address netip.Addr
	count   uint8
	behind  bool
}

func (f failures) index(address netip.Addr) int {
	return slices.IndexFunc(f, func(e failure) bool { return e.address == address })
}

func (f *failures) add(address netip.Addr) {
	at := f.index(address)
	if at < 0 {
		if len(*f) == maxRemembered {
			*f = slices.Delete(*f, 0, 1)
		}
		*f = append(*f, failure{address: address, count: 1})
		return
	}
	entry := &(*f)[at]
	if entry.count++; entry.count == failuresBehind {
		f.forget(address)
		*f = append(*f, failure{address: address, behind: true})
	}
}

func (f *failures) forget(address netip.Addr) {
	*f = slices.DeleteFunc(*f, func(e failure) bool { return e.address == address })
}

// order puts the addresses that went behind after all others, the longest ago first
func (f failures) order(own []local) {
	rank := func(l local) int {
		if at := f.index(l.prefix.Addr()); at >= 0 && f[at].behind {
			return at + 1
		}
		return 0
	}
	slices.SortStableFunc(own, func(a, b local) int { return cmp.Compare(rank(a), rank(b)) })
}

func (a *Attempt) candidates(h Host) []local {
	own := h.own()
	a.entry.failures.order(own)
	return own
}

// List returns the addresses this end's question names, and none for an attempt that is over or a refusal.
// It is called for an attempt this end began when the other end has proved itself,
// before the checks that can still end the attempt, because the other end holds a place from then on.
func (t *Table) List(a *Attempt, h Host, now time.Duration) []netip.Addr {
	if a.entry != nil {
		a.entry.hold(now + answeredPlace)
	}
	if a.over {
		return nil
	}
	a.listed = nil
	var listed []netip.Addr
	for _, l := range a.candidates(h) {
		if address := l.prefix.Addr(); len(listed) < maxListed && !slices.Contains(listed, address) {
			a.listed, listed = append(a.listed, l), append(listed, address)
		}
	}
	return listed
}

// Lists reports whether this end's question names an address of an interface that matches holds for.
func (a *Attempt) Lists(matches func(link string) bool) bool {
	return slices.ContainsFunc(a.listed, func(l local) bool { return matches(l.link) })
}

// Choose answers the other end's question with the first listed address that is on a network of this host.
// From here on the attempt can fail at this end.
func (t *Table) Choose(a *Attempt, h Host, listed []netip.Addr) (Pair, bool) {
	if a.over {
		return Pair{}, false
	}
	a.questioned = true
	own := a.candidates(h)
	for _, remote := range listed[:min(len(listed), maxListed)] {
		if pair, ok := a.take(h, own, remote); ok {
			return pair, true
		}
	}
	return Pair{}, false
}

// Accept checks the addresses the other end chose, before this end dials.
// lost is whether this host can no longer use its own one. The attempt has then ended without a failure,
// and the next demand waits as long as after one.
func (t *Table) Accept(a *Attempt, h Host, own, remote netip.Addr, now time.Duration) (pair Pair, lost, ok bool) {
	if a.over || !slices.ContainsFunc(a.listed, func(l local) bool { return l.prefix.Addr() == own }) {
		return Pair{}, false, false
	}
	usable := h.at(own)
	if len(usable) == 0 {
		a.over = true
		a.entry.absent.Fail(now)
		return Pair{}, true, false
	}
	pair, ok = a.take(h, usable, remote)
	return pair, false, ok
}

// take pairs remote with the first of own that reaches it
func (a *Attempt) take(h Host, own []local, remote netip.Addr) (Pair, bool) {
	for _, l := range own {
		if h.names(remote, l.prefix) && !slices.Contains(h.Held, remote) {
			a.own = l
			return Pair{l.link, l.prefix.Addr(), remote}, true
		}
	}
	return Pair{}, false
}
