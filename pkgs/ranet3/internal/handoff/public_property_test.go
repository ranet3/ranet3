// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package handoff

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// a question names four addresses at most, the first ones on links and behind them each outer address another host can reach
// that is none of these and has none of them beside it on its interface and network
func TestListPublicProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		h := drawHost(ht)
		for _, foreign := range []string{"192.0.2.7:40112", "[2001:db8::7]:40112"} {
			seen := netip.MustParseAddrPort(foreign)
			own := slices.DeleteFunc(slices.Clone(h.Held), func(held netip.Addr) bool { return held.Is4() != seen.Addr().Is4() })
			if len(own) == 0 || hegel.Draw(ht, hegel.Booleans()) {
				continue
			}
			held := hegel.Draw(ht, hegel.SampledFrom(own))
			links := slices.Concat(h.IPv4.Links, h.IPv6.Links)
			at := slices.IndexFunc(links, func(l Link) bool {
				return slices.ContainsFunc(l.Prefixes, func(p netip.Prefix) bool { return p.Addr() == held })
			})
			// a temporary address is mostly on the network of the one before it
			local := netip.AddrPortFrom(hegel.Draw(ht, hegel.SampledFrom([]netip.Addr{held, held.Next()})), 13000)
			h.Outer = append(h.Outer, Outer{Address: hegel.Draw(ht, hegel.SampledFrom([]netip.AddrPort{seen, local, netip.AddrPortFrom(local.Addr(), 40112)})), Link: links[at].Name, Local: local})
		}
		table := NewTable(lower)
		table.Demand(higher, wanted, 0)
		a := table.Ask(0, always)
		links, public := table.List(a, h, 0), a.ListPublic()
		var own []netip.Addr
		for _, l := range h.own() {
			if !slices.Contains(own, l.prefix.Addr()) {
				own = append(own, l.prefix.Addr())
			}
		}
		if count := len(links) + len(public); count > 4 || count < 4 && len(links) < len(own) || !slices.Equal(links, own[:len(links)]) {
			ht.Fatal(fmt.Errorf("listed %v and %v of the links' %v", links, public, own))
		}
		for _, o := range h.outers() {
			linked := slices.Contains(links, o.Address.Addr())
			for _, l := range h.own() {
				linked = linked || slices.Contains(links, l.prefix.Addr()) && l.link == o.Link && l.prefix.Contains(o.Address.Addr())
			}
			if linked = linked && o.Address == o.Local; slices.Contains(public, o.Address) == linked {
				ht.Fatal(fmt.Errorf("listed %v and %v, where peers see %+v", links, public, o))
			}
		}
		if len(public) > len(h.outers()) {
			ht.Fatal(fmt.Errorf("listed %v, where peers see %+v", public, h.Outer))
		}
	})
}

// whatever happens between the attempts, a table gives a node one at a public address exactly where fewer than twelve began in the hour before
func TestPublicLimitProperty(t *testing.T) {
	h := home("198.51.100.7:40112", "eth0 192.168.1.2/24")
	other := ports("192.0.2.7:40112")
	nodes := []identity.Identity{identity.MustParse("example/a"), identity.MustParse("example/c")}
	pbt.Check(t, func(ht *hegel.T) {
		table, now := NewTable(identity.MustParse("example/b")), time.Duration(0)
		began := make(map[identity.Identity][]time.Duration)
		for range hegel.Draw(ht, pbt.Spanning(0, 80)) {
			now += hegel.Draw(ht, hegel.SampledFrom([]time.Duration{0, time.Second, leastPlace, time.Minute, 5 * time.Minute, publicWindow - leastPlace, publicWindow}))
			node := hegel.Draw(ht, hegel.SampledFrom(nodes))
			switch hegel.Draw(ht, hegel.SampledFrom([]string{"asks", "arrives", "arrives", "arrives", "change", "retain"})) {
			case "change":
				table.Change(h, now)
				continue
			case "retain":
				table.Retain(func(id identity.Identity) bool { return id == node })
				continue
			case "asks":
				table.Demand(node, wanted, now)
				a := table.Ask(now, always)
				if a == nil {
					continue
				}
				node = a.Node
				table.List(a, h, now)
				listed := a.ListPublic()
				expect(ht, table, began, node, now, len(listed) > 0)
				if len(listed) > 0 {
					_, _, ok := table.AcceptPublic(a, h, listed[0], other[0], now)
					expect(ht, table, began, node, now, ok)
					began[node] = append(began[node], now)
				}
				ends(ht, table, a, now)
			case "arrives":
				a, _ := table.Admit(node, false, now)
				if a == nil {
					continue
				}
				if a.Answer == Addresses {
					_, ok := table.Meet(a, h, nil, other, now)
					expect(ht, table, began, node, now, ok)
					if ok {
						began[node] = append(began[node], now)
					}
				}
				ends(ht, table, a, now)
			}
		}
	})
}

// expect holds got, whether node gets an attempt, to the times its attempts began
func expect(ht *hegel.T, table *Table, began map[identity.Identity][]time.Duration, node identity.Identity, now time.Duration, got bool) {
	count := 0
	for _, at := range began[node] {
		if at > now-time.Hour {
			count++
		}
	}
	if got != (count < 12) {
		ht.Fatal(fmt.Errorf("%v gets an attempt at %v: %t, after %v and with %v", node, now, got, began[node], table.public[node]))
	}
}

// ends gives a one of its outcomes and frees its place
func ends(ht *hegel.T, table *Table, a *Attempt, now time.Duration) {
	switch hegel.Draw(ht, hegel.SampledFrom([]string{"fails", "is refused", "is canceled", "is replaced", "carries"})) {
	case "fails":
		table.Fail(a, now)
	case "is refused":
		if a.Answer == Addresses {
			table.Refused(a, now)
		}
	case "is canceled":
		table.Cancel(a.Node)
	case "is replaced":
		if s := table.Adopt(a, false, now); s != nil {
			table.End(s, Dropped, now)
		}
	case "carries":
		if s := table.Adopt(a, false, now); s != nil {
			table.End(s, Used, now+stableAfter)
		}
	}
	table.Release(a)
}
