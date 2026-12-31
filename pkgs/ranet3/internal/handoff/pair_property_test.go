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
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// hostPart is the bits of address after the network's, and whether they are all ones
func hostPart(address netip.Addr, bits int) (zero, ones bool) {
	zero, ones = true, true
	raw := address.AsSlice()
	for at := bits; at < len(raw)*8; at++ {
		if raw[at/8]&(0x80>>(at%8)) != 0 {
			zero = false
		} else {
			ones = false
		}
	}
	return zero, ones
}

// onNetwork tells by the bits of address whether it names a host of network
func onNetwork(address netip.Addr, network netip.Prefix, overlay []netip.Prefix) bool {
	for _, prefix := range overlay {
		if prefix.Contains(address) {
			return false
		}
	}
	if !network.Contains(address) || address.IsLinkLocalUnicast() {
		return false
	}
	zero, ones := hostPart(address, network.Bits())
	switch address.BitLen() - network.Bits() {
	case 0:
		return false
	case 1:
		return true
	}
	return !zero && (address.Is6() || !ones)
}

// drawHost has up to 12 interfaces with addresses drawn close to each other, the edges of their networks among them
// one address can be on several interfaces and under several lengths
func drawHost(ht *hegel.T) Host {
	var h Host
	for _, f := range []struct {
		family *Family
		bases  []netip.Addr
		bits   []int
	}{
		{&h.IPv4, addresses("192.0.2.0 198.51.100.0 169.254.7.0 203.0.113.0"), []int{24, 29, 30, 31, 32}},
		{&h.IPv6, addresses("2001:db8:: 2001:db8:1:: fe80:: 3fff::"), []int{64, 124, 126, 127, 128}},
	} {
		for n := range hegel.Draw(ht, pbt.Spanning(0, 12)) {
			l := Link{Name: fmt.Sprintf("eth%d", n)}
			for range hegel.Draw(ht, pbt.Spanning(0, 3)) {
				raw := hegel.Draw(ht, hegel.SampledFrom(f.bases)).AsSlice()
				raw[len(raw)-1] = hegel.Draw(ht, hegel.OneOf(pbt.Spanning(byte(0), byte(9)), hegel.Just(byte(255))))
				address, _ := netip.AddrFromSlice(raw)
				h.Held = append(h.Held, address)
				l.Prefixes = append(l.Prefixes, netip.PrefixFrom(address, hegel.Draw(ht, hegel.SampledFrom(f.bits))))
			}
			f.family.Links = append(f.family.Links, l)
			if hegel.Draw(ht, hegel.Booleans()) {
				f.family.Default = l.Name
			}
		}
	}
	h.Overlay = testOverlay
	return h
}

func TestAddressesProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		hosts := [2]Host{drawHost(ht), drawHost(ht)}
		// networks are the ones of an interface of h that holds address
		networks := func(h Host, address netip.Addr) []netip.Prefix {
			var out []netip.Prefix
			for _, l := range slices.Concat(h.IPv4.Links, h.IPv6.Links) {
				for _, prefix := range l.Prefixes {
					if prefix.Addr() == address {
						out = append(out, prefix)
					}
				}
			}
			return out
		}
		usable := func(h Host, own netip.Addr) bool {
			return slices.ContainsFunc(networks(h, own), func(network netip.Prefix) bool { return onNetwork(own, network, h.Overlay) })
		}
		good := func(h Host, own, remote netip.Addr) bool {
			return !slices.Contains(h.Held, remote) && slices.ContainsFunc(networks(h, own), func(network netip.Prefix) bool {
				return onNetwork(own, network, h.Overlay) && onNetwork(remote, network, h.Overlay)
			})
		}

		asking, answering := NewTable(lower), NewTable(higher)
		asking.Demand(higher, wanted, 0)
		a := asking.Ask(0, always)
		for range hegel.Draw(ht, pbt.Spanning(0, 6)) {
			asking.nodes[higher].failures.add(hegel.Draw(ht, hegel.SampledFrom(append(hosts[0].Held, wanted))))
			answering.node(lower, 0).failures.add(hegel.Draw(ht, hegel.SampledFrom(append(hosts[1].Held, wanted))))
		}
		listed := asking.List(a, hosts[0], 0)
		if len(listed) > 4 {
			ht.Fatal(fmt.Errorf("listed %v", listed))
		}
		for n, address := range listed {
			if !usable(hosts[0], address) || slices.Contains(listed[:n], address) {
				ht.Fatal(fmt.Errorf("listed %v of %+v", listed, hosts[0]))
			}
		}
		// an address can be on several interfaces, and the question has it from one of them
		matched := make(map[string]bool)
		for n := range 12 {
			matched[fmt.Sprintf("eth%d", n)] = hegel.Draw(ht, hegel.WeightedBooleans(0.2))
		}
		some, every := false, false
		for _, address := range listed {
			on, off := false, false
			for _, l := range slices.Concat(hosts[0].IPv4.Links, hosts[0].IPv6.Links) {
				if slices.ContainsFunc(l.Prefixes, func(p netip.Prefix) bool { return p.Addr() == address && onNetwork(address, p, hosts[0].Overlay) }) {
					on, off = on || matched[l.Name], off || !matched[l.Name]
				}
			}
			some, every = some || on, every || !off
		}
		if got := a.Lists(func(link string) bool { return matched[link] }); got && !some || !got && every {
			ht.Fatal(fmt.Errorf("the question with %v of %+v names an interface of %v: %t", listed, hosts[0], matched, got))
		}

		arrived, _ := answering.Admit(lower, false, 0)
		chosen, ok := answering.Choose(arrived, hosts[1], listed)
		var first netip.Addr
		for _, remote := range listed {
			if slices.ContainsFunc(hosts[1].Held, func(own netip.Addr) bool { return good(hosts[1], own, remote) }) {
				first = remote
				break
			}
		}
		if ok != first.IsValid() || chosen.Remote != first || ok && !good(hosts[1], chosen.Local, chosen.Remote) {
			ht.Fatal(fmt.Errorf("chose %+v of %v on %+v, want %v", chosen, listed, hosts[1], first))
		}
		if !ok {
			return
		}
		h := hosts[0]
		if hegel.Draw(ht, hegel.Booleans()) {
			h = drawHost(ht)
		}
		pair, lost, ok := asking.Accept(a, h, chosen.Remote, chosen.Local, 0)
		if ok != good(h, chosen.Remote, chosen.Local) || ok && (pair.Local != chosen.Remote || pair.Remote != chosen.Local) {
			ht.Fatal(fmt.Errorf("accepted %+v, %t of %+v on %+v", pair, ok, chosen, h))
		}
		asking.Fail(a, time.Second)
		failed, went := 62*time.Second, time.Duration(0)
		if !usable(h, chosen.Remote) {
			failed, went = 0, 61*time.Second
		}
		if lost != (went != 0) {
			ht.Fatal(fmt.Errorf("the own address of %+v is lost on %+v: %t", chosen, h, lost))
		}
		if n := asking.nodes[higher]; n.holdoff.Remaining(time.Second) != failed || n.absent.Remaining(time.Second) != went {
			ht.Fatal(fmt.Errorf("the delays are %+v and %+v after %+v on %+v", n.holdoff, n.absent, chosen, h))
		}
	})
}
