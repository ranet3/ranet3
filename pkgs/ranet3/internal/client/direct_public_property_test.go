// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// ofTheInternet is whether a host on the Internet can have each address, the ones beside the private and the shared blocks included
var ofTheInternet = map[string]bool{
	"192.0.2.7": true, "11.0.0.7": true, "172.32.0.7": true, "192.169.0.7": true, "100.63.255.7": true, "100.128.0.7": true,
	"2000::7": true, "3fff:ffff::7": true,
	"10.255.0.7": false, "172.31.0.7": false, "192.168.0.7": false, "100.64.0.7": false, "100.127.255.7": false,
	"0.0.0.0": false, "127.0.0.7": false, "169.254.0.7": false, "224.0.0.7": false,
	"::": false, "::1": false, "64:ff9b::7": false, "::ffff:192.0.2.7": false, "1fff::7": false, "4000::7": false, "fd00::7": false, "fe80::7": false, "ff02::7": false,
}

// a node may name an address of the Internet that the host does not hold, is on no network of and has outside the overlay, at a port from 1024 up or at one its own record signs for that family
// the neighbor of the address is held, connected and of the overlay each time, and the other node's record signs the ports this one's does not
func TestNameableAddressProperty(t *testing.T) {
	type ports struct{ ipv4, ipv6 uint16 }
	signed := map[identity.Identity]ports{directSelf: {500, 1023}, directPeer: {1023, 500}}
	var records []trustdoc.Node
	for i, node := range []identity.Identity{directSelf, directPeer} {
		records = append(records, signedRecord(t, node, []trustdoc.DeviceSigner{testSigner(discoveryKey(byte(i + 1)))}, nil,
			syntheticEndpoint("0", "ip4", nil, uint32(signed[node].ipv4)), syntheticEndpoint("1", "ip6", nil, uint32(signed[node].ipv6))))
	}
	x := signedIndex(t, records...)
	pbt.Check(t, func(ht *hegel.T) {
		node := hegel.Draw(ht, hegel.SampledFrom([]identity.Identity{directSelf, directPeer}))
		port := hegel.Draw(ht, hegel.SampledFrom([]uint16{0, 500, 1023, 1024, 40112}))
		has := func() bool { return hegel.Draw(ht, hegel.WeightedBooleans(1.0/4)) }
		held, connected, overlaid := has(), has(), has()
		wider := hegel.Draw(ht, hegel.SampledFrom([]int{0, 8}))
		for text, global := range ofTheInternet {
			address := netip.MustParseAddr(text)
			neighbor, around := netip.PrefixFrom(address.Next(), address.BitLen()), netip.PrefixFrom(address, address.BitLen()-wider).Masked()
			host := handoff.Host{Held: []netip.Addr{neighbor.Addr()}, Near: []netip.Prefix{neighbor}, Overlay: []netip.Prefix{neighbor}}
			if held {
				host.Held = append(host.Held, address)
			}
			if connected {
				host.Near = append(host.Near, around)
			}
			if overlaid {
				host.Overlay = append(host.Overlay, around)
			}
			signs := signed[node].ipv6
			if address.Is4() {
				signs = signed[node].ipv4
			}
			want := global && !held && !connected && !overlaid && (port >= 1024 || port == signs)
			if got := nameable(x, host, node, netip.AddrPortFrom(address, port)); got != want {
				ht.Fatalf("%s may name %s at port %d on %+v: %t, want %t", node, text, port, host, got, want)
			}
		}
	})
}

// in each family the host names the last address that a peer saw outside the overlay, and behind one that the host still holds and no excluded interface does
// an IPv4 address of two interfaces counts as none where a send cannot name one of them
func TestOuterAddressProperty(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		d, seen := m.near.direct, m.seenBehindTwoLinks(t)
		interfaces := []string{"exchange", "lan", "wlan"}
		excluded := []struct{ list, matches []string }{
			{nil, nil}, {[]string{"lan"}, []string{"lan"}}, {[]string{"exch*"}, []string{"exchange"}}, {[]string{"wlan", "spare"}, []string{"wlan"}},
			{[]string{"lan", "w*"}, []string{"lan", "wlan"}}, {[]string{"exchange", "lan", "w*"}, interfaces},
		}
		var named [3]int
		pbt.Check(t, func(ht *hegel.T) {
			links, holders := make(map[string]fakeLink), make(map[netip.Addr][]string)
			for i, name := range interfaces {
				links[name] = link(i+1, sharedLink)
			}
			var overlay []netip.Prefix
			for _, family := range seen {
				for _, outer := range family {
					local := outer.Local.Addr()
					holders[local] = slices.Sorted(slices.Values(pbt.Subset(ht, interfaces, 0, 2)))
					for _, name := range holders[local] {
						at := links[name]
						at.addresses = append(at.addresses, netip.PrefixFrom(local, local.BitLen()-5))
						links[name] = at
					}
					if hegel.Draw(ht, hegel.WeightedBooleans(1.0/6)) {
						overlay = append(overlay, netip.PrefixFrom(outer.Address.Addr(), local.BitLen()))
					}
				}
			}
			exclusion := hegel.Draw(ht, hegel.SampledFrom(excluded))
			d.oneHolder = hegel.Draw(ht, hegel.Booleans())
			m.setLinks(m.near, links)
			m.near.excludes(exclusion.list...)

			var want []handoff.Outer
			for _, family := range seen {
				for _, outer := range slices.Backward(family[:]) {
					local := outer.Local.Addr()
					at := holders[local]
					if len(at) == 0 || len(at) == 2 && d.oneHolder && local.Is4() ||
						slices.ContainsFunc(at, func(name string) bool { return slices.Contains(exclusion.matches, name) }) ||
						slices.ContainsFunc(overlay, func(p netip.Prefix) bool { return p.Addr() == outer.Address.Addr() }) {
						continue
					}
					outer.Link = at[0]
					want = append(want, outer)
					break
				}
			}
			network := m.near.networkState()
			host := d.linked(network)
			host.Overlay = append(host.Overlay, overlay...)
			if got := d.outers(host, network); !slices.Equal(got, want) {
				ht.Fatalf("the host names %+v, want %+v, with the addresses at %v, the overlay %v, %v excluded and one holder %t", got, want, holders, overlay, exclusion.list, d.oneHolder)
			}
			named[len(want)]++
		})
		if !testing.Short() && slices.Contains(named[:], 0) {
			t.Errorf("the cases had none, one and two addresses to name %v times, want each", named)
		}
	})(t)
}
