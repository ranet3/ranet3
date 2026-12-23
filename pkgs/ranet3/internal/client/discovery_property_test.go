// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// what a link of the network differs in from the link discovery took
const (
	linkAsTaken = iota
	linkGone
	linkMadeAnew
	linkNotShared
	linkReaddressed
)

// a datagram belongs to the link of its index where the network still has that link as discovery took it, and to none otherwise
func TestDiscoveryArrivalMatchesCurrentLink(t *testing.T) {
	_, d, network, _ := discoveryFixture(t)
	secondPrefix := netip.MustParsePrefix("198.51.100.10/24")
	secondSource := secondPrefix.Addr()
	d.links["link-b"] = &discoveryLink{name: "link-b", index: 6, source: secondSource, prefixes: []netip.Prefix{secondPrefix}, own: []netip.Addr{secondSource}}
	pbt.Check(t, func(ht *hegel.T) {
		differences := hegel.SampledFrom([]int{linkAsTaken, linkGone, linkMadeAnew, linkNotShared, linkReaddressed})
		differsA, differsB := hegel.Draw(ht, differences), hegel.Draw(ht, differences)
		// no index, those of the two links, and the one each takes when it is made anew
		index := hegel.Draw(ht, hegel.SampledFrom([]int{0, 5, 6, 4, 7}))
		ttl := hegel.Draw(ht, pbt.Spanning(0, 255))
		source := []netip.Addr{discoveryRemote, netip.MustParseAddr("198.51.100.11")}[hegel.Draw(ht, pbt.Spanning(0, 1))]
		network.state.IPv4.Links = nil
		present := func(link kernel.Link, differs, anew int, readdressed string) {
			switch differs {
			case linkGone:
				return
			case linkMadeAnew:
				link.Index = anew
			case linkNotShared:
				link.Broadcast = false
			case linkReaddressed:
				link.Prefixes = []netip.Prefix{netip.MustParsePrefix(readdressed)}
			}
			network.state.IPv4.Links = append(network.state.IPv4.Links, link)
		}
		present(sharedLink("link-a", 5, discoveryPrefix), differsA, 4, "192.0.2.12/24")
		present(sharedLink("link-b", 6, secondPrefix), differsB, 7, "198.51.100.12/24")
		at := d.arrival(source, ttl, index)
		wantA := index == 5 && differsA == linkAsTaken
		wantB := index == 6 && differsB == linkAsTaken
		if at.Underlay != (wantA || wantB) || at.Source != source || at.TTL != ttl {
			ht.Fatalf("arrival %+v, want selected underlay %t source %s TTL %d", at, wantA || wantB, source, ttl)
		}
		if wantA || wantB {
			link, prefix, own := "link-a", discoveryPrefix, discoverySource
			if wantB {
				link, prefix, own = "link-b", secondPrefix, secondSource
			}
			if at.Link != link || !slices.Equal(at.Connected, []netip.Prefix{prefix}) || !slices.Equal(at.Own, []netip.Addr{own}) {
				ht.Fatalf("arrival mixed links: %+v", at)
			}
			if ttl == 0 && d.wire.Receive(discoveryNow, at, make([]byte, lan.DatagramSize)).Reason != lan.Hop {
				ht.Fatal("missing TTL was accepted")
			}
		} else if at.Link != "" || len(at.Connected) != 0 || len(at.Own) != 0 {
			ht.Fatalf("inactive link supplied an arrival: %+v", at)
		}
	})
}
