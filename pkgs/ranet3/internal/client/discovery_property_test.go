// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestDiscoveryArrivalMatchesCurrentLink(t *testing.T) {
	_, d, network, _ := discoveryFixture(t)
	secondPrefix := netip.MustParsePrefix("198.51.100.10/24")
	secondSource := secondPrefix.Addr()
	d.links["link-b"] = &discoveryLink{name: "link-b", index: 6, source: secondSource, prefixes: []netip.Prefix{secondPrefix}, own: []netip.Addr{secondSource}}
	pbt.Check(t, func(ht *hegel.T) {
		flags := []net.Flags{net.FlagUp | net.FlagBroadcast, net.FlagUp | net.FlagLoopback | net.FlagBroadcast, net.FlagUp | net.FlagPointToPoint | net.FlagBroadcast, net.FlagUp}
		chosenA := hegel.Draw(ht, pbt.Spanning(0, len(flags)-1))
		chosenB := hegel.Draw(ht, pbt.Spanning(0, len(flags)-1))
		presentA := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		presentB := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		changedA := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		changedB := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		index := hegel.Draw(ht, pbt.Spanning(0, 7))
		ttl := hegel.Draw(ht, pbt.Spanning(0, 255))
		source := []netip.Addr{discoveryRemote, netip.MustParseAddr("198.51.100.11")}[hegel.Draw(ht, pbt.Spanning(0, 1))]
		prefixA := discoveryPrefix
		prefixB := secondPrefix
		if changedA {
			prefixA = netip.MustParsePrefix("192.0.2.12/24")
		}
		if changedB {
			prefixB = netip.MustParsePrefix("198.51.100.12/24")
		}
		network.state.IPv4.Links = nil
		if presentA {
			network.state.IPv4.Links = append(network.state.IPv4.Links, kernel.Link{Name: "link-a", Prefixes: []netip.Prefix{prefixA}})
		}
		if presentB {
			network.state.IPv4.Links = append(network.state.IPv4.Links, kernel.Link{Name: "link-b", Prefixes: []netip.Prefix{prefixB}})
		}
		d.interfaceOf = func(name string) (*net.Interface, error) {
			if name == "link-a" {
				return &net.Interface{Index: 5, Flags: flags[chosenA]}, nil
			}
			return &net.Interface{Index: 6, Flags: flags[chosenB]}, nil
		}
		at := d.arrival(source, ttl, index)
		wantA := presentA && !changedA && index == 5 && chosenA == 0
		wantB := presentB && !changedB && index == 6 && chosenB == 0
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
