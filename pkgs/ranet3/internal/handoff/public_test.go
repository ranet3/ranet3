// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

const (
	// publicDial is how long a dial takes that no answer comes to
	publicDial = 10 * time.Second
	// publicRunHours is how long each run of TestPublicAttemptsInAnHour goes on
	publicRunHours = 3
)

// home is a host behind a NAT with the addresses of its links, whose datagrams come from outer
func home(outer string, links ...string) Host {
	h := host(family("eth0", links...), Family{})
	for _, l := range h.IPv4.Links {
		h.Near = append(h.Near, l.Prefixes...)
	}
	if outer != "" {
		h.Outer = []Outer{{Address: netip.MustParseAddrPort(outer), Link: h.IPv4.Links[0].Name, Local: netip.AddrPortFrom(h.IPv4.Links[0].Prefixes[0].Addr(), 13000)}}
	}
	return h
}

// untranslated is h with a public IPv6 address on eth0, which peers see as it is
func untranslated(h Host) Host {
	const address = "2001:db8::7"
	h.IPv6 = family("eth0", "eth0 "+address+"/64")
	h.Near = append(slices.Clone(h.Near), netip.MustParsePrefix(address+"/64"))
	own := netip.AddrPortFrom(netip.MustParseAddr(address), 13000)
	h.Outer = append(slices.Clone(h.Outer), Outer{Address: own, Link: "eth0", Local: own})
	return h
}

// temporary is a host behind a NAT with two links, whose IPv6 peers see the second address of a network and not the first
func temporary() Host {
	h := untranslated(home("198.51.100.7:40112", "eth0 192.168.1.2/24", "eth1 10.0.0.10/24"))
	h.IPv6 = family("eth0", "eth0 2001:db8::7/64 2001:db8::99/64")
	h.Held = append(h.Held, netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::99"))
	seen := netip.MustParseAddrPort("[2001:db8::99]:13000")
	h.Outer[1] = Outer{Address: seen, Link: "eth0", Local: seen}
	return h
}

// bridged is a host whose public address is seen at outer and is on the first of five links
func bridged(outer string) Host {
	return home(outer, "eth0 198.51.100.7/24", "eth1 10.0.1.1/24", "eth2 10.0.2.1/24", "eth3 10.0.3.1/24", "eth4 10.0.4.1/24")
}

func ports(text string) (out []netip.AddrPort) {
	for field := range strings.FieldsSeq(text) {
		out = append(out, netip.MustParseAddrPort(field))
	}
	return out
}

func TestPublic(t *testing.T) {
	h := home("", "eth0 192.168.1.2/24", "eth1 192.0.2.65/26")
	h.Held = append(h.Held, netip.MustParseAddr("198.51.100.9"))
	for text, want := range map[string]bool{
		"198.51.100.7":           true,
		"192.0.2.1":              true,
		"2001:db8::1":            true,
		"192.0.2.66":             false,
		"192.0.2.127":            false,
		"198.51.100.9":           false,
		"203.0.113.1":            false,
		"3fff::1":                false,
		"10.0.0.1":               false,
		"172.16.0.1":             false,
		"192.168.1.3":            false,
		"192.168.2.3":            false,
		"100.64.0.1":             false,
		"100.127.255.255":        false,
		"127.0.0.1":              false,
		"169.254.0.1":            false,
		"224.0.0.1":              false,
		"255.255.255.255":        false,
		"0.0.0.0":                false,
		"::1":                    false,
		"::":                     false,
		"fe80::1":                false,
		"fd00::1":                false,
		"ff02::1":                false,
		"64:ff9b::a00:1":         false,
		"::a00:1":                false,
		"::ffff:192.168.1.3":     false,
		"::ffff:198.51.100.7":    false,
		"2001:db8::1%eth0":       false,
		"100.128.0.1":            true,
		"172.32.0.1":             true,
		"1fff:ffff::1":           false,
		"4000::1":                false,
		"fec0::1":                false,
		"2001:db8:ffff:ffff::ff": true,
	} {
		if got := h.Public(netip.MustParseAddr(text)); got != want {
			t.Errorf("%s is public: %t, want %t", text, got, want)
		}
	}
	if h.Public(netip.Addr{}) {
		t.Error("no address is public")
	}
}

// links come ahead of outer addresses, which keep their places on a host with many links
func TestListPublic(t *testing.T) {
	many := []string{"eth0 192.168.1.2/24", "eth1 192.168.2.2/24", "eth2 192.168.3.2/24", "eth3 192.168.4.2/24"}
	fifth, own := home("", append(slices.Clone(many), "eth4 198.51.100.7/24")...), netip.MustParseAddrPort("198.51.100.7:13000")
	fifth.Outer = []Outer{{Address: own, Link: "eth4", Local: own}}
	// the third IPv4 link is the last of four with the IPv6 one, which a moved port has named twice
	fourth := untranslated(home("", many[0], many[1], "eth2 198.51.100.7/24"))
	fourth.Outer[0].Address = netip.MustParseAddrPort("[2001:db8::7]:40112")
	fourth.Outer = append(fourth.Outer, Outer{Address: own, Link: "eth2", Local: own})
	// the address of eth3 is on the network of eth0's, and too late in the order to be listed
	apart := temporary()
	apart.IPv6 = family("eth0", "eth0 2001:db8::7/64", "eth2 fd00::2/64", "eth3 2001:db8::99/64")
	apart.Outer[1].Link = "eth3"
	moved := untranslated(home("198.51.100.7:40112", many[0]))
	moved.Outer[1].Address = netip.MustParseAddrPort("[2001:db8::7]:40112")
	for _, tc := range []struct {
		name          string
		host          Host
		links, public string
		// failed is the address of this end whose last two attempts failed
		failed string
	}{
		{"behind a NAT", home("198.51.100.7:40112", many[0]), "192.168.1.2", "198.51.100.7:40112", ""},
		{"many links", home("198.51.100.7:40112", many...), "192.168.1.2 192.168.2.2 192.168.3.2", "198.51.100.7:40112", ""},
		{"no peer told", home("", many...), "192.168.1.2 192.168.2.2 192.168.3.2 192.168.4.2", "", ""},
		{"a carrier's address", home("100.64.0.9:40112", many...), "192.168.1.2 192.168.2.2 192.168.3.2 192.168.4.2", "", ""},
		{"an address of the overlay", home("203.0.113.9:40112", many[0]), "192.168.1.2", "", ""},
		{"a port no host has", home("198.51.100.7:0", many[0]), "192.168.1.2", "", ""},
		{"no NAT", home("198.51.100.7:13000", "eth0 198.51.100.7/24"), "198.51.100.7", "", ""},
		{"a port that alone moved", home("198.51.100.7:40112", "eth0 198.51.100.7/24"), "198.51.100.7", "198.51.100.7:40112", ""},
		{"no NAT in either family", untranslated(home("198.51.100.7:13000", "eth0 198.51.100.7/24", "eth1 10.0.0.10/24")), "2001:db8::7 198.51.100.7 10.0.0.10", "", ""},
		{"no NAT in one family", untranslated(home("198.51.100.7:40112", many[0], many[1])), "2001:db8::7 192.168.1.2 192.168.2.2", "198.51.100.7:40112", ""},
		{"no NAT and many links", home("198.51.100.7:13000", "eth0 198.51.100.7/24", many[1], many[2], many[3]), "198.51.100.7 192.168.2.2 192.168.3.2 192.168.4.2", "", ""},
		{"an address of the fourth link, whose place another one takes", fourth, "2001:db8::7 192.168.1.2", "[2001:db8::7]:40112 198.51.100.7:13000", ""},
		{"a second address of a listed network", temporary(), "2001:db8::7 192.168.1.2 10.0.0.10", "198.51.100.7:40112", ""},
		{"such an address of another interface", apart, "2001:db8::7 192.168.1.2", "198.51.100.7:40112 [2001:db8::99]:13000", ""},
		{"an address of a link past the fourth", fifth, "192.168.1.2 192.168.2.2 192.168.3.2", "198.51.100.7:13000", ""},
		{"ports moved in both families", moved, "2001:db8::7 192.168.1.2", "198.51.100.7:40112 [2001:db8::7]:40112", ""},
		{"ports moved in both families, and the first address failed", moved, "2001:db8::7 192.168.1.2", "[2001:db8::7]:40112 198.51.100.7:40112", "198.51.100.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			for _, address := range addresses(tc.failed) {
				a.entry.failures.add(address)
				a.entry.failures.add(address)
			}
			if got := table.List(a, tc.host, 0); !slices.Equal(got, addresses(tc.links)) {
				t.Errorf("listed the links %v, want %s", got, tc.links)
			}
			if got := a.ListPublic(); !slices.Equal(got, ports(tc.public)) {
				t.Errorf("listed the public addresses %v, want %s", got, tc.public)
			}
			table.Cancel(higher)
			if got := a.ListPublic(); got != nil {
				t.Errorf("an attempt that is over listed %v", got)
			}
		})
	}
}

// an outer address counts for the interface it leaves by, also where the question had no room for that one's address on the link
func TestListsTheInterfaceOfAnOuterAddress(t *testing.T) {
	h, own := home("", "eth0 192.168.1.2/24", "eth1 192.168.2.2/24", "eth2 192.168.3.2/24", "eth3 192.168.4.2/24", "eth4 198.51.100.7/24"), netip.MustParseAddrPort("198.51.100.7:13000")
	h.Outer = []Outer{{Address: own, Link: "eth4", Local: own}}
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	if links := table.List(a, h, 0); slices.Contains(links, own.Addr()) {
		t.Fatalf("listed %v with %s", links, own.Addr())
	}
	for link, want := range map[string]bool{"eth0": true, "eth2": true, "eth3": false, "eth4": true} {
		if got := a.Lists(func(name string) bool { return name == link }); got != want {
			t.Errorf("names an address of %s: %t, want %t", link, got, want)
		}
	}
	// a session can have its attempt beside it for as long as it lasts
	table.Release(a)
	if a.outers != nil || a.Lists(func(string) bool { return true }) {
		t.Errorf("the attempt still lists %v", a.outers)
	}
}

// two hosts that share a network of their second interfaces meet there, whatever public addresses they have besides
func TestSecondLinkComesBeforePublicAddresses(t *testing.T) {
	for name, asks := range map[string]Host{
		"public addresses of its own":         untranslated(home("198.51.100.7:13000", "eth0 198.51.100.7/24", "eth1 10.0.0.10/24")),
		"a NAT in one of the two families":    untranslated(home("198.51.100.7:40112", "eth0 192.168.1.2/24", "eth1 10.0.0.10/24")),
		"a second address of one network":     temporary(),
		"a NAT in the only family it is seen": home("198.51.100.7:40112", "eth0 192.168.1.2/24", "eth1 10.0.0.10/24"),
	} {
		t.Run(name, func(t *testing.T) {
			table, other := NewTable(lower), NewTable(higher)
			there := home("192.0.2.7:40112", "eth0 192.168.7.2/24", "eth1 10.0.0.11/24")
			a := begin(t, table, higher, 0)
			links, public := table.List(a, asks, 0), a.ListPublic()
			got, ok := other.Meet(admit(t, other, lower, Addresses, 0), there, links, public, 0)
			if want := (Meeting{Pair: Pair{"eth1", netip.MustParseAddr("10.0.0.11"), netip.MustParseAddr("10.0.0.10")}}); !ok || got != want {
				t.Errorf("met at %+v, %t, want %+v", got, ok, want)
			}
		})
	}
}

// an address that went behind those of four other links is named as an outer one, and the other end can still have it on a link
func TestLinkBehindTheListedOnesIsTaken(t *testing.T) {
	h, there := bridged("198.51.100.7:13000"), home("198.51.100.8:13000", "eth0 198.51.100.8/24")
	own := netip.MustParseAddr("198.51.100.7")
	table, other := NewTable(lower), NewTable(higher)
	a := begin(t, table, higher, 0)
	a.entry.failures.add(own)
	a.entry.failures.add(own)
	links := table.List(a, h, 0)
	if public := a.ListPublic(); slices.Contains(links, own) || !slices.Equal(public, ports("198.51.100.7:13000")) {
		t.Fatalf("listed %v and %v, want %s behind the links", links, public, own)
	}
	// the document signs its port, so the other end takes it for one of a link
	met, ok := other.Meet(admit(t, other, lower, Addresses, 0), there, append(slices.Clone(links), own), nil, 0)
	if !ok || met.Own.IsValid() {
		t.Fatalf("met at %+v, %t, want a link", met, ok)
	}
	if pair, _, ok := table.Accept(a, h, met.Remote, met.Local, 0); !ok || pair != (Pair{"eth0", own, netip.MustParseAddr("198.51.100.8")}) {
		t.Errorf("accepted %+v, %t", pair, ok)
	}
	if count := table.public.count(higher, 0); count != 0 {
		t.Errorf("%d attempts at a public address count", count)
	}
}

// an outer address is one of a link only where no NAT changes it and the other end is on its network, and what Accept refuses is left to AcceptPublic
func TestOuterAddressIsNoLinkElsewhere(t *testing.T) {
	for name, tc := range map[string]struct {
		host       Host
		own, other string
	}{
		"the other end off its network": {bridged("198.51.100.7:13000"), "198.51.100.7:13000", "192.0.2.8:20000"},
		"a port that a NAT moved":       {bridged("198.51.100.7:40112"), "198.51.100.7:40112", "198.51.100.8:20000"},
		"an address of a NAT":           {home("198.51.100.7:40112", "eth0 192.168.1.2/24"), "198.51.100.7:40112", "198.51.100.8:20000"},
		"an address on the loopback":    {home("198.51.100.7:13000", "lo 198.51.100.7/32", "eth0 10.0.0.2/30"), "198.51.100.7:13000", "192.0.2.8:20000"},
	} {
		t.Run(name, func(t *testing.T) {
			own, other := netip.MustParseAddrPort(tc.own), netip.MustParseAddrPort(tc.other)
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			a.entry.failures.add(own.Addr())
			a.entry.failures.add(own.Addr())
			table.List(a, tc.host, 0)
			if pair, lost, ok := table.Accept(a, tc.host, own.Addr(), other.Addr(), 0); ok || lost {
				t.Fatalf("accepted %+v as one of a link: %t, lost: %t", pair, ok, lost)
			}
			if meeting, _, ok := table.AcceptPublic(a, tc.host, own, other, 0); !ok || meeting.Own != own || table.public.count(higher, 0) != 1 {
				t.Errorf("then accepted %+v, %t, with %d attempts counted", meeting, ok, table.public.count(higher, 0))
			}
		})
	}
}

// an outer address that went ends the attempt without a failure, as a listed one does, also where the host has another address on its network
func TestLostOuterAddressEndsTheAttempt(t *testing.T) {
	own := netip.MustParseAddr("198.51.100.7")
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	a.entry.failures.add(own)
	a.entry.failures.add(own)
	if links := table.List(a, bridged("198.51.100.7:13000"), 0); slices.Contains(links, own) {
		t.Fatalf("listed %v with %s", links, own)
	}
	if pair, lost, ok := table.Accept(a, home("", "eth0 198.51.100.9/24"), own, netip.MustParseAddr("198.51.100.8"), 0); ok || !lost {
		t.Fatalf("accepted %+v: %t, lost: %t", pair, ok, lost)
	}
	table.Fail(a, 0)
	if went, failed := a.entry.absent.live(0), a.entry.holdoff.live(0); !went || failed {
		t.Errorf("the attempt ended for its address: %t, as a failure: %t", went, failed)
	}
}

func TestMeet(t *testing.T) {
	const outer = "198.51.100.8:40113"
	behind := home(outer, "eth0 192.168.1.3/24")
	both := behind
	both.Outer = append(both.Outer, Outer{netip.MustParseAddrPort("[2001:db8::8]:13000"), "eth0", netip.MustParseAddrPort("[2001:db8::8]:13000")})
	for _, tc := range []struct {
		name          string
		host          Host
		links, public string
		// failed holds the addresses of this end whose last two attempts failed, in that order
		failed           string
		local, own, with string
	}{
		{"no link", behind, "", "198.51.100.7:40112", "", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"a link first", behind, "192.168.1.2", "198.51.100.7:40112", "", "192.168.1.3", "", ""},
		{"a link of another network", behind, "192.168.2.2", "198.51.100.7:40112", "", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"a link that failed", behind, "192.168.1.2", "198.51.100.7:40112", "192.168.1.3", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"a link that failed and nothing else", behind, "192.168.1.2", "", "192.168.1.3", "192.168.1.3", "", ""},
		{"both failed, the link first", behind, "192.168.1.2", "198.51.100.7:40112", "192.168.1.3 198.51.100.8", "192.168.1.3", "", ""},
		{"both failed, the outer address first", behind, "192.168.1.2", "198.51.100.7:40112", "198.51.100.8 192.168.1.3", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"no outer address here", home("", "eth0 192.168.1.3/24"), "", "198.51.100.7:40112", "", "", "", ""},
		{"an outer address with a port no host has", home("198.51.100.8:0", "eth0 192.168.1.3/24"), "", "198.51.100.7:40112", "", "", "", ""},
		{"no outer address of the family", behind, "", "[2001:db8::7]:13000", "", "", "", ""},
		{"the family this end has one of", behind, "", "[2001:db8::7]:13000 198.51.100.7:40112", "", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"the order of the other end", both, "", "[2001:db8::7]:13000 198.51.100.7:40112", "", "2001:db8::8", "[2001:db8::8]:13000", "[2001:db8::7]:13000"},
		{"the first family failed", both, "", "[2001:db8::7]:13000 198.51.100.7:40112", "2001:db8::8", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"both families failed, the first one first", both, "", "[2001:db8::7]:13000 198.51.100.7:40112", "2001:db8::8 198.51.100.8", "2001:db8::8", "[2001:db8::8]:13000", "[2001:db8::7]:13000"},
		{"the link and the first family failed", both, "192.168.1.2", "[2001:db8::7]:13000 198.51.100.7:40112", "192.168.1.3 2001:db8::8", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"the link failed after both families", both, "192.168.1.2", "[2001:db8::7]:13000 198.51.100.7:40112", "198.51.100.8 2001:db8::8 192.168.1.3", "192.168.1.3", outer, "198.51.100.7:40112"},
		{"the link failed before both families", both, "192.168.1.2", "[2001:db8::7]:13000 198.51.100.7:40112", "192.168.1.3 2001:db8::8 198.51.100.8", "192.168.1.3", "", ""},
		{"nothing named", behind, "", "", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(higher)
			a := admit(t, table, lower, Addresses, 0)
			for _, address := range addresses(tc.failed) {
				a.entry.failures.add(address)
				a.entry.failures.add(address)
			}
			got, ok := table.Meet(a, tc.host, addresses(tc.links), ports(tc.public), 0)
			var want Meeting
			if tc.local != "" {
				want.Pair = Pair{"eth0", netip.MustParseAddr(tc.local), netip.Addr{}}
				if tc.own != "" {
					want.Own, want.Other = netip.MustParseAddrPort(tc.own), netip.MustParseAddrPort(tc.with)
					want.Remote = want.Other.Addr()
				} else {
					want.Remote = addresses(tc.links)[0]
				}
			}
			if ok != (tc.local != "") || got != want {
				t.Fatalf("met at %+v, %t, want %+v", got, ok, want)
			}
			if count := table.public.count(lower, 0); (count == 1) != (tc.own != "") {
				t.Errorf("%d attempts at a public address count", count)
			}
		})
	}
}

// two hosts with public addresses of IPv6 and a NAT for IPv4 go to IPv4 once two attempts over IPv6 failed, whichever of them asks
func TestFailedPublicPairGivesWayToTheOtherFamily(t *testing.T) {
	for name, asks := range map[string][3]int{"one end asks": {0, 0, 0}, "the other end asks": {1, 1, 1}, "the ends take turns": {0, 1, 0}} {
		t.Run(name, func(t *testing.T) {
			r := newPublicRun()
			for end, text := range []string{"2001:db8:1::7", "2001:db8:2::7"} {
				own := netip.AddrPortFrom(netip.MustParseAddr(text), 13000)
				h := host(r.hosts[end].IPv4, family("eth0", "eth0 "+text+"/64"))
				h.Near = append(r.hosts[end].Near, h.IPv6.Links[0].Prefixes...)
				h.Outer = append(r.hosts[end].Outer, Outer{Address: own, Link: "eth0", Local: own})
				r.hosts[end] = h
			}
			for i, end := range asks {
				now := time.Duration(i) * time.Hour
				table, other, near, far := r.tables[end], r.tables[1-end], r.hosts[end], r.hosts[1-end]
				table.Demand(r.ids[1-end], wanted, now)
				a := table.Ask(now+dialedWait, always)
				if a == nil {
					t.Fatalf("attempt %d did not begin", i+1)
				}
				links := table.List(a, near, now)
				// the document signs the port of each address on a link, so the other end can take a public one of them beyond its links
				var public []netip.AddrPort
				for _, address := range links {
					if far.Public(address) {
						public = append(public, netip.AddrPortFrom(address, 13000))
					}
				}
				arrived := admit(t, other, r.ids[end], Addresses, now)
				met, ok := other.Meet(arrived, far, links, append(public, a.ListPublic()...), now)
				if want := i < failuresBehind; !ok || met.Own.Addr().Is6() != want {
					t.Fatalf("attempt %d met at %+v, %t, want IPv6: %t", i+1, met, ok, want)
				}
				if _, _, ok := table.AcceptPublic(a, near, met.Other, met.Own, now); !ok {
					t.Fatalf("attempt %d has no pair at the end that asked", i+1)
				}
				fail(table, a, now)
				fail(other, arrived, now)
			}
		})
	}
}

func TestAcceptPublic(t *testing.T) {
	const outer, other = "198.51.100.7:40112", "198.51.100.8:40113"
	h := home(outer, "eth0 192.168.1.2/24", "eth1 192.0.2.10/24")
	h.IPv6 = family("eth0", "eth0 2001:db8::7/64")
	h.Held = append(h.Held, netip.MustParseAddr("2001:db8::7"))
	moved := home("198.51.100.9:40112", "eth0 192.168.2.2/24")
	for _, tc := range []struct {
		name, own, other string
		host             Host
		local, link      string
		failure          bool
	}{
		{"its outer address", outer, other, h, "192.168.1.2", "eth0", true},
		{"an address of a link that needs no NAT", "192.0.2.10:13000", other, h, "192.0.2.10", "eth1", true},
		{"such an address of IPv6", "[2001:db8::7]:13000", "[2001:db8:1::8]:13000", h, "2001:db8::7", "eth0", true},
		{"a private address of a link", "192.168.1.2:13000", other, h, "", "", true},
		{"an address it did not name", "198.51.100.7:40113", other, h, "", "", true},
		{"two families", outer, "[2001:db8:1::8]:13000", h, "", "", true},
		{"an outer address of a network this host left", outer, other, moved, "", "", false},
		{"an address of a link this host left", "192.0.2.10:13000", other, moved, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			table.List(a, h, 0)
			got, lost, ok := table.AcceptPublic(a, tc.host, netip.MustParseAddrPort(tc.own), netip.MustParseAddrPort(tc.other), 0)
			var want Meeting
			if tc.local != "" {
				want = Meeting{Pair{tc.link, netip.MustParseAddr(tc.local), netip.MustParseAddrPort(tc.other).Addr()}, netip.MustParseAddrPort(tc.own), netip.MustParseAddrPort(tc.other)}
			}
			if ok != (tc.local != "") || got != want {
				t.Fatalf("accepted %+v, %t, want %+v", got, ok, want)
			}
			if lost == tc.failure {
				t.Errorf("the address is lost: %t, want %t", lost, !tc.failure)
			}
			// the attempt goes on while the host has the address its datagrams leave from, whatever its links
			if ended := table.Change(Host{Held: h.Held}, time.Second); ended != nil {
				t.Errorf("a change that keeps the address ends %+v", ended[0])
			}
			table.Fail(a, time.Second)
			if raised := table.nodes[higher].holdoff.Remaining(time.Second) > 0; raised != tc.failure {
				t.Errorf("the delay is raised: %t, want %t", raised, tc.failure)
			}
			if count := table.public.count(higher, 0); (count == 1) != ok {
				t.Errorf("%d attempts at a public address count", count)
			}
		})
	}
}

func TestLostAddressEndsAPublicAttempt(t *testing.T) {
	h := home("198.51.100.7:40112", "eth0 192.168.1.2/24")
	table := NewTable(higher)
	a := admit(t, table, lower, Addresses, 0)
	if _, ok := table.Meet(a, h, nil, ports("198.51.100.8:40113"), 0); !ok {
		t.Fatal("the two ends did not meet")
	}
	if ended := table.Change(home("", "eth0 192.168.2.2/24"), time.Second); !slices.Equal(ended, []*Attempt{a}) {
		t.Errorf("the change ended %v, want the attempt", ended)
	}
}

// publicRun is two ends that want each other's addresses every second and find no way but between their outer ones, where no dial passes
type publicRun struct {
	tables [2]*Table
	hosts  [2]Host
	ids    [2]identity.Identity
	// closes holds what ends an attempt and when
	closes []publicClose
	// begun is when each attempt began, and sent when each end began to send to the other's outer address
	begun []time.Duration
	sent  [2][]time.Duration
}

type publicClose struct {
	at  time.Duration
	run func(now time.Duration)
}

func newPublicRun() *publicRun {
	return &publicRun{
		tables: [2]*Table{NewTable(lower), NewTable(higher)}, ids: [2]identity.Identity{lower, higher},
		hosts: [2]Host{home("198.51.100.7:40112", "eth0 192.168.1.2/24"), home("192.0.2.7:40112", "eth0 192.168.2.2/24")},
	}
}

// moves has the host of end get another outer address and tell its table
func (r *publicRun) moves(end int, now time.Duration) {
	outer := &r.hosts[end].Outer[0]
	outer.Address = netip.AddrPortFrom(outer.Address.Addr(), 40000+(outer.Address.Port()+1)%20000)
	r.tables[end].Change(r.hosts[end], now)
}

func (r *publicRun) attempt(end int, a *Attempt, now time.Duration) {
	r.begun = append(r.begun, now)
	asks, answers := r.tables[end], r.tables[1-end]
	links, public := asks.List(a, r.hosts[end], now), a.ListPublic()
	arrived, _ := answers.Admit(r.ids[end], false, now)
	if arrived == nil || arrived.Answer != Addresses {
		asks.Refused(a, now)
		asks.Release(a)
		if arrived != nil {
			answers.Release(arrived)
		}
		return
	}
	took := time.Second
	if meeting, ok := answers.Meet(arrived, r.hosts[1-end], links, public, now); ok {
		took = publicDial
		r.sent[1-end] = append(r.sent[1-end], now)
		if _, _, ok := asks.AcceptPublic(a, r.hosts[end], meeting.Other, meeting.Own, now); ok {
			r.sent[end] = append(r.sent[end], now)
		}
	}
	r.closes = append(r.closes, publicClose{now + took, func(now time.Duration) {
		asks.Fail(a, now)
		asks.Release(a)
		answers.Fail(arrived, now)
		answers.Release(arrived)
	}})
}

func (r *publicRun) second(now time.Duration) {
	r.closes = slices.DeleteFunc(r.closes, func(c publicClose) bool {
		if c.at <= now {
			c.run(now)
		}
		return c.at <= now
	})
	for end, table := range r.tables {
		table.Demand(r.ids[1-end], wanted, now)
		for a := table.Ask(now, always); a != nil; a = table.Ask(now, always) {
			r.attempt(end, a, now)
		}
	}
}

// most is the largest number of times in any window
func most(times []time.Duration, window time.Duration) (most int) {
	for i, from := range times {
		count := 0
		for _, at := range times[i:] {
			if at-from < window {
				count++
			}
		}
		most = max(most, count)
	}
	return most
}

func within(times []time.Duration, end time.Duration) int {
	return len(slices.DeleteFunc(slices.Clone(times), func(at time.Duration) bool { return at >= end }))
}

// a change of the network asks regardless of the delay after a failure, so the delay alone does not bound the attempts of an hour
// each attempt past the limit still begins and fails as the others do, so begun counts those there would be without one
func TestPublicAttemptsInAnHour(t *testing.T) {
	for _, tc := range []struct {
		name string
		// every is how far apart the changes of each end's network are, and zero without any
		every [2]time.Duration
		// bound is whether the delay alone keeps the attempts within the limit
		bound bool
	}{
		{"no change", [2]time.Duration{}, true},
		{"one end every 30 minutes", [2]time.Duration{30 * time.Minute, 0}, true},
		{"one end every 5 minutes", [2]time.Duration{5 * time.Minute, 0}, false},
		{"one end every minute", [2]time.Duration{time.Minute, 0}, false},
		{"the other end every minute", [2]time.Duration{0, time.Minute}, false},
		{"both ends every minute", [2]time.Duration{time.Minute, time.Minute}, false},
		{"one end every 10 seconds", [2]time.Duration{10 * time.Second, 0}, false},
		{"the other end every 10 seconds", [2]time.Duration{0, 10 * time.Second}, false},
		{"both ends every second", [2]time.Duration{time.Second, time.Second}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newPublicRun()
			for now := time.Duration(0); now < publicRunHours*time.Hour; now += time.Second {
				for end, every := range tc.every {
					if every != 0 && now != 0 && now%every == 0 {
						r.moves(end, now)
					}
				}
				r.second(now)
			}
			t.Logf("%d attempts began in the first hour and %d in %d hours, of which %d and %d went to a public address",
				within(r.begun, time.Hour), len(r.begun), publicRunHours, within(r.sent[0], time.Hour), len(r.sent[0]))
			if got := within(r.begun, time.Hour); (got <= publicAttempts) != tc.bound {
				t.Errorf("%d attempts began in the first hour, want no more than %d: %t", got, publicAttempts, tc.bound)
			}
			for end, sent := range r.sent {
				if got := most(sent, publicWindow); got > publicAttempts || !tc.bound && got != publicAttempts {
					t.Errorf("end %d began to send to the other's public address %d times in an hour, want %d", end, got, publicAttempts)
				}
			}
		})
	}
}

// a node that asks again at once, whatever came of its last attempt and from wherever, gets no more than the others
func TestPublicAttemptsOfANodeThatProvokesThem(t *testing.T) {
	h := home("198.51.100.7:40112", "eth0 192.168.1.2/24")
	for name, ends := range map[string]func(table *Table, a *Attempt, now time.Duration){
		"no dial comes":                     func(table *Table, a *Attempt, now time.Duration) { table.Fail(a, now) },
		"each session is replaced":          func(table *Table, a *Attempt, now time.Duration) { table.End(table.Adopt(a, false, now), Dropped, now) },
		"each session ends without payload": func(table *Table, a *Attempt, now time.Duration) { table.End(table.Adopt(a, false, now), Unused, now) },
		"each session ends after payload":   func(table *Table, a *Attempt, now time.Duration) { table.End(table.Adopt(a, false, now), Used, now) },
		"this end's network changes":        func(table *Table, a *Attempt, now time.Duration) { table.Fail(a, now); table.Change(h, now) },
		"the trust document drops it, for now": func(table *Table, a *Attempt, now time.Duration) {
			table.Fail(a, now)
			table.Retain(func(identity.Identity) bool { return false })
		},
	} {
		t.Run(name, func(t *testing.T) {
			table := NewTable(lower)
			var asked, sent []time.Duration
			for now := time.Duration(0); now < publicRunHours*time.Hour; now += time.Second {
				// a new address and port each time, and another endpoint of the node
				from := higher.At(fmt.Sprint(int(now/time.Second) % 7))
				a, _ := table.Admit(from, false, now)
				if a == nil {
					continue
				}
				if a.Answer == Addresses {
					asked = append(asked, now)
					other := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(now / time.Second % 251)}), uint16(20000+now/time.Second))
					if _, ok := table.Meet(a, h, nil, []netip.AddrPort{other}, now); ok {
						sent = append(sent, now)
						ends(table, a, now)
					} else {
						table.Fail(a, now)
					}
				}
				table.Release(a)
			}
			t.Logf("%d attempts were let in in the first hour, and %d of them went to a public address", within(asked, time.Hour), within(sent, time.Hour))
			if got := most(sent, publicWindow); got != publicAttempts {
				t.Errorf("it had %d attempts in an hour, want %d", got, publicAttempts)
			}
			if got := within(asked, time.Hour); got <= publicAttempts {
				t.Errorf("only %d attempts were let in, which tests no limit", got)
			}
		})
	}
}

// an attempt past the limit still has the links
func TestLinksNeedNoPublicAttempt(t *testing.T) {
	asks, answers := NewTable(lower), NewTable(higher)
	here, there := home("198.51.100.7:40112", "eth0 192.168.1.2/24"), home("192.0.2.7:40112", "eth0 192.168.1.3/24")
	for range publicAttempts {
		asks.public.take(higher, 0)
		answers.public.take(lower, 0)
	}
	a := begin(t, asks, higher, 0)
	links, public := asks.List(a, here, 0), a.ListPublic()
	if !slices.Equal(links, addresses("192.168.1.2")) || public != nil || !a.Limited {
		t.Errorf("the question names %v and %v, limited %t, want the link alone", links, public, a.Limited)
	}
	arrived := admit(t, answers, lower, Addresses, 0)
	meeting, ok := answers.Meet(arrived, there, links, ports("198.51.100.7:40112"), 0)
	if want := (Meeting{Pair: Pair{"eth0", netip.MustParseAddr("192.168.1.3"), netip.MustParseAddr("192.168.1.2")}}); !ok || meeting != want {
		t.Errorf("the two met at %+v, %t, want %+v", meeting, ok, want)
	}
	if meeting, ok := answers.Meet(arrived, there, nil, ports("198.51.100.7:40112"), 0); ok || !arrived.Limited {
		t.Errorf("past the limit the two met at %+v", meeting)
	}
	if meeting, ok := answers.Meet(arrived, there, nil, ports("198.51.100.7:40112"), publicWindow); !ok {
		t.Errorf("an hour later the two met at %+v, %t", meeting, ok)
	}
}

func TestFullPublicLimitTakesNoFurtherNode(t *testing.T) {
	limit := make(publicLimit)
	node := func(n int) identity.Identity { return identity.MustParse(fmt.Sprintf("example/n%d", n)) }
	for n := range maxNodes {
		if !limit.take(node(n), time.Duration(n)) {
			t.Fatalf("node %d got no attempt", n)
		}
	}
	if limit.take(node(maxNodes), publicWindow-1) {
		t.Error("a node got an attempt from a full table")
	}
	if !limit.take(node(5), publicWindow-1) {
		t.Error("a node the full table knows got no second attempt")
	}
	if len(limit) != maxNodes {
		t.Errorf("the table holds %d nodes, want %d", len(limit), maxNodes)
	}
	// the first one's hour is over
	if !limit.take(node(maxNodes), publicWindow) || len(limit) != maxNodes {
		t.Errorf("a node got no attempt once a place was free, with %d nodes held", len(limit))
	}
}

func TestKeptCountsPublicAttempts(t *testing.T) {
	table := NewTable(lower)
	table.public.take(higher, 0)
	table.public.take(higher, time.Minute)
	for now, want := range map[time.Duration]int{time.Minute: 2, publicWindow: 1, publicWindow + time.Minute: 0} {
		if got := table.Kept(now)[higher].Public; got != want {
			t.Errorf("at %v the table has %d attempts at a public address, want %d", now, got, want)
		}
	}
}
