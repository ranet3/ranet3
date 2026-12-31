// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Mapping is which outer port a NAT gives a host's port, in the terms of RFC 4787 section 4.1
type Mapping int

const (
	// Untranslated keeps the host's address, so the router is a firewall alone
	Untranslated Mapping = iota
	// PortKept and PortMoved are endpoint-independent, one outer port for every destination
	// PortKept has it equal the host's own where that is free, as linux's masquerade does
	PortKept
	PortMoved
	// PortEach is address and port-dependent, an outer port of its own for each destination
	PortEach
)

// Filtering is whom a NAT lets in at a mapped port, in the terms of RFC 4787 section 5
type Filtering int

const (
	// FilterPort is address and port-dependent, the answers of whom the host sent to
	FilterPort Filtering = iota
	// FilterAddress is address-dependent, any port of an address the host sent to
	FilterAddress
	// FilterNone is endpoint-independent
	FilterNone
)

// NAT describes how a router treats the UDP of the host behind it
type NAT struct {
	Mapping   Mapping
	Filtering Filtering
	// Takes has the router deliver to itself a datagram that is for no host, where it drops one otherwise
	// linux then holds an entry for it, and gives the host another outer port toward its sender
	Takes bool
}

const (
	// natMovedPort is the outer port PortMoved gives the host's port
	natMovedPort = 20001
	// natOut and natIn are a router's links toward the core and the host
	natOut, natIn = "out", "in"
	// natHostLink is the link of a host
	natHostLink = "eth0"
)

// Internet is a core router and the links it joins, one for each host or site
type Internet struct {
	core  *Thread
	links int
}

// Host is a host of an Internet
type Host struct {
	*Thread
	IPv4, IPv6 netip.Addr
}

// natLink is the addresses of a link's two ends in both families, the end toward the core first
type natLink struct{ ipv4, ipv6 [2]netip.Prefix }

// StartInternet starts an Internet that joins nothing, and skips t without root or nft
func StartInternet(t testing.TB) *Internet {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("a network namespace of its own needs root on linux")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft to write a NAT with")
	}
	return &Internet{core: startRouter(t)}
}

func startRouter(t testing.TB) *Thread {
	t.Helper()
	router := StartThread(t)
	if err := router.Do(func() error {
		for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
			if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("have a router forward: %v", err)
	}
	return router
}

// Host joins a host that everyone reaches at its own addresses
func (n *Internet) Host(t testing.TB) *Host {
	t.Helper()
	n.links++
	link := natLink{publicLink("203.0.113.0", n.links), n.siteLink(0)}
	host := &Host{StartThread(t), link.ipv4[1].Addr(), link.ipv6[1].Addr()}
	n.join(t, n.core, fmt.Sprintf("site%d", n.links), host.Thread, natHostLink, link)
	return host
}

// Routed joins a host whose public IPv4 address stands on its loopback, routed there over a link with private ones, and which sends from it
// it is the only one of its Internet, whose core has the near end of that link
func (n *Internet) Routed(t testing.TB) *Host {
	t.Helper()
	n.links++
	link := natLink{ends("192.168.1.1/24", "192.168.1.2/24"), n.siteLink(0)}
	host := &Host{StartThread(t), publicLink("198.51.100.0", n.links)[1].Addr(), link.ipv6[1].Addr()}
	n.join(t, n.core, fmt.Sprintf("site%d", n.links), host.Thread, natHostLink, link)
	own, gateway := netip.PrefixFrom(host.IPv4, host.IPv4.BitLen()), link.ipv4[0].Addr()
	route(t, n.core, link.ipv4[1].Addr(), own)
	if err := host.Do(func() error {
		index, err := linkToward(gateway)
		if err != nil {
			return err
		}
		netlink, err := OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		if err := netlink.AddAddresses("lo", own); err != nil {
			return err
		}
		// struct rtmsg of the default route
		header := []byte{unix.AF_INET, 0, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0, 0, 0, 0}
		return netlink.Request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, slices.Concat(header,
			Attr(unix.RTA_GATEWAY, gateway.AsSlice()), Attr(unix.RTA_OIF, U32(uint32(index))), Attr(unix.RTA_PREFSRC, own.Addr().AsSlice())))
	}); err != nil {
		t.Fatalf("have a host send from %s: %v", own, err)
	}
	return host
}

// Site joins a host whose UDP port goes through nats, the one next to the host first, and returns where everyone sees that port over IPv4
// that has port 0 where a NAT gives each destination a port of its own
// each host behind a NAT has the same private address, as in two homes with one kind of router
// its IPv6 address is translated nowhere, and each router filters it as it does IPv4
func (n *Internet) Site(t testing.TB, port uint16, nats ...NAT) (*Host, netip.AddrPort) {
	t.Helper()
	n.links++
	up, upName := n.core, fmt.Sprintf("site%d", n.links)
	link := natLink{ipv4: publicLink("203.0.113.0", n.links)}
	outer := link.ipv4[1].Addr()
	host := &Host{Thread: StartThread(t)}
	for level := range nats {
		nat := nats[len(nats)-1-level]
		last := level == len(nats)-1
		router := startRouter(t)
		link.ipv6 = n.siteLink(level)
		n.join(t, up, upName, router, natOut, link)
		gateway := link
		switch {
		case !last:
			link = natLink{ipv4: ends("100.64.0.1/30", "100.64.0.2/30")}
		case nat.Mapping == Untranslated:
			link = natLink{ipv4: publicLink("198.51.100.0", n.links)}
			outer = link.ipv4[1].Addr()
			route(t, up, gateway.ipv4[1].Addr(), link.ipv4[1].Masked())
		default:
			link = natLink{ipv4: ends("192.168.1.1/24", "192.168.1.2/24")}
		}
		// the port the next router or the host sends the host's port from
		inner := port
		for _, before := range nats[:len(nats)-1-level] {
			inner = before.maps(inner)
		}
		nat.write(t, router, gateway.ipv4[1].Addr(), link.ipv4[1].Addr(), inner)
		up, upName = router, natIn
	}
	link.ipv6 = n.siteLink(len(nats))
	n.join(t, up, upName, host.Thread, natHostLink, link)
	host.IPv4, host.IPv6 = link.ipv4[1].Addr(), link.ipv6[1].Addr()
	for _, nat := range nats {
		port = nat.maps(port)
	}
	return host, netip.AddrPortFrom(outer, port)
}

// maps is the outer port of port, and 0 where there is no one port
func (nat NAT) maps(port uint16) uint16 {
	switch nat.Mapping {
	case PortMoved:
		return natMovedPort
	case PortEach:
		return 0
	}
	return port
}

func ends(near, far string) [2]netip.Prefix {
	return [2]netip.Prefix{netip.MustParsePrefix(near), netip.MustParsePrefix(far)}
}

// publicLink is the /30 of block at place
func publicLink(block string, place int) [2]netip.Prefix {
	base := netip.MustParseAddr(block).As4()
	base[3] = byte(4 * place)
	near := netip.AddrFrom4(base).Next()
	return [2]netip.Prefix{netip.PrefixFrom(near, 30), netip.PrefixFrom(near.Next(), 30)}
}

// siteNetwork is the IPv6 network of the site joined last, which holds all of its links
func (n *Internet) siteNetwork() netip.Prefix {
	return netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", n.links))
}

func (n *Internet) siteLink(level int) [2]netip.Prefix {
	return ends(fmt.Sprintf("2001:db8:%x:%x::1/64", n.links, level), fmt.Sprintf("2001:db8:%x:%x::2/64", n.links, level))
}

// join links up to down, which sends everything the link does not hold to up, and up the site's IPv6 to down
func (n *Internet) join(t testing.TB, up *Thread, upName string, down *Thread, downName string, link natLink) {
	t.Helper()
	type side struct {
		on        *Thread
		name      string
		addresses []netip.Prefix
		link      *net.Interface
	}
	sides := [2]side{{up, upName, []netip.Prefix{link.ipv4[0], link.ipv6[0]}, nil}, {down, downName, []netip.Prefix{link.ipv4[1], link.ipv6[1]}, nil}}
	at := func(e *side, does string, f func(Netlink) error) {
		t.Helper()
		if err := e.on.Do(func() error {
			netlink, err := OpenNetlink()
			if err != nil {
				return err
			}
			defer netlink.Close()
			return f(netlink)
		}); err != nil {
			t.Fatalf("%s %s: %v", does, e.name, err)
		}
	}
	at(&sides[0], "link", func(netlink Netlink) error { return netlink.AddVeth(upName, downName, 0, down.Path) })
	for i := range sides {
		at(&sides[i], "address", func(netlink Netlink) (err error) {
			if err := netlink.AddAddresses(sides[i].name, sides[i].addresses...); err != nil {
				return err
			}
			sides[i].link, err = net.InterfaceByName(sides[i].name)
			return err
		})
	}
	for i := range sides {
		at(&sides[i], "tell the neighbor to", func(netlink Netlink) error {
			for _, address := range sides[1-i].addresses {
				if err := netlink.holdNeighbor(sides[i].link.Index, address.Addr(), sides[1-i].link.HardwareAddr); err != nil {
					return err
				}
			}
			return nil
		})
	}
	route(t, down, link.ipv4[0].Addr(), netip.MustParsePrefix("0.0.0.0/0"))
	route(t, down, link.ipv6[0].Addr(), netip.MustParsePrefix("::/0"))
	route(t, up, link.ipv6[1].Addr(), n.siteNetwork())
}

// holdNeighbor has link index reach address at hardware for good, so that neither end asks for the other
// linux keeps the neighbors it learns in one table for all network namespaces, those of labs that just ended included
// where that table is full, a router answers no ARP request and the site behind it stays dark
func (n Netlink) holdNeighbor(index int, address netip.Addr, hardware net.HardwareAddr) error {
	// struct ndmsg: the family, three octets of padding, the link, the state, the flags and the type
	message := make([]byte, unix.SizeofNdMsg)
	message[0] = unix.AF_INET6
	if address.Is4() {
		message[0] = unix.AF_INET
	}
	binary.NativeEndian.PutUint32(message[4:], uint32(index))
	binary.NativeEndian.PutUint16(message[8:], unix.NUD_PERMANENT)
	return n.Request(unix.RTM_NEWNEIGH, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, slices.Concat(message, Attr(unix.NDA_DST, address.AsSlice()), Attr(unix.NDA_LLADDR, hardware)))
}

// route has router send to through gateway
func route(t testing.TB, router *Thread, gateway netip.Addr, to netip.Prefix) {
	t.Helper()
	if err := router.Do(func() error {
		index, err := linkToward(gateway)
		if err != nil {
			return err
		}
		netlink, err := OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		return netlink.RouteVia(index, to, gateway)
	}); err != nil {
		t.Fatalf("route %s through %s: %v", to, gateway, err)
	}
}

// linkToward is the index of the link whose network holds neighbor
func linkToward(neighbor netip.Addr) (int, error) {
	links, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, link := range links {
		addresses, err := link.Addrs()
		if err != nil {
			return 0, err
		}
		for _, address := range addresses {
			network, err := netip.ParsePrefix(address.String())
			if err == nil && network.Contains(neighbor) {
				return link.Index, nil
			}
		}
	}
	return 0, fmt.Errorf("no link holds %s", neighbor)
}

// write gives router nat's rules, whose outer address is outer and whose host sends from inner and port
func (nat NAT) write(t testing.TB, router *Thread, outer, inner netip.Addr, port uint16) {
	t.Helper()
	if nat.Filtering != FilterPort && nat.Mapping == PortEach {
		t.Fatal("a mapping for each destination lets in that destination alone here")
	}
	var translate, forward, input []string
	switch nat.Mapping {
	case PortKept:
		translate = append(translate, "masquerade")
	case PortMoved:
		translate = append(translate, fmt.Sprintf("udp sport %d snat ip to %s:%d", port, outer, natMovedPort), "masquerade")
	case PortEach:
		translate = append(translate, "masquerade random,fully-random")
	}
	from4, from6 := "", ""
	switch nat.Filtering {
	case FilterAddress:
		from4, from6 = "ip saddr @heard4", "ip6 saddr @heard6"
	case FilterNone:
		from4, from6 = "meta nfproto ipv4", "meta nfproto ipv6"
	}
	var arrive []string
	if from4 != "" {
		forward = append(forward, fmt.Sprintf("%s udp dport %d accept", from4, port), fmt.Sprintf("%s udp dport %d accept", from6, port))
		if nat.Mapping != Untranslated {
			arrive = append(arrive, fmt.Sprintf("%s udp dport %d dnat ip to %s:%d", from4, nat.maps(port), inner, port))
		}
	}
	if !nat.Takes {
		input = append(input, "ct state new meta l4proto udp drop")
	}
	chain := func(match string, rules []string) string {
		var text strings.Builder
		for _, rule := range rules {
			fmt.Fprintf(&text, "    %s %s\n", match, rule)
		}
		return text.String()
	}
	script := fmt.Sprintf(`table inet site {
  set heard4 { type ipv4_addr; flags dynamic; size 256; }
  set heard6 { type ipv6_addr; flags dynamic; size 256; }
  chain arrive { type nat hook prerouting priority dstnat;
%s  }
  chain leave { type nat hook postrouting priority srcnat;
%s  }
  chain forward { type filter hook forward priority filter; policy drop;
    iifname %[5]q add @heard4 { ip daddr }
    iifname %[5]q add @heard6 { ip6 daddr }
    iifname %[5]q accept
    ct state established,related accept
%[3]s  }
  chain input { type filter hook input priority filter;
%[4]s  }
}
`, chain(fmt.Sprintf("iifname %q", natOut), arrive), chain(fmt.Sprintf("oifname %q meta nfproto ipv4", natOut), translate),
		chain(fmt.Sprintf("iifname %q", natOut), forward), chain(fmt.Sprintf("iifname %q", natOut), input), natIn)
	load(t, router, script)
}

// load has router take the rules of script beside those it has
func load(t testing.TB, router *Thread, script string) {
	t.Helper()
	if err := router.Do(func() error {
		nft := exec.Command("nft", "-f", "-")
		nft.Stdin = strings.NewReader(script)
		if out, err := nft.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}); err != nil {
		t.Fatalf("write the rules of a router: %v\n%s", err, script)
	}
}

// Cut has the core drop what goes between a and b, both ways, and leaves each its way to everyone else
func (n *Internet) Cut(t testing.TB, a, b netip.Addr) {
	t.Helper()
	family := "ip6"
	if a.Is4() {
		family = "ip"
	}
	load(t, n.core, fmt.Sprintf(`table inet cut {
  chain forward { type filter hook forward priority filter;
    %[1]s saddr %[2]s %[1]s daddr %[3]s drop
    %[1]s saddr %[3]s %[1]s daddr %[2]s drop
  }
}
`, family, a, b))
}
