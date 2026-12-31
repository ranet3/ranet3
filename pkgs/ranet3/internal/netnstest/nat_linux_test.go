// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

const (
	natHostPort = 4500
	// natAskedPort is where the one the host sends to listens, and the other two are ports of the same address
	natAskedPort, natOtherPort, natThirdPort = 7001, 7002, 7003
	// natWait bounds the wait for a datagram that has to arrive
	natWait = 10 * time.Second
)

// natSocket is a UDP socket of host
func natSocket(t *testing.T, host *Host, port uint16) *net.UDPConn {
	t.Helper()
	var conn *net.UDPConn
	if err := host.Do(func() (err error) {
		conn, err = net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func natSend(t *testing.T, from *net.UDPConn, to netip.AddrPort, text string) {
	t.Helper()
	if _, err := from.WriteToUDPAddrPort([]byte(text), to); err != nil {
		t.Fatalf("send to %s: %v", to, err)
	}
}

// natReceive is the next datagram of conn and its source, and false once wait is over
func natReceive(t *testing.T, conn *net.UDPConn, wait time.Duration) (string, netip.AddrPort, bool) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return "", netip.AddrPort{}, false
	}
	return string(buf[:n]), netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), true
}

// natSeen is where at sees a datagram of host come from
func natSeen(t *testing.T, host, at *net.UDPConn, to netip.AddrPort) netip.AddrPort {
	t.Helper()
	natSend(t, host, to, "seen")
	_, from, ok := natReceive(t, at, natWait)
	if !ok {
		t.Fatalf("no datagram of the host reached %s", to)
	}
	return from
}

// natLetIn reads what host received and sorts it, up to a last datagram from sender to at that follows once wanted of them arrived
func natLetIn(t *testing.T, host, sender *net.UDPConn, at netip.AddrPort, wanted int) (texts []string) {
	t.Helper()
	const last = "last"
	for {
		if len(texts) == wanted {
			natSend(t, sender, at, last)
		}
		text, _, ok := natReceive(t, host, natWait)
		if !ok || text == last {
			slices.Sort(texts)
			return texts
		}
		texts = append(texts, text)
	}
}

// each kind of NAT maps the host's port and lets others in as RFC 4787 sections 4.1 and 5 define the behavior it names
func TestNATMapsAndFiltersAsItSays(t *testing.T) {
	home := NAT{Mapping: PortKept}
	for name, test := range map[string]struct {
		nats []NAT
		// each is whether two destinations see two ports, and admits what gets in after the host sent to the one it asks
		each   bool
		admits []string
	}{
		"kept port, filter by port":            {nats: []NAT{home}, admits: []string{"asked"}},
		"kept port, filter by address":         {nats: []NAT{{Mapping: PortKept, Filtering: FilterAddress}}, admits: []string{"asked", "other port"}},
		"kept port, no filter":                 {nats: []NAT{{Mapping: PortKept, Filtering: FilterNone}}, admits: []string{"asked", "other address", "other port"}},
		"moved port, filter by port":           {nats: []NAT{{Mapping: PortMoved}}, admits: []string{"asked"}},
		"moved port, filter by address":        {nats: []NAT{{Mapping: PortMoved, Filtering: FilterAddress}}, admits: []string{"asked", "other port"}},
		"moved port, no filter":                {nats: []NAT{{Mapping: PortMoved, Filtering: FilterNone}}, admits: []string{"asked", "other address", "other port"}},
		"a port for each destination":          {nats: []NAT{{Mapping: PortEach}}, each: true, admits: []string{"asked"}},
		"a firewall":                           {nats: []NAT{{}}, admits: []string{"asked"}},
		"a home behind a carrier":              {nats: []NAT{home, {Mapping: PortMoved, Filtering: FilterNone}}, admits: []string{"asked"}},
		"a home behind a carrier of each port": {nats: []NAT{home, {Mapping: PortEach}}, each: true, admits: []string{"asked"}},
	} {
		t.Run(name, func(t *testing.T) {
			internet := StartInternet(t)
			near, far := internet.Host(t), internet.Host(t)
			site, outer := internet.Site(t, natHostPort, test.nats...)
			host := natSocket(t, site, natHostPort)
			senders := map[string]*net.UDPConn{"asked": natSocket(t, near, natAskedPort), "other port": natSocket(t, near, natOtherPort), "other address": natSocket(t, far, natAskedPort)}

			seen := natSeen(t, host, senders["asked"], netip.AddrPortFrom(near.IPv4, natAskedPort))
			if seen.Addr() != outer.Addr() || !test.each && seen != outer {
				t.Errorf("the first destination sees %s, want %s", seen, outer)
			}
			for name, sender := range senders {
				natSend(t, sender, seen, name)
			}
			if admitted := natLetIn(t, host, senders["asked"], seen, len(test.admits)); !slices.Equal(admitted, test.admits) {
				t.Errorf("the NAT let in %q, want %q", admitted, test.admits)
			}

			again := natSeen(t, host, senders["other address"], netip.AddrPortFrom(far.IPv4, natAskedPort))
			if again.Addr() != seen.Addr() || (again != seen) != test.each {
				t.Errorf("two destinations see %s and %s, want two ports %v", seen, again, test.each)
			}
		})
	}
}

// a router that takes a datagram ahead of the host's first one as its own gives the host another port toward its sender, and one that drops it does not
func TestNATThatTakesAnEarlyDatagramMovesThePort(t *testing.T) {
	for name, takes := range map[string]bool{"taken": true, "dropped": false} {
		t.Run(name, func(t *testing.T) {
			internet := StartInternet(t)
			early, late := internet.Host(t), internet.Host(t)
			site, outer := internet.Site(t, natHostPort, NAT{Mapping: PortKept, Takes: takes})
			host := natSocket(t, site, natHostPort)
			first, second := natSocket(t, early, natAskedPort), natSocket(t, late, natAskedPort)
			natSend(t, first, outer, "early")
			// a round trip on the same way, so the early datagram is through
			if seen := natSeen(t, host, second, netip.AddrPortFrom(late.IPv4, natAskedPort)); seen != outer {
				t.Errorf("one that sent nothing sees %s, want %s", seen, outer)
			}
			if seen := natSeen(t, host, first, netip.AddrPortFrom(early.IPv4, natAskedPort)); seen.Addr() != outer.Addr() || (seen != outer) != takes {
				t.Errorf("one whose datagram came early sees %s, want the port of %s moved %v", seen, outer, takes)
			}
		})
	}
}

// a site's IPv6 is translated by no router of it, and filtered by each
func TestSiteFiltersItsIPv6(t *testing.T) {
	internet := StartInternet(t)
	near := internet.Host(t)
	site, _ := internet.Site(t, natHostPort, NAT{Mapping: PortKept}, NAT{Mapping: PortMoved})
	host, asked, other, third := natSocket(t, site, natHostPort), natSocket(t, near, natAskedPort), natSocket(t, near, natOtherPort), natSocket(t, near, natThirdPort)
	want := netip.AddrPortFrom(site.IPv6, natHostPort)
	natSend(t, asked, want, "early")
	// a round trip with another port on the same way, so the early datagram is through
	natSeen(t, host, third, netip.AddrPortFrom(near.IPv6, natThirdPort))
	natSend(t, third, want, "third")
	if text, _, _ := natReceive(t, host, natWait); text != "third" {
		t.Errorf("the site let in %q ahead of the host's first datagram to its sender", text)
	}
	if seen := natSeen(t, host, asked, netip.AddrPortFrom(near.IPv6, natAskedPort)); seen != want {
		t.Errorf("the host is seen at %s, want its own %s", seen, want)
	}
	natSend(t, other, want, "other port")
	natSend(t, asked, want, "asked")
	if text, _, _ := natReceive(t, host, natWait); text != "asked" {
		t.Errorf("the first datagram let in is %q, want that of whom the host sent to", text)
	}
}

// a cut ends the way between two addresses in both directions, and each keeps its way to a third one and back
func TestCutEndsTheWayBetweenTwoAddresses(t *testing.T) {
	for family, of := range map[string]func(*Host) netip.Addr{
		"IPv4": func(host *Host) netip.Addr { return host.IPv4 },
		"IPv6": func(host *Host) netip.Addr { return host.IPv6 },
	} {
		t.Run(family, func(t *testing.T) {
			internet := StartInternet(t)
			var sockets [3]*net.UDPConn
			var at [3]netip.AddrPort
			for i := range sockets {
				host := internet.Host(t)
				sockets[i], at[i] = natSocket(t, host, natHostPort), netip.AddrPortFrom(of(host), natHostPort)
			}
			if seen := natSeen(t, sockets[0], sockets[1], at[1]); seen != at[0] {
				t.Errorf("ahead of the cut the first host is seen at %s, want %s", seen, at[0])
			}
			internet.Cut(t, at[0].Addr(), at[1].Addr())
			for i := range 2 {
				natSend(t, sockets[i], at[1-i], "cut")
				natSeen(t, sockets[i], sockets[2], at[2])
				natSend(t, sockets[2], at[1-i], "third")
				if text, _, _ := natReceive(t, sockets[1-i], natWait); text != "third" {
					t.Errorf("%s received %q behind the cut, want the datagram of the third host", at[1-i], text)
				}
			}
		})
	}
}

// a routed host is seen at the address its loopback holds, and reached there
func TestRoutedHostSendsFromItsLoopback(t *testing.T) {
	internet := StartInternet(t)
	near, routed := internet.Host(t), internet.Routed(t)
	host, asked, want := natSocket(t, routed, natHostPort), natSocket(t, near, natAskedPort), netip.AddrPortFrom(routed.IPv4, natHostPort)
	if seen := natSeen(t, host, asked, netip.AddrPortFrom(near.IPv4, natAskedPort)); seen != want {
		t.Errorf("the host is seen at %s, want %s", seen, want)
	}
	natSend(t, asked, want, "asked")
	if text, _, _ := natReceive(t, host, natWait); text != "asked" {
		t.Errorf("the host received %q at its own address", text)
	}
}
