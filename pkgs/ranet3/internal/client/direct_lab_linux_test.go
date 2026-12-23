// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// directLinks join the first two nodes of a lab to each other and each to the third, which they alone dial
var directLinks = []labLink{
	{places: [2]int{0, 1}, ends: [2]netip.Prefix{netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("198.51.100.2/24")}},
	{places: [2]int{0, 2}, ends: [2]netip.Prefix{netip.MustParsePrefix("203.0.113.1/30"), netip.MustParsePrefix("203.0.113.2/30")}},
	{places: [2]int{1, 2}, ends: [2]netip.Prefix{netip.MustParsePrefix("203.0.113.5/30"), netip.MustParsePrefix("203.0.113.6/30")}},
}

const (
	// directEvery is how far apart the packets of the traffic are, and directCarried how many have to arrive for it to flow
	directEvery   = 20 * time.Millisecond
	directCarried = 50
	// directQuiet is how long the nodes stay without traffic
	directQuiet = 3 * time.Second
)

// labSetLink brings node's interface name up or down in its namespace
func labSetLink(t *testing.T, node *labNode, name string, up bool) {
	t.Helper()
	if err := node.ns.Do(func() error {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		message := netnstest.IfInfo(iface.Index, unix.IFF_UP)
		if !up {
			// ifi_flags of struct ifinfomsg, with the one flag still in ifi_change
			binary.NativeEndian.PutUint32(message[8:], 0)
		}
		return netlink.Request(unix.RTM_NEWLINK, 0, message)
	}); err != nil {
		t.Fatalf("set %s's %s up %t: %v", node.name, name, up, err)
	}
}

// labTraffic sends from one node to the other's address until the test ends, and counts what arrives
func labTraffic(t *testing.T, from, to *labNode, own, address netip.Addr) *atomic.Int64 {
	t.Helper()
	listener := labListen(t, to)
	var sender *net.UDPConn
	if err := from.ns.Do(func() (err error) {
		sender, err = net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, lineListen)))
		return err
	}); err != nil {
		t.Fatalf("open the socket of %s: %v", from.name, err)
	}
	var arrived atomic.Int64
	var running sync.WaitGroup
	stop := make(chan struct{})
	running.Go(func() {
		for ticker := time.NewTicker(directEvery); ; {
			select {
			case <-stop:
				ticker.Stop()
				return
			case <-ticker.C:
				_, _ = sender.Write(make([]byte, 100))
			}
		}
	})
	running.Go(func() {
		for payload := make([]byte, 1<<10); ; {
			if _, _, err := listener.ReadFromUDPAddrPort(payload); err != nil {
				return
			}
			arrived.Add(1)
		}
	})
	t.Cleanup(func() {
		close(stop)
		_ = sender.Close()
		_ = listener.Close()
		running.Wait()
	})
	return &arrived
}

// two nodes on one link that dial a transit node alone tell each other nothing until one sends to the other, a change of the link included
// their traffic then goes over the link, through the transit node once the link is lost, and over the link again as it is back
func TestTUNDirectSessionTakesTrafficAndGivesItBack(t *testing.T) {
	specs := lineSpecs(true)
	near, far := specs[0], specs[2]
	far.announce, far.hosts = far.announce[:2], far.hosts[:2]
	near.dial, far.dial = []int{2}, []int{2}
	near.signs, far.signs = true, true
	nodes := startLab(t, []labSpec{near, far, {change: func(cfg *config.Config) { cfg.Cap.Transit = &babel.Transit{} }}}, directLinks)
	ends, transit := nodes[:2], nodes[2]
	addresses := [2]map[int]netip.Addr{lineA, lineC}
	run(t, nodes[0].loopbackNode, nodes[1].loopbackNode, transit.loopbackNode)

	logHandoff(t, nodes[0].client, nodes[1].client)
	paths := [2]string{directPath(ends[1].cfg.Node, ends[0].cfg.Node), directPath(ends[0].cfg.Node, ends[1].cfg.Node)}
	// over is whether each end sends to every address of the other over their direct session, or else through the transit node
	over := func(linked bool) func() bool {
		return func() bool {
			for i, end := range ends {
				for _, family := range []int{4, 6} {
					peer, verdict, _ := end.client.Mesh.Routes.Resolve(addresses[i][family], addresses[1-i][family])
					if verdict != netstack.RoutePeer || (peer.ID == paths[i]) != linked {
						return false
					}
				}
			}
			return true
		}
	}
	waitFor(t, convergeBudget, "each end to send to the other through the transit node", over(false))
	forwarded := transit.client.Mesh.TransitCounters().Forwarded
	time.Sleep(directQuiet)
	for _, up := range []bool{false, true} {
		labSetLink(t, ends[0], labVeth(0, 1), up)
		time.Sleep(directQuiet)
	}
	for _, end := range ends {
		if got := end.client.DebugHandoff(); len(got) != 0 {
			t.Errorf("%s has %+v without traffic", end.name, got)
		}
	}
	if got := transit.client.Mesh.TransitCounters().Forwarded; got != forwarded {
		t.Errorf("%s forwarded %d packets of nodes without traffic", transit.name, got-forwarded)
	}

	arrived := labTraffic(t, ends[0], ends[1], lineA[4], lineC[4])
	flows := func(how string) {
		t.Helper()
		from := arrived.Load()
		waitFor(t, convergeBudget, "the traffic to arrive "+how, func() bool { return arrived.Load() >= from+directCarried })
	}
	waitFor(t, convergeBudget, "each end to send to the other over the link", over(true))
	flows("over the link")
	forwarded = transit.client.Mesh.TransitCounters().Forwarded
	flows("over the link alone")
	if got := transit.client.Mesh.TransitCounters().Forwarded; got != forwarded {
		t.Errorf("%s forwarded %d packets beside the direct session", transit.name, got-forwarded)
	}
	for i, end := range ends {
		nodes := end.client.DebugHandoff()
		if len(nodes) != 1 || nodes[0].Node != ends[1-i].cfg.Node.String() || nodes[0].Session == nil || nodes[0].Session.Address != directLinks[0].ends[i].Addr() || nodes[0].Session.InUse != 2 {
			t.Errorf("%s has %+v, want a session at %s with both addresses in use", end.name, nodes, directLinks[0].ends[i].Addr())
		}
		if peers := end.client.Peers(); len(peers) != 2 || slices.ContainsFunc(peers, func(peer control.Peer) bool {
			return !peer.Connected || !strings.HasPrefix(peer.Peer, transit.cfg.Node.String()+":")
		}) {
			t.Errorf("%s has the peers %+v, want the transit node alone, by each family", end.name, peers)
		}
	}

	labSetLink(t, ends[0], labVeth(0, 1), false)
	waitFor(t, convergeBudget, "each end to send to the other through the transit node again", over(false))
	flows("through the transit node")
	labSetLink(t, ends[0], labVeth(0, 1), true)
	waitFor(t, convergeBudget, "each end to send to the other over the link again", over(true))
	flows("over the link again")
	for _, end := range ends {
		if got := recorded(end.events, "handoff.session.ended"); len(got) != 0 {
			t.Errorf("%s ended the session: %+v", end.name, got)
		}
	}
}

// readsLinksIn has the direct sessions of c read its interfaces in ns, since the goroutines of a client run outside the namespace of its node
// a read waits for the thread of ns with the set's mu held, so no function that takes that lock may run on that thread
func readsLinksIn(ns *netnstest.Thread, c *Client) {
	c.sessions.direct.interfaceOf = func(name string) (iface *net.Interface, err error) {
		err = ns.Do(func() error { iface, err = net.InterfaceByName(name); return err })
		return iface, err
	}
	c.sessions.direct.addressesAt = func(iface *net.Interface) (addresses []net.Addr, err error) {
		err = ns.Do(func() error { addresses, err = iface.Addrs(); return err })
		return addresses, err
	}
}
