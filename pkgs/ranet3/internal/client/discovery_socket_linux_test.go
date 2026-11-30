// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	discoveryReadTimeout = 2 * time.Second
	discoveryBurstStep   = time.Second
)

// A fresh namespace isolates the lab even when the VM's loopback is already up.
func TestDiscoverySocketNamesItsNamespaceLink(t *testing.T) {
	// A stale watch index must not silently send unscoped traffic.
	// The root lab below exercises actual two-link delivery.
	t.Run("stale index cannot send unscoped", func(t *testing.T) {
		if os.Getuid() == 0 {
			netnstest.EnterEmpty(t)
		}
		local := netip.MustParseAddr("127.0.0.1")
		receiver, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			t.Fatal(err)
		}
		defer receiver.Close()
		sender, err := net.ListenUDP("udp4", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer sender.Close()
		socket := &discoverySocket{conn: sender, packet: ipv4.NewPacketConn(sender)}
		if err := socket.send([]byte("stale index"), 1<<30, local, receiver.LocalAddr().(*net.UDPAddr).AddrPort()); err == nil {
			t.Fatal("a stale link index sent discovery on a different interface")
		}
	})
	t.Run("off releases its bound port", func(t *testing.T) {
		if os.Getuid() == 0 {
			netnstest.EnterEmpty(t)
		}
		local := netip.MustParseAddr("127.0.0.1")
		_, d, _, _ := discoveryFixture(t)
		socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		bound := socket.LocalAddr().(*net.UDPAddr)
		d.socket = &discoverySocket{conn: socket}
		d.disable(discoveryNow.Add(time.Second), "off")
		reopened, err := net.ListenUDP("udp4", bound)
		if err != nil {
			t.Fatalf("off left the UDP port occupied: %v", err)
		}
		reopened.Close()
	})
	netnstest.EnterEmpty(t)
	a, b := netnstest.StartThread(t), netnstest.StartThread(t)
	prefixA := discoveryPrefix
	prefixB := netip.MustParsePrefix("192.0.2.11/24")
	if err := a.Do(func() error {
		n, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer n.Close()
		if err := n.AddVeth("lan-a", "lan-b", 0, b.Path); err != nil {
			return err
		}
		return n.AddAddresses("lan-a", prefixA)
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.Do(func() error {
		n, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer n.Close()
		return n.AddAddresses("lan-b", prefixB)
	}); err != nil {
		t.Fatal(err)
	}

	var sa, sb *discoverySocket
	var ia, ib int
	if err := a.Do(func() (err error) {
		link, err := net.InterfaceByName("lan-a")
		if err != nil {
			return err
		}
		ia = link.Index
		sa, err = listenDiscovery()
		if err != nil {
			return err
		}
		defer func() {
			if err != nil {
				sa.conn.Close()
			}
		}()
		// Counter covers packets leaving this namespace with the underlay mark.
		for _, args := range [][]string{{"add", "table", "inet", "discovery"}, {"add", "chain", "inet", "discovery", "output", "{ type filter hook output priority -150; policy accept; }"}, {"add", "rule", "inet", "discovery", "output", "udp", "dport", "49472", "meta", "mark", "0x72", "counter"}} {
			output, runErr := exec.Command("nft", args...).CombinedOutput()
			if runErr != nil {
				return fmt.Errorf("nft %v: %s: %w", args, output, runErr)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer sa.conn.Close()
	if err := b.Do(func() (err error) {
		link, err := net.InterfaceByName("lan-b")
		if err != nil {
			return err
		}
		ib = link.Index
		sb, err = listenDiscovery()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer sb.conn.Close()

	_, d, _, peerWire := discoveryFixture(t)
	d.socket = sa
	d.links["link-a"].index = ia
	d.transmit = nil
	wire := d.wire
	bLink := new(lan.Link)
	bLink.Start(time.Now(), d.random)
	read := func(s *discoverySocket) ([]byte, *ipv4.ControlMessage, netip.AddrPort) {
		t.Helper()
		if err := s.conn.SetReadDeadline(time.Now().Add(discoveryReadTimeout)); err != nil {
			t.Fatal(err)
		}
		var buf [lan.DatagramSize + 1]byte
		n, cm, from, err := s.packet.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Clone(buf[:n]), cm, from.(*net.UDPAddr).AddrPort()
	}
	for i := range 3 {
		if i != 0 {
			time.Sleep(time.Duration(i) * discoveryBurstStep)
		}
		now := time.Now()
		packet, err := wire.Send(lan.Query, 13000, discoverySource, netip.Addr{}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := sa.send(packet[:], ia, discoverySource, netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
			t.Fatal(err)
		}
		incoming, cm, from := read(sb)
		if cm == nil || cm.IfIndex != ib || cm.TTL != 255 || from.Addr() != discoverySource {
			t.Fatalf("query %d arrived on wrong link or TTL: %+v %v", i, cm, from)
		}
		at := lan.Arrival{Link: "lan-b", Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{prefixB}, Own: []netip.Addr{discoveryRemote}}
		verdict := peerWire.Receive(time.Now(), at, incoming)
		if verdict.Reason != lan.Accepted || verdict.Duplicate {
			t.Fatalf("query %d: %+v", i, verdict)
		}
		bLink.Heard(now, verdict.Node, verdict.Message, d.random)
		if !bLink.AnswerAllowed(now, from.Addr()) {
			t.Fatalf("query %d lost answer allowance", i)
		}
		answer, err := peerWire.Send(lan.Answer, 13000, discoveryRemote, discoverySource, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.send(answer[:], ib, discoveryRemote, from); err != nil {
			t.Fatal(err)
		}
		seenOwn, seenAnswer := false, false
		for range 2 {
			incoming, cm, from = read(sa)
			if cm == nil || cm.IfIndex != ia || cm.TTL != 255 {
				t.Fatalf("datagram %d arrived on wrong link or TTL: %+v %v", i, cm, from)
			}
			if from.Addr() == discoverySource {
				seenOwn = true
				continue
			}
			if from.Addr() != discoveryRemote {
				t.Fatalf("answer %d came from %v", i, from)
			}
			at = lan.Arrival{Link: "lan-a", Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{prefixA}, Own: []netip.Addr{discoverySource}}
			if v := wire.Receive(time.Now(), at, incoming); v.Reason != lan.Accepted {
				t.Fatalf("answer %d: %+v", i, v)
			}
			seenAnswer = true
		}
		if !seenOwn || !seenAnswer {
			t.Fatalf("query %d drew own echo %t and answer %t", i, seenOwn, seenAnswer)
		}
	}
	if err := a.Do(func() error {
		out, err := exec.Command("nft", "list", "chain", "inet", "discovery", "output").CombinedOutput()
		if err != nil {
			return err
		}
		if !strings.Contains(string(out), "packets 3") {
			return fmt.Errorf("underlay mark did not count three sends: %s", out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// A third namespace occupies a second link of B. Its broadcast and
	// the unicast answer must both use that link's interface and source.
	third := netnstest.StartThread(t)
	secondPeer := netip.MustParseAddr("198.51.100.11")
	thirdSource := netip.MustParseAddr("198.51.100.12")
	secondPrefix := netip.MustParsePrefix("198.51.100.11/24")
	if err := b.Do(func() error {
		n, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer n.Close()
		if err := n.AddVeth("lan-b2", "lan-c", 0, third.Path); err != nil {
			return err
		}
		return n.AddAddresses("lan-b2", secondPrefix)
	}); err != nil {
		t.Fatal(err)
	}
	if err := third.Do(func() error {
		n, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer n.Close()
		return n.AddAddresses("lan-c", netip.MustParsePrefix("198.51.100.12/24"))
	}); err != nil {
		t.Fatal(err)
	}
	var secondIndex, thirdIndex int
	if err := b.Do(func() error {
		link, err := net.InterfaceByName("lan-b2")
		if err == nil {
			secondIndex = link.Index
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var sc *discoverySocket
	if err := third.Do(func() (err error) {
		link, err := net.InterfaceByName("lan-c")
		if err != nil {
			return err
		}
		thirdIndex = link.Index
		sc, err = listenDiscovery()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer sc.conn.Close()
	query, err := wire.Send(lan.Query, 13000, thirdSource, netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.send(query[:], thirdIndex, thirdSource, netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	received, on, sender := read(sb)
	if on == nil || on.IfIndex != secondIndex || on.TTL != 255 || sender.Addr() != thirdSource {
		t.Fatalf("second link arrival: %+v %v", on, sender)
	}
	secondArrival := lan.Arrival{Link: "lan-b2", Underlay: true, Source: sender.Addr(), TTL: on.TTL, Connected: []netip.Prefix{secondPrefix}, Own: []netip.Addr{secondPeer}}
	if v := peerWire.Receive(time.Now(), secondArrival, received); v.Reason != lan.Accepted {
		t.Fatalf("second link query: %+v", v)
	}
	reply, err := peerWire.Send(lan.Answer, 13000, secondPeer, thirdSource, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.send(reply[:], secondIndex, secondPeer, sender); err != nil {
		t.Fatal(err)
	}
	seenOwn, seenAnswer := false, false
	for range 2 {
		received, on, sender = read(sc)
		if on == nil || on.IfIndex != thirdIndex || on.TTL != 255 {
			t.Fatalf("second link arrival: %+v %v", on, sender)
		}
		if sender.Addr() == thirdSource {
			seenOwn = true
			continue
		}
		if sender.Addr() != secondPeer {
			t.Fatalf("second link answer came from %v", sender)
		}
		thirdArrival := lan.Arrival{Link: "lan-c", Underlay: true, Source: sender.Addr(), TTL: on.TTL, Connected: []netip.Prefix{netip.MustParsePrefix("198.51.100.12/24")}, Own: []netip.Addr{thirdSource}}
		if v := wire.Receive(time.Now(), thirdArrival, received); v.Reason != lan.Accepted {
			t.Fatalf("second link answer: %+v", v)
		}
		seenAnswer = true
	}
	if !seenOwn || !seenAnswer {
		t.Fatalf("second link drew own echo %t and answer %t", seenOwn, seenAnswer)
	}

	packet, err := wire.Send(lan.Query, 13000, discoverySource, netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := sa.packet.SetTTL(254); err != nil {
		t.Fatal(err)
	}
	if err := sa.send(packet[:], ia, discoverySource, netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	incoming, cm, from := read(sb)
	at := lan.Arrival{Link: "lan-b", Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{prefixB}, Own: []netip.Addr{discoveryRemote}}
	if v := peerWire.Receive(time.Now(), at, incoming); v.Reason != lan.Hop {
		t.Fatalf("TTL 254: %+v", v)
	}
	if err := sa.packet.SetTTL(255); err != nil {
		t.Fatal(err)
	}
	for _, changed := range [][]byte{append(packet[:], 0), func() []byte { bad := packet; bad[127] ^= 1; return bad[:] }()} {
		if err := sa.send(changed, ia, discoverySource, netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
			t.Fatal(err)
		}
		incoming, cm, from = read(sb)
		at.Source, at.TTL = from.Addr(), cm.TTL
		want := lan.Malformed
		if len(changed) == lan.DatagramSize {
			want = lan.Signature
		}
		if v := peerWire.Receive(time.Now(), at, incoming); v.Reason != want {
			t.Fatalf("invalid datagram %d bytes: %+v", len(changed), v)
		}
	}
	outside := netip.MustParseAddr("203.0.113.11")
	if err := a.Do(func() error {
		n, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer n.Close()
		return n.AddAddresses("lan-a", netip.MustParsePrefix("203.0.113.11/24"))
	}); err != nil {
		t.Fatal(err)
	}
	// The kernel's reverse-path filter must not drop the forged-source input
	// before Wire can refuse it against the receiving link's prefix.
	if err := b.Do(func() error {
		for _, path := range []string{"/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv4/conf/lan-b/rp_filter"} {
			if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	packet, err = wire.Send(lan.Query, 13000, outside, netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := sa.send(packet[:], ia, outside, netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	incoming, cm, from = read(sb)
	at.Source, at.TTL = from.Addr(), cm.TTL
	if v := peerWire.Receive(time.Now(), at, incoming); v.Reason != lan.Prefix {
		t.Fatalf("outside source: %+v", v)
	}

	// A reload disabling discovery closes the bound port, not merely its schedule.
	d.disable(time.Now(), "off")
	if err := a.Do(func() error {
		reopened, err := listenDiscovery()
		if err != nil {
			return err
		}
		return reopened.conn.Close()
	}); err != nil {
		t.Fatalf("discovery off left the port bound: %v", err)
	}
}

// The real default fallback switch must pass discovery on both connected links.
func TestDiscoverySocketUnderDefaultKillSwitch(t *testing.T) {
	netnstest.EnterEmpty(t)
	lab := newSwitchLab(t)
	lab.settle(t, switchArm{state: switchPresent, unlisted: true})
	// Count the marked sends while the reconciler's actual fallback table is active.
	if err := lab.leaf.Do(func() error {
		for _, args := range [][]string{{"add", "table", "inet", "discovery"}, {"add", "chain", "inet", "discovery", "output", "{ type filter hook output priority -150; policy accept; }"}, {"add", "rule", "inet", "discovery", "output", "udp", "dport", "49472", "meta", "mark", "0x72", "counter"}} {
			out, err := exec.Command("nft", args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("nft %v: %s: %w", args, out, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	type member struct {
		ns     *netnstest.Thread
		device string
		local  netip.Prefix
		peer   netip.Prefix
		socket *discoverySocket
		index  int
	}
	leaf := member{ns: lab.leaf}
	links := []member{
		{ns: lab.far, device: rulesFar, local: rulesHost[4].uplink, peer: rulesHost[4].gateway},
		{ns: lab.lan, device: exitLANHost, local: exitLabHost[4].lan, peer: exitLabHost[4].lanHost},
	}
	open := func(m *member) {
		t.Helper()
		if err := m.ns.Do(func() (err error) {
			if m.device != "" {
				link, lookupErr := net.InterfaceByName(m.device)
				if lookupErr != nil {
					return lookupErr
				}
				m.index = link.Index
			}
			m.socket, err = listenDiscovery()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.socket.conn.Close() })
	}
	open(&leaf)
	for i := range links {
		open(&links[i])
	}
	for i, device := range []string{rulesUplink, exitLAN} {
		if err := lab.leaf.Do(func() error {
			name := []string{"uplink", "lan"}[i]
			for _, args := range [][]string{
				{"add", "counter", "inet", "discovery", name},
				{"add", "rule", "inet", "discovery", "output", "udp", "dport", "49472", "oifname", device, "counter", "name", name},
			} {
				if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
					return fmt.Errorf("nft %v: %s: %w", args, out, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, d, network, peerWire := discoveryFixture(t)
	wire := d.wire
	var mark int
	var markErr error
	if err := leaf.socket.raw.Control(func(fd uintptr) {
		mark, markErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil || markErr != nil {
		t.Fatalf("read discovery socket mark: %v %v", err, markErr)
	}
	if uint32(mark) != schema.UnderlayMark {
		t.Fatalf("discovery socket mark = %#x, want %#x", mark, schema.UnderlayMark)
	}
	read := func(s *discoverySocket) ([]byte, *ipv4.ControlMessage, netip.AddrPort) {
		t.Helper()
		if err := s.conn.SetReadDeadline(time.Now().Add(discoveryReadTimeout)); err != nil {
			t.Fatal(err)
		}
		var buf [lan.DatagramSize + 1]byte
		n, cm, from, err := s.packet.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		return buf[:n], cm, from.(*net.UDPAddr).AddrPort()
	}
	for i := range links {
		link := &links[i]
		answers := new(lan.Link)
		answers.Start(time.Now(), d.random)
		if err := lab.leaf.Do(func() error {
			iface, err := net.InterfaceByName([]string{rulesUplink, exitLAN}[i])
			if err == nil {
				leaf.index = iface.Index
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for burst := range 3 {
			if burst > 0 {
				time.Sleep(time.Duration(burst) * discoveryBurstStep)
			}
			now := time.Now()
			query, err := wire.Send(lan.Query, 13000, link.local.Addr(), netip.Addr{}, now)
			if err != nil {
				t.Fatal(err)
			}
			if err := leaf.socket.send(query[:], leaf.index, link.local.Addr(), netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
				t.Fatal(err)
			}
			if err := lab.leaf.Do(func() error {
				name := []string{"uplink", "lan"}[i]
				out, err := exec.Command("nft", "list", "counter", "inet", "discovery", name).CombinedOutput()
				if err != nil {
					return err
				}
				if !strings.Contains(string(out), fmt.Sprintf("packets %d ", burst+1)) {
					return fmt.Errorf("%s query %d did not leave on its selected interface: %s", link.device, burst, out)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			incoming, cm, from := read(link.socket)
			if cm == nil || cm.IfIndex != link.index || cm.TTL != 255 || from.Addr() != link.local.Addr() {
				t.Fatalf("%s query %d arrived on wrong link or TTL: %+v %v", link.device, burst, cm, from)
			}
			arrival := lan.Arrival{Link: link.device, Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{link.peer}, Own: []netip.Addr{link.peer.Addr()}}
			verdict := peerWire.Receive(now, arrival, incoming)
			if verdict.Reason != lan.Accepted || verdict.Duplicate {
				t.Fatalf("%s query %d: %+v", link.device, burst, verdict)
			}
			answers.Heard(now, verdict.Node, verdict.Message, d.random)
			if !answers.AnswerAllowed(now, from.Addr()) {
				t.Fatalf("%s query %d lost answer allowance", link.device, burst)
			}
			answer, err := peerWire.Send(lan.Answer, 13000, link.peer.Addr(), from.Addr(), now)
			if err != nil {
				t.Fatal(err)
			}
			if err := link.socket.send(answer[:], link.index, link.peer.Addr(), from); err != nil {
				t.Fatal(err)
			}
			seenAnswer := false
			for range 2 {
				incoming, cm, from = read(leaf.socket)
				if cm == nil || cm.IfIndex != leaf.index || cm.TTL != 255 {
					t.Fatalf("%s answer %d arrived on wrong link or TTL: %+v %v", link.device, burst, cm, from)
				}
				if from.Addr() == link.local.Addr() {
					continue
				}
				if from.Addr() != link.peer.Addr() {
					t.Fatalf("%s answer %d came from %v", link.device, burst, from)
				}
				arrival = lan.Arrival{Link: link.device, Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{link.local}, Own: []netip.Addr{link.local.Addr()}}
				if v := wire.Receive(time.Now(), arrival, incoming); v.Reason != lan.Accepted {
					t.Fatalf("%s answer %d: %+v", link.device, burst, v)
				}
				seenAnswer = true
			}
			if !seenAnswer {
				t.Fatalf("%s query %d drew no answer", link.device, burst)
			}
		}
	}
	// The switched consumer must answer a query sent from the uplink member.
	if err := lab.leaf.Do(func() error {
		iface, err := net.InterfaceByName(rulesUplink)
		if err == nil {
			leaf.index = iface.Index
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	uplink := &links[0]
	network.state.IPv4.Links = []kernel.Link{{Name: "link-a", Prefixes: []netip.Prefix{uplink.local}}}
	uplinkIndex := leaf.index
	d.interfaceOf = func(string) (*net.Interface, error) {
		return &net.Interface{Index: uplinkIndex, Flags: net.FlagUp | net.FlagBroadcast}, nil
	}
	if err := leaf.socket.conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	d.sync(time.Now())
	if link := d.links["link-a"]; link == nil || link.index != uplinkIndex || link.source != uplink.local.Addr() {
		t.Fatalf("switched discovery did not select the uplink: %+v", link)
	}
	d.mu.Lock()
	d.socket, d.transmit = leaf.socket, nil
	d.generation++
	generation := d.generation
	d.mu.Unlock()
	done := make(chan struct{})
	go func() {
		d.receive(leaf.socket, generation)
		close(done)
	}()
	t.Cleanup(func() {
		_ = leaf.socket.conn.Close()
		d.close()
		<-done
	})
	now := time.Now()
	uplinkQuery, err := peerWire.Send(lan.Query, 13000, uplink.peer.Addr(), netip.Addr{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := uplink.socket.send(uplinkQuery[:], uplink.index, uplink.peer.Addr(), netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	receivedAnswer := false
	for range 2 {
		incoming, cm, from := read(uplink.socket)
		if cm == nil || cm.IfIndex != uplink.index || cm.TTL != 255 {
			t.Fatalf("switched answer arrived without interface or TTL: %+v %v", cm, from)
		}
		if from.Addr() == uplink.peer.Addr() {
			continue
		}
		if from.Addr() != uplink.local.Addr() {
			t.Fatalf("switched answer arrived from %v", from)
		}
		arrival := lan.Arrival{Link: uplink.device, Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{uplink.peer}, Own: []netip.Addr{uplink.peer.Addr()}}
		if verdict := peerWire.Receive(time.Now(), arrival, incoming); verdict.Reason != lan.Accepted || verdict.Message.Kind != lan.Answer {
			t.Fatalf("switched reply was not an accepted answer: %+v", verdict)
		}
		receivedAnswer = true
	}
	d.mu.Lock()
	answered := d.links["link-a"].answered
	reason := d.reason
	d.mu.Unlock()
	if !receivedAnswer || answered != 1 || reason != "" {
		t.Fatalf("switched consumer answered %d queries, received %t answers, closed reason %q", answered, receivedAnswer, reason)
	}
	if err := lab.leaf.Do(func() error {
		out, err := exec.Command("nft", "list", "chain", "inet", "discovery", "output").CombinedOutput()
		if err != nil {
			return err
		}
		if !strings.Contains(string(out), "packets 7") {
			return fmt.Errorf("underlay mark did not count the switched answer and six queries: %s", out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := lab.leaf.Do(func() error {
		iface, err := net.InterfaceByName(exitLAN)
		if err == nil {
			leaf.index = iface.Index
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	last := &links[len(links)-1]
	if err := leaf.socket.packet.SetTTL(254); err != nil {
		t.Fatal(err)
	}
	query, err := wire.Send(lan.Query, 13000, last.local.Addr(), netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.socket.send(query[:], leaf.index, last.local.Addr(), netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	incoming, cm, from := read(last.socket)
	arrival := lan.Arrival{Link: last.device, Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{last.peer}, Own: []netip.Addr{last.peer.Addr()}}
	if v := peerWire.Receive(time.Now(), arrival, incoming); v.Reason != lan.Hop {
		t.Fatalf("default switch passed a TTL 254 query: %+v", v)
	}
	d.mu.Lock()
	d.disable(time.Now(), "off")
	d.mu.Unlock()
	if err := lab.leaf.Do(func() error {
		reopened, err := listenDiscovery()
		if err != nil {
			return err
		}
		return reopened.conn.Close()
	}); err != nil {
		t.Fatalf("discovery off left the port bound under the default switch: %v", err)
	}
}
