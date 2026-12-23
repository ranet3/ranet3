// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// answerFamily holds one family's addresses that ask a guardLab's exit, the far
// end's past the uplink and the leaf's behind the tun, and the types of its echo
// and its time exceeded
type answerFamily struct {
	name           string
	far, leaf      netip.Addr
	echo, exceeded byte
}

var answerFamilies = []answerFamily{
	{"ipv4", netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.9"), 8, 11},
	{"ipv6", netip.MustParseAddr("2001:db8:1::9"), netip.MustParseAddr("2001:db8:2::9"), 128, 3},
}

// overlayOf is a Runtime option giving the exit prefixes as the overlay
func overlayOf(prefixes ...string) func(*Runtime) {
	overlay := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		overlay = append(overlay, netip.MustParsePrefix(prefix))
	}
	return func(rt *Runtime) { rt.Overlay = func() []netip.Prefix { return overlay } }
}

// routeToOwn has far route each own mesh address of IPv6 through the uplink, as
// its default route does IPv4's
func routeToOwn(t *testing.T, far *netnstest.Thread) {
	t.Helper()
	if err := far.Do(func() error {
		return routeAll("far0", []netip.Prefix{ownMesh[1], ownMesh[3]}, []netip.Addr{netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:1::1")})
	}); err != nil {
		t.Fatal(err)
	}
}

// listenAt is a datagram socket at address in the calling thread's namespace, or
// in far's where it is not nil
func listenAt(t *testing.T, far *netnstest.Thread, address netip.Addr) *net.UDPConn {
	t.Helper()
	var conn *net.UDPConn
	in := func(f func() error) error { return f() }
	if far != nil {
		in = far.Do
	}
	if err := in(func() (err error) {
		conn, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func portOf(conn *net.UDPConn) netip.AddrPort {
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// ask sends datagrams from asker to server until one arrives, since the first may
// meet a veth whose carrier is not up yet
func ask(t *testing.T, asker, server *net.UDPConn) {
	t.Helper()
	for deadline := time.Now().Add(siteWait); ; {
		if _, err := asker.WriteToUDPAddrPort([]byte("question"), portOf(server)); err != nil {
			t.Fatalf("ask %s from %s: %v", portOf(server), portOf(asker), err)
		}
		if awaitFrom(t, server, "question", siteProbeWait) == portOf(asker).Addr() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no question from %s reached %s within %s", portOf(asker), portOf(server), siteWait)
		}
	}
}

// expectAnswer has server answer asker with data, which arrives from server's own
// address where passes holds, and else is refused with EPERM and does not arrive
func expectAnswer(t *testing.T, server, asker *net.UDPConn, data string, passes bool) {
	t.Helper()
	_, err := server.WriteToUDPAddrPort([]byte(data), portOf(asker))
	if passes {
		if from := awaitFrom(t, asker, data, siteWait); err != nil || from != portOf(server).Addr() {
			t.Errorf("%s: the answer of %s arrived from %s (%v), want it from the address asked", data, portOf(server).Addr(), from, err)
		}
		return
	}
	if !errors.Is(err, unix.EPERM) {
		t.Errorf("%s: the answer of %s was sent with %v, want the drop's %v", data, portOf(server).Addr(), err, unix.EPERM)
	}
	if from := awaitFrom(t, asker, data, siteProbeWait); from.IsValid() {
		t.Errorf("%s: the answer of %s arrived from %s, want none", data, portOf(server).Addr(), from)
	}
}

// droppedLine is the comment of the line that drops what own sends without source NAT
func droppedLine(own netip.Addr) string {
	return fmt.Sprintf("local via ranet0 %s from %s masquerade without source nat dropped", egress.FamilyName(egress.AddressFamily(own)), netip.PrefixFrom(own, own.BitLen()))
}

// guardPackets is the packets the guard's line commented spec counted
func guardPackets(t *testing.T, tr *Translator, spec string) uint64 {
	t.Helper()
	guard := tr.be.(*natTables).guard
	read, err := listGuard(guard.conn, guardContents(guard.families, tr.desired()))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(read.Rules, func(rule nftables.Installed) bool { return rule.Spec == spec })
	if i < 0 {
		t.Fatalf("the guard holds no line commented %q", spec)
	}
	return read.Rules[i].Packets
}

// sendICMP sends an ICMP message of kind from from to to by a raw socket, with
// data past its eight byte header. The kernel fills ICMPv6's checksum alone.
func sendICMP(from, to netip.Addr, kind byte, data string) error {
	domain, protocol := unix.AF_INET6, unix.IPPROTO_ICMPV6
	message := append([]byte{kind, 0, 0, 0, 0x12, 0x34, 0, 1}, data...)
	if from.Is4() {
		domain, protocol = unix.AF_INET, unix.IPPROTO_ICMP
		binary.BigEndian.PutUint16(message[2:], fold(checksum(0, message)))
	}
	fd, err := unix.Socket(domain, unix.SOCK_RAW|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, sockaddr(from)); err != nil {
		return err
	}
	return unix.Sendto(fd, message, 0, sockaddr(to))
}

// listenICMP is a raw socket at address that takes every ICMP message to it
func listenICMP(t *testing.T, address netip.Addr) net.PacketConn {
	t.Helper()
	network := "ip6:ipv6-icmp"
	if address.Is4() {
		network = "ip4:icmp"
	}
	conn, err := net.ListenPacket(network, address.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// awaitFrom is the source of the datagram or the ICMP message carrying data that
// conn takes within wait, the zero address where none comes
func awaitFrom(t *testing.T, conn net.PacketConn, data string, wait time.Duration) netip.Addr {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	for buf := make([]byte, 256); ; {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return netip.Addr{}
		}
		payload, source := buf[:n], net.IP(nil)
		switch from := from.(type) {
		case *net.UDPAddr:
			source = from.IP
		case *net.IPAddr:
			payload, source = payload[min(8, n):], from.IP
		}
		if string(payload) == data {
			address, _ := netip.AddrFromSlice(source)
			return address.Unmap()
		}
	}
}

// forwardAll has the calling thread's namespace forward both families
func forwardAll(t *testing.T) {
	t.Helper()
	for _, path := range []string{"/proc/sys/net/ipv4/conf/all/forwarding", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(path, []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
	}
}

// routeAll routes each network of to over link through the gateway of its place
// in through
func routeAll(link string, to []netip.Prefix, through []netip.Addr) error {
	netlink, err := netnstest.OpenNetlink()
	if err != nil {
		return err
	}
	defer netlink.Close()
	end, err := net.InterfaceByName(link)
	if err != nil {
		return err
	}
	for i, network := range to {
		family := byte(unix.AF_INET6)
		if network.Addr().Is4() {
			family = unix.AF_INET
		}
		if err := netlink.Request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(
			[]byte{family, byte(network.Bits()), 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0, 0, 0, 0},
			netnstest.Attr(unix.RTA_DST, network.Addr().AsSlice()), netnstest.Attr(unix.RTA_OIF, netnstest.U32(uint32(end.Index))), netnstest.Attr(unix.RTA_GATEWAY, through[i].AsSlice()))); err != nil {
			return fmt.Errorf("route %s over %s: %w", network, link, err)
		}
	}
	return nil
}

// A running exit answers a host outside the overlay that asked one of its mesh
// addresses, from that address, whichever link holds it: a datagram, a TCP
// connection, an echo and a datagram to a closed port. A stopped one answers
// none, and one started again does again.
func TestGuardPassesTheAnswersToAHostOutsideTheOverlay(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, link := range []string{"up0", "ranet0"} {
		t.Run("on "+link, func(t *testing.T) {
			tr, far := guardLab(t, link, overlayOf("192.0.2.0/24", "198.51.100.0/24", "3fff::/20", "2001:db8:2::/64"))
			routeToOwn(t, far)
			type pair struct{ server, asker *net.UDPConn }
			var pairs []pair
			for i, family := range answerFamilies {
				for _, own := range ownMeshOf(i) {
					p := pair{listenAt(t, nil, own), listenAt(t, far, family.far)}
					ask(t, p.asker, p.server)
					expectAnswer(t, p.server, p.asker, "running", true)
					pairs = append(pairs, p)
					answersTCP(t, far, family.far, own)
					var there net.PacketConn
					if err := far.Do(func() error {
						there = listenICMP(t, family.far)
						return sendICMP(family.far, own, family.echo, "echo to "+own.String())
					}); err != nil {
						t.Fatal(err)
					}
					if from := awaitFrom(t, there, "echo to "+own.String(), siteWait); from != own {
						t.Errorf("the echo reply of %s arrived from %s", own, from)
					}
					answersClosedPort(t, far, family.far, own)
				}
			}
			for _, step := range []struct {
				name   string
				turn   func() error
				passes bool
			}{
				{"stopped", func() error { _, err := tr.stop(); return err }, false},
				{"running again", tr.reconcile, true},
			} {
				if err := step.turn(); err != nil {
					t.Fatalf("%s: %v", step.name, err)
				}
				for _, p := range pairs {
					expectAnswer(t, p.server, p.asker, step.name, step.passes)
					ask(t, p.asker, p.server)
					expectAnswer(t, p.server, p.asker, step.name+" and asked again", step.passes)
				}
			}
		})
	}
}

// answersTCP has from in far connect to own and read back what it writes there
func answersTCP(t *testing.T, far *netnstest.Thread, from, own netip.Addr) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(own, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	if err := far.Do(func() error {
		dialer := net.Dialer{Timeout: siteWait, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, 0))}
		conn, err := dialer.Dial("tcp", listener.Addr().String())
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(siteWait)); err != nil {
			return err
		}
		if _, err := conn.Write([]byte("tcp")); err != nil {
			return err
		}
		read := make([]byte, 3)
		if _, err := io.ReadFull(conn, read); err != nil || string(read) != "tcp" {
			return fmt.Errorf("read back %q: %w", read, err)
		}
		return nil
	}); err != nil {
		t.Errorf("a TCP connection from %s to %s: %v", from, own, err)
	}
}

// answersClosedPort has from in far send to a port of own nothing listens on,
// whose port unreachable refuses it
func answersClosedPort(t *testing.T, far *netnstest.Thread, from, own netip.Addr) {
	t.Helper()
	closed := listenAt(t, nil, own)
	port := portOf(closed)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := far.Do(func() error {
		conn, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), net.UDPAddrFromAddrPort(port))
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(siteWait)); err != nil {
			return err
		}
		if _, err := conn.Write([]byte("closed")); err != nil {
			return err
		}
		if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, unix.ECONNREFUSED) {
			return fmt.Errorf("the read answered %w, want %w", err, unix.ECONNREFUSED)
		}
		return nil
	}); err != nil {
		t.Errorf("a datagram from %s to the closed port of %s: %v", from, own, err)
	}
}

// An exit without a prefix of the overlay in a family answers nobody there
func TestGuardPassesNoAnswerInAFamilyWithoutAnOverlay(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, c := range []struct {
		name    string
		overlay []string
		passes  [2]bool
	}{{"none", nil, [2]bool{}}, {"ipv4 alone", []string{"192.0.2.0/24"}, [2]bool{true, false}}, {"ipv6 alone", []string{"3fff::/20"}, [2]bool{false, true}}} {
		t.Run(c.name, func(t *testing.T) {
			_, far := guardLab(t, "up0", overlayOf(c.overlay...))
			routeToOwn(t, far)
			for i, family := range answerFamilies {
				server, asker := listenAt(t, nil, ownMeshOf(i)[0]), listenAt(t, far, family.far)
				ask(t, asker, server)
				expectAnswer(t, server, asker, family.name, c.passes[i])
			}
		})
	}
}

// A leaf's connection to the exit's mesh address is answered into the mesh. Once
// the tun has no route to the leaf its answer would leave by the uplink. For a
// leaf inside the overlay the guard drops it, running and stopped. For one
// outside, such as a host of a site, the running guard passes it, which
// exit-nodes.md says, and the stopped one drops it.
func TestGuardJudgesTheAnswerToALeafWhoseRouteIsGone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, c := range []struct {
		name    string
		overlay []string
		passes  bool
	}{
		{"inside the overlay", []string{"192.0.2.0/24", "198.51.100.0/24", "3fff::/20", "2001:db8:2::/64"}, false},
		{"outside the overlay", []string{"192.0.2.0/24", "3fff::/20"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, far := guardLab(t, "ranet0", overlayOf(c.overlay...))
			// the leaf reaches the exit's mesh addresses by the tun
			if err := far.Do(func() error {
				return routeAll("leaf0", []netip.Prefix{ownMesh[0], ownMesh[1]}, []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8:2::1")})
			}); err != nil {
				t.Fatal(err)
			}
			servers, askers := make([]*net.UDPConn, 2), make([]*net.UDPConn, 2)
			for i, family := range answerFamilies {
				servers[i], askers[i] = listenAt(t, nil, ownMesh[i].Addr()), listenAt(t, far, family.leaf)
				ask(t, askers[i], servers[i])
				expectAnswer(t, servers[i], askers[i], "by the tun", true)
			}
			tun, err := net.InterfaceByName("ranet0")
			if err != nil {
				t.Fatal(err)
			}
			netlink, err := netnstest.OpenNetlink()
			if err != nil {
				t.Fatal(err)
			}
			defer netlink.Close()
			if err := errors.Join(
				netlink.DelAddress(tun.Index, netip.MustParsePrefix("198.51.100.1/24")), netlink.DelAddress(tun.Index, netip.MustParsePrefix("2001:db8:2::1/64")),
				routeAll("up0", []netip.Prefix{netip.PrefixFrom(answerFamilies[0].leaf, 32), netip.PrefixFrom(answerFamilies[1].leaf, 128)}, []netip.Addr{answerFamilies[0].far, answerFamilies[1].far}),
			); err != nil {
				t.Fatalf("move the leaf's route to the uplink: %v", err)
			}
			// the gateway answers first, since up0 solicits it for a mesh address only
			// once its link-local address is past its duplicate check
			for i, uplink := range []string{"203.0.113.1", "2001:db8:1::1"} {
				ask(t, listenAt(t, nil, netip.MustParseAddr(uplink)), listenAt(t, far, answerFamilies[i].far))
			}
			for i := range answerFamilies {
				expectAnswer(t, servers[i], askers[i], "by the uplink", c.passes)
			}
			if _, err := tr.stop(); err != nil {
				t.Fatal(err)
			}
			for i := range answerFamilies {
				expectAnswer(t, servers[i], askers[i], "by the uplink and stopped", false)
			}
		})
	}
}

// Past the answers the guard judges what the exit sends from its mesh address as
// without them. A flow it begins leaves translated, and once another writer took
// the translation away it stays in, while an answer still leaves.
func TestGuardPassesNoNewFlowBesideTheAnswers(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	run := nftRun(t)
	overlay := []string{"192.0.2.0/24", "3fff::/20"}
	tr, far := guardLab(t, "up0", overlayOf(overlay...))
	routeToOwn(t, far)
	uplinks := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:1::1")}
	servers, askers := make([]*net.UDPConn, 2), make([]*net.UDPConn, 2)
	begin := func(i int, data string) (netip.Addr, error) {
		t.Helper()
		_, err := listenAt(t, nil, ownMesh[i].Addr()).WriteToUDPAddrPort([]byte(data), portOf(askers[i]))
		wait := siteWait
		if err != nil {
			wait = siteProbeWait
		}
		return awaitFrom(t, askers[i], data, wait), err
	}
	for i, family := range answerFamilies {
		servers[i], askers[i] = listenAt(t, nil, ownMesh[i].Addr()), listenAt(t, far, family.far)
		ask(t, askers[i], servers[i])
		if from, err := begin(i, "new"); err != nil || from != uplinks[i] {
			t.Errorf("a flow from %s arrived from %s (%v), want it translated to %s", ownMesh[i].Addr(), from, err, uplinks[i])
		}
	}
	run("flush chain inet " + nftables.Table + " " + ChainName)
	for i, family := range answerFamilies {
		if from, err := begin(i, "new without translation"); !errors.Is(err, unix.EPERM) || from.IsValid() {
			t.Errorf("with the translation gone a flow from %s was sent with %v and arrived from %s, want the drop's %v", ownMesh[i].Addr(), err, from, unix.EPERM)
		}
		if got := guardPackets(t, tr, fmt.Sprintf("local via ranet0 %s begun inside %s without source nat dropped", family.name, overlay[i])); got != 1 {
			t.Errorf("the line of %s counts %d packets, want the new flow's 1", overlay[i], got)
		}
		expectAnswer(t, servers[i], askers[i], "answered without translation", true)
	}
}

// The lines of the exit's own addresses read the status of a packet's flow, so an
// answer the host exempts from tracking meets no verdict of theirs. An overlay
// changes nothing for it, while it opens the tracked answer beside it.
func TestOverlayMovesNoUntrackedAnswer(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, c := range []struct {
		name    string
		overlay []string
	}{{"without an overlay", nil}, {"under one", []string{"192.0.2.0/24", "3fff::/20"}}} {
		t.Run(c.name, func(t *testing.T) {
			run := nftRun(t)
			_, far := guardLab(t, "up0", overlayOf(c.overlay...))
			routeToOwn(t, far)
			run("add table inet exempt; add chain inet exempt out { type filter hook output priority -300; }")
			for i, family := range answerFamilies {
				server, asker := listenAt(t, nil, ownMesh[i].Addr()), listenAt(t, far, family.far)
				ask(t, asker, server)
				expectAnswer(t, server, asker, "tracked", c.overlay != nil)
				run(fmt.Sprintf("add rule inet exempt out udp sport %d notrack", portOf(server).Port()))
				expectAnswer(t, server, asker, "untracked", true)
			}
		})
	}
}

// An ICMP error the exit sends from its mesh address about a flow it forwards
// from outside to a leaf goes that flow's reply way, but the flow's first packet
// went to the leaf, so the guard drops it
func TestGuardDropsAnErrorAboutAFlowTheExitForwards(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	tr, far := guardLab(t, "up0", overlayOf("192.0.2.0/24", "3fff::/20"))
	routeToOwn(t, far)
	forwardAll(t)
	// a network behind the leaf, which the far end routes through the exit
	behind := []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("2001:db8:ff::/48")}
	to := []netip.Addr{netip.MustParseAddr("192.0.2.130"), netip.MustParseAddr("2001:db8:ff::9")}
	if err := errors.Join(
		routeAll("ranet0", behind, []netip.Addr{answerFamilies[0].leaf, answerFamilies[1].leaf}),
		far.Do(func() error {
			return routeAll("far0", behind, []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:1::1")})
		}),
		preferSource("up0", answerFamilies[0].far, ownMesh[0].Addr()), preferSource("up0", answerFamilies[1].far, ownMesh[1].Addr()),
	); err != nil {
		t.Fatal(err)
	}
	for i, family := range answerFamilies {
		own := ownMesh[i].Addr()
		var there net.PacketConn
		if err := far.Do(func() error { there = listenICMP(t, family.far); return nil }); err != nil {
			t.Fatal(err)
		}
		// the exit answers the far end itself from the address, so an error of its
		// own has that source
		sender, server := listenAt(t, far, family.far), listenAt(t, nil, own)
		ask(t, sender, server)
		expectAnswer(t, server, sender, "own", true)
		// the first packet leaves the flow an entry, which the second's error reads
		sendWithin(t, sender, netip.AddrPortFrom(to[i], 9), 64)
		time.Sleep(siteProbeWait)
		dropped := uint64(0)
		for deadline := time.Now().Add(siteWait); dropped == 0 && time.Now().Before(deadline); dropped = guardPackets(t, tr, droppedLine(own)) {
			sendWithin(t, sender, netip.AddrPortFrom(to[i], 9), 1)
			time.Sleep(siteProbeWait)
		}
		if dropped == 0 {
			t.Errorf("the guard dropped no error of %s about a forwarded %s datagram", own, family.name)
		}
		if from := awaitICMP(t, there, family.exceeded, siteProbeWait); from.IsValid() {
			t.Errorf("a time exceeded of %s about a forwarded datagram left the exit", from)
		}
	}
}

// An error of the exit's own about a datagram that another table's destination NAT
// turned from its mesh address to a host on a third link is in a connection to that
// address, and the NAT gives it that source. So it passes as an answer under an
// overlay, and is dropped and counted without one.
func TestGuardJudgesAnErrorAboutAFlowTurnedFromTheAddressAsAnAnswer(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, c := range []struct {
		name    string
		overlay []string
	}{{"without an overlay", nil}, {"under one", []string{"192.0.2.0/24", "3fff::/20"}}} {
		t.Run(c.name, func(t *testing.T) {
			run := nftRun(t)
			tr, far := guardLab(t, "up0", overlayOf(c.overlay...))
			routeToOwn(t, far)
			forwardAll(t)
			lan, hosts := thirdLink(t)
			for i, family := range answerFamilies {
				own := ownMesh[i].Addr()
				var there net.PacketConn
				if err := far.Do(func() error { there = listenICMP(t, family.far); return nil }); err != nil {
					t.Fatal(err)
				}
				host, asker := listenAt(t, lan, hosts[i]), listenAt(t, far, family.far)
				turnToHost(t, run, asker, host, own)
				counted, from := guardPackets(t, tr, droppedLine(own)), netip.Addr{}
				for deadline := time.Now().Add(siteWait); !from.IsValid() && guardPackets(t, tr, droppedLine(own)) == counted && time.Now().Before(deadline); {
					sendWithin(t, asker, netip.AddrPortFrom(own, portOf(host).Port()), 1)
					from = awaitICMP(t, there, family.exceeded, siteProbeWait)
				}
				dropped := guardPackets(t, tr, droppedLine(own)) - counted
				if c.overlay != nil && (from != own || dropped != 0) || c.overlay == nil && (from.IsValid() || dropped == 0) {
					t.Errorf("the %s time exceeded about a datagram turned from %s arrived from %s and the guard dropped %d", family.name, own, from, dropped)
				}
			}
		})
	}
}

// sendWithin has sender send a datagram to to with hops as its TTL or hop limit
func sendWithin(t *testing.T, sender *net.UDPConn, to netip.AddrPort, hops int) {
	t.Helper()
	raw, err := sender.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	level, option := unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	if to.Addr().Is4() {
		level, option = unix.IPPROTO_IP, unix.IP_TTL
	}
	var set error
	if err := errors.Join(raw.Control(func(fd uintptr) { set = unix.SetsockoptInt(int(fd), level, option, hops) }), set); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.WriteToUDPAddrPort([]byte("forwarded"), to); err != nil {
		t.Fatal(err)
	}
}

// awaitICMP is the source of the ICMP message of kind that conn takes within wait,
// the zero address where none comes
func awaitICMP(t *testing.T, conn net.PacketConn, kind byte, wait time.Duration) netip.Addr {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	for buf := make([]byte, 256); ; {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return netip.Addr{}
		}
		if n > 0 && buf[0] == kind {
			source, _ := netip.AddrFromSlice(from.(*net.IPAddr).IP)
			return source.Unmap()
		}
	}
}

// turnToHost has another table turn what asks own at host's port by up0 to host,
// and asker ask until a question arrives there
func turnToHost(t *testing.T, run func(...string) string, asker, host *net.UDPConn, own netip.Addr) {
	t.Helper()
	to := portOf(host)
	run("add table inet elsewhere; add chain inet elsewhere in { type nat hook prerouting priority -100; }")
	run(fmt.Sprintf("add rule inet elsewhere in iifname up0 udp dport %d dnat %s to %s", to.Port(), map[bool]string{true: "ip", false: "ip6"}[own.Is4()], to.Addr()))
	for deadline := time.Now().Add(siteWait); ; {
		if _, err := asker.WriteToUDPAddrPort([]byte("question"), netip.AddrPortFrom(own, to.Port())); err != nil {
			t.Fatal(err)
		}
		if awaitFrom(t, host, "question", siteProbeWait) == portOf(asker).Addr() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no question to %s reached the host behind the destination NAT", own)
		}
	}
}

// A packet the exit only forwards from a third link is no answer of its own,
// though it has the exit's mesh address as its source and goes the reply way of a
// connection from outside to that address: one a host there sends under the
// address, and a host's answer that another table's destination NAT turns back to
// it. The guard drops and counts both, with an overlay and without.
func TestGuardDropsAnAnswerTheExitForwards(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, c := range []struct {
		name    string
		overlay []string
	}{{"without an overlay", nil}, {"under one", []string{"192.0.2.0/24", "3fff::/20"}}} {
		t.Run(c.name, func(t *testing.T) {
			run := nftRun(t)
			tr, far := guardLab(t, "up0", overlayOf(c.overlay...))
			routeToOwn(t, far)
			forwardAll(t)
			lan, hosts := thirdLink(t)
			// stays has conn send data to to until the guard counts it under own's
			// line, and none arrives at asker
			stays := func(conn, asker *net.UDPConn, to netip.AddrPort, own netip.Addr, data string) {
				t.Helper()
				counted := guardPackets(t, tr, droppedLine(own))
				for deadline := time.Now().Add(siteWait); guardPackets(t, tr, droppedLine(own)) == counted; {
					if time.Now().After(deadline) {
						t.Errorf("%s: no datagram from %s reached the guard", data, portOf(conn))
						return
					}
					if _, err := conn.WriteToUDPAddrPort([]byte(data), to); err != nil {
						t.Fatal(err)
					}
					if from := awaitFrom(t, asker, data, siteProbeWait); from.IsValid() {
						t.Errorf("%s: a datagram the exit forwarded arrived from %s, want it dropped", data, from)
						return
					}
				}
			}
			for i, family := range answerFamilies {
				own := ownMesh[i].Addr()
				server, asker := listenAt(t, nil, own), listenAt(t, far, family.far)
				ask(t, asker, server)
				var under *net.UDPConn
				if err := lan.Do(func() (err error) {
					under, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(portOf(server)))
					return err
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = under.Close() })
				stays(under, asker, portOf(asker), own, family.name+" sent under the address")
				expectAnswer(t, server, asker, family.name+" own", c.overlay != nil)

				host, asker := listenAt(t, lan, hosts[i]), listenAt(t, far, family.far)
				turnToHost(t, run, asker, host, own)
				stays(host, asker, portOf(asker), own, family.name+" behind a destination NAT")
			}
		})
	}
}

// thirdLink gives a guardLab's exit the link lan0, with a host on it in a
// namespace of its own that holds the exit's first two mesh addresses too, and
// answers that host's thread and its own addresses, IPv4's first
func thirdLink(t *testing.T) (*netnstest.Thread, []netip.Addr) {
	t.Helper()
	lan := netnstest.StartThread(t)
	netlink, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer netlink.Close()
	p := netip.MustParsePrefix
	hosts := []netip.Prefix{p("198.51.100.130/25"), p("2001:db8:4::9/64")}
	gateways := []netip.Prefix{p("198.51.100.129/25"), p("2001:db8:4::1/64")}
	if err := errors.Join(
		netlink.AddVeth("lan0", "host0", 0, lan.Path),
		netlink.AddAddresses("lan0", gateways...),
		// IPv4 takes a source of the host's own from a link only so
		os.WriteFile("/proc/sys/net/ipv4/conf/lan0/accept_local", []byte("1"), 0),
		os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0"), 0),
		os.WriteFile("/proc/sys/net/ipv4/conf/lan0/rp_filter", []byte("0"), 0),
		lan.Do(func() error {
			there, err := netnstest.OpenNetlink()
			if err != nil {
				return err
			}
			defer there.Close()
			return errors.Join(there.AddAddresses("host0", append(hosts, ownMesh[0], ownMesh[1])...),
				routeAll("host0", []netip.Prefix{p("0.0.0.0/0"), p("::/0")}, []netip.Addr{gateways[0].Addr(), gateways[1].Addr()}))
		}),
	); err != nil {
		t.Fatalf("make the third link: %v", err)
	}
	return lan, []netip.Addr{hosts[0].Addr(), hosts[1].Addr()}
}

// preferSource routes to over link with source as its preferred source
func preferSource(link string, to, source netip.Addr) error {
	netlink, err := netnstest.OpenNetlink()
	if err != nil {
		return err
	}
	defer netlink.Close()
	end, err := net.InterfaceByName(link)
	if err != nil {
		return err
	}
	family := byte(unix.AF_INET6)
	if to.Is4() {
		family = unix.AF_INET
	}
	return netlink.Request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(
		[]byte{family, byte(to.BitLen()), 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0, 0, 0, 0},
		netnstest.Attr(unix.RTA_DST, to.AsSlice()), netnstest.Attr(unix.RTA_PREFSRC, source.AsSlice()), netnstest.Attr(unix.RTA_OIF, netnstest.U32(uint32(end.Index)))))
}

// A flow that began before the guard stood is judged by the entry it has. One a
// host outside the overlay began is answered. One the exit began untranslated
// stays in, before and after an answer to it. One no entry stood for, since
// nothing tracked connections yet, is read by the first packet after: where that
// is the far end's, the exit's own packets pass as its answers.
func TestGuardJudgesAFlowOlderThanItself(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	overlay := overlayOf("192.0.2.0/24", "3fff::/20")
	for i, family := range answerFamilies {
		// own is the exit's socket and there the far end's, over a network whose
		// exit has yet to start
		lab := func(t *testing.T, tracked bool) (own, there *net.UDPConn) {
			run := nftRun(t)
			far := guardNetwork(t, "up0")
			routeToOwn(t, far)
			if tracked {
				run("add table inet tracks; add chain inet tracks in { type filter hook prerouting priority 0; }; add rule inet tracks in ct state new counter")
			}
			return listenAt(t, nil, ownMesh[i].Addr()), listenAt(t, far, family.far)
		}
		begins := func(t *testing.T, own, there *net.UDPConn) {
			t.Helper()
			for deadline := time.Now().Add(siteWait); ; {
				if _, err := own.WriteToUDPAddrPort([]byte("own"), portOf(there)); err != nil {
					t.Fatal(err)
				}
				if from := awaitFrom(t, there, "own", siteProbeWait); from == portOf(own).Addr() {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("no datagram of %s reached the far end under its own address", portOf(own))
				}
			}
		}
		t.Run(family.name+" begun outside", func(t *testing.T) {
			own, there := lab(t, true)
			ask(t, there, own)
			guardExit(t, overlay)
			expectAnswer(t, own, there, "answer", true)
		})
		t.Run(family.name+" begun by the exit", func(t *testing.T) {
			own, there := lab(t, true)
			begins(t, own, there)
			guardExit(t, overlay)
			expectAnswer(t, own, there, "more", false)
			ask(t, there, own)
			expectAnswer(t, own, there, "more past an answer", false)
		})
		t.Run(family.name+" begun by the exit untracked", func(t *testing.T) {
			own, there := lab(t, false)
			begins(t, own, there)
			guardExit(t, overlay)
			ask(t, there, own)
			expectAnswer(t, own, there, "more past the far end's", true)
		})
	}
}

// The pass after the overlay moved writes the guard once, and one after its
// prefixes only changed their order writes nothing. A host inside both overlays
// is refused each answer meanwhile, and one the move takes in or lets out is
// judged by the new one. The move is no other writer's change, so it withdraws
// no exit, but a change another writer made before the same pass does.
func TestGuardFollowsTheOverlay(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	parse := func(prefixes ...string) (out []netip.Prefix) {
		for _, prefix := range prefixes {
			out = append(out, netip.MustParsePrefix(prefix))
		}
		return out
	}
	inside := parse("203.0.113.0/24", "2001:db8:1::/64", "3fff::/20", "192.0.2.0/24")
	narrow, wide := inside, append(slices.Clone(inside), parse("198.51.100.128/25", "2001:db8:3::/64")...)
	overlay, withdrawn := narrow, 0
	tr, far := guardLab(t, "up0", func(rt *Runtime) {
		rt.Overlay = func() []netip.Prefix { return overlay }
		rt.Withdraw = func() { withdrawn++ }
	})
	routeToOwn(t, far)
	moving := []netip.Prefix{netip.MustParsePrefix("198.51.100.129/32"), netip.MustParsePrefix("2001:db8:3::9/128")}
	if err := errors.Join(
		far.Do(func() error {
			netlink, err := netnstest.OpenNetlink()
			if err != nil {
				return err
			}
			defer netlink.Close()
			return netlink.AddAddresses("far0", moving...)
		}),
		routeAll("up0", moving, []netip.Addr{answerFamilies[0].far, answerFamilies[1].far}),
	); err != nil {
		t.Fatal(err)
	}
	guard := tr.be.(*natTables).guard
	batch, written := guard.batch, [][]nftables.Request(nil)
	guard.batch = func(requests []nftables.Request) error {
		written = append(written, requests)
		return batch(requests)
	}
	type pair struct{ server, asker *net.UDPConn }
	var stays, moves []pair
	for i, family := range answerFamilies {
		own := ownMesh[i].Addr()
		stays = append(stays, pair{listenAt(t, nil, own), listenAt(t, far, family.far)})
		moves = append(moves, pair{listenAt(t, nil, own), listenAt(t, far, moving[i].Addr())})
		ask(t, stays[i].asker, stays[i].server)
		ask(t, moves[i].asker, moves[i].server)
		expectAnswer(t, moves[i].server, moves[i].asker, "outside", true)
		expectAnswer(t, stays[i].server, stays[i].asker, "inside", false)
	}

	// answers to the hosts that stay inside, without a pause, through every move
	type sends struct {
		refused, passed int
		err             error
	}
	stop, ended := make(chan struct{}), make(chan sends, len(stays))
	for _, p := range stays {
		go func() {
			var count sends
			for {
				select {
				case <-stop:
					ended <- count
					return
				default:
				}
				switch _, err := p.server.WriteToUDPAddrPort([]byte("inside both"), portOf(p.asker)); {
				case err == nil:
					count.passed++
				case errors.Is(err, unix.EPERM):
					count.refused++
				default:
					count.err = err
				}
			}
		}()
	}
	for move := range 40 {
		overlay = [][]netip.Prefix{wide, narrow}[move%2]
		written = nil
		if err := tr.reconcile(); err != nil {
			t.Fatal(err)
		}
		if len(written) != 1 {
			t.Fatalf("a moved overlay took %d writes of the guard, want 1", len(written))
		}
		for _, p := range moves {
			expectAnswer(t, p.server, p.asker, fmt.Sprintf("move %d", move), move%2 == 1)
		}
	}
	close(stop)
	for range stays {
		if count := <-ended; count.refused == 0 || count.passed != 0 || count.err != nil {
			t.Errorf("of the answers to a host inside both overlays %d were refused and %d passed (%v), want each refused", count.refused, count.passed, count.err)
		}
	}
	written = nil
	if err := tr.reconcile(); err != nil || len(written) != 0 {
		t.Errorf("a pass past the last move wrote the guard %d times (%v), want none", len(written), err)
	}
	overlay = slices.Clone(overlay)
	slices.Reverse(overlay)
	read, err := tr.be.Rules(tr.desired())
	if err != nil {
		t.Fatal(err)
	}
	for family, back := range read {
		if back.fault != "" {
			t.Errorf("under a new order of the overlay %s reads back with fault %q, want it as written", egress.FamilyName(family), back.fault)
		}
	}
	if err := tr.reconcile(); err != nil || len(written) != 0 {
		t.Errorf("a pass past a new order of the overlay wrote the guard %d times (%v), want none", len(written), err)
	}
	if got := lines.String(); withdrawn != 0 || strings.Contains(got, "another writer") {
		t.Errorf("the moves withdrew the exit %d times, want none:\n%s", withdrawn, got)
	}

	other, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.Batch([]nftables.Request{postrouting.Flush(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	overlay = wide
	if err := tr.reconcile(); err != nil {
		t.Fatal(err)
	}
	if withdrawn != 1 {
		t.Errorf("another writer's change before a move's pass withdrew the exit %d times, want once", withdrawn)
	}
}

// A line of the guard chain is the same with an overlay and without, but for the
// last of each own address, which is the same up to its verdict. So a packet
// from any other source meets the same expressions, since such a line ends for it
// at the source.
func TestOverlayMovesNoLineAPacketFromAnotherSourceMeets(t *testing.T) {
	rt := Runtime{Interface: "ranet0", Steered: true}
	for _, own := range ownMesh {
		rt.MeshAddresses = append(rt.MeshAddresses, own.Addr())
	}
	linesOf := func(rt Runtime) (guard, answers []guardLine) {
		lines, err := guardLines(newTranslator(egress.Egress{}, rt, &fakeBackend{}).desired())
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			if line.chain == guardChains[1].Name {
				guard = append(guard, line)
			} else {
				answers = append(answers, line)
			}
		}
		return guard, answers
	}
	without, none := linesOf(rt)
	overlayOf("192.0.2.0/24", "198.51.100.0/24", "3fff::/20")(&rt)
	with, answers := linesOf(rt)
	// a line for each prefix, then two for each address
	if len(none) != 0 || len(answers) != 3+2*len(ownMesh) || len(with) != len(without) {
		t.Fatalf("the guard holds %d lines and %d of answers without an overlay, %d and %d with one", len(without), len(none), len(with), len(answers))
	}
	judged := 0
	for i, line := range without {
		if slices.EqualFunc(line.Expressions, with[i].Expressions, bytes.Equal) && line.Spec == with[i].Spec {
			continue
		}
		judged++
		// the counter and the verdict of the drop, against the goto
		past := len(line.Expressions) - 2
		if len(with[i].Expressions) != past+1 || !slices.EqualFunc(line.Expressions[:past], with[i].Expressions[:past], bytes.Equal) || !strings.HasSuffix(line.Spec, " without source nat dropped") {
			t.Errorf("line %d, %q, reads otherwise under an overlay before its verdict", i, line.Spec)
		}
	}
	if judged != len(ownMesh) {
		t.Errorf("an overlay moved %d lines of the guard chain, want one for each of %d addresses", judged, len(ownMesh))
	}
}
