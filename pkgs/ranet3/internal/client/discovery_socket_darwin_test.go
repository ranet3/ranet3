// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
)

const discoveryDarwinReadTimeout = 2 * time.Second

// A loopback send exercises the actual per-datagram source and interface control messages.
func TestDiscoveryDarwinSocketScopesEachSend(t *testing.T) {
	loop, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	// read from the host itself, so discovery that refuses without forwarding fails the test
	forwarding, err := unix.SysctlUint32("net.inet.ip.forwarding")
	if err != nil {
		t.Fatal(err)
	}
	if forwarding != 0 {
		t.Skipf("unverified: this host forwards IPv4, net.inet.ip.forwarding=%d", forwarding)
	}
	socket, err := listenDiscovery()
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			t.Skipf("unverified: discovery UDP port is in use: %v", err)
		}
		t.Fatal(err)
	}
	defer socket.conn.Close()
	local := netip.MustParseAddr("127.0.0.1")
	packet := make([]byte, lan.DatagramSize)
	if err := socket.send(packet, loop.Index, local, netip.AddrPortFrom(local, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	if err := socket.conn.SetReadDeadline(time.Now().Add(discoveryDarwinReadTimeout)); err != nil {
		t.Fatal(err)
	}
	var received [lan.DatagramSize + 1]byte
	n, cm, from, err := socket.packet.ReadFrom(received[:])
	if err != nil {
		t.Fatal(err)
	}
	if n != len(packet) || cm == nil || cm.IfIndex != loop.Index || cm.TTL != 255 || from.(*net.UDPAddr).AddrPort().Addr() != local {
		t.Fatalf("scoped send arrived with wrong length, TTL or interface: %d %+v %v", n, cm, from)
	}
}

// Two feth ends share one host but not one egress interface. Native runs opt in
// because these rows create interfaces and install the real fallback routes.
func TestDiscoveryDarwinTwoLinksAndDefaultKillSwitch(t *testing.T) {
	requireRealUTUN(t)
	original, err := unix.SysctlUint32("net.inet.ip.forwarding")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("original net.inet.ip.forwarding=%d", original)
	setForwarding := func(value uint32) error {
		out, err := exec.Command("sysctl", "-w", fmt.Sprintf("net.inet.ip.forwarding=%d", value)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("set IPv4 forwarding: %w: %s", err, out)
		}
		return nil
	}
	t.Cleanup(func() {
		if err := setForwarding(original); err != nil {
			t.Error(err)
		}
	})
	if err := setForwarding(0); err != nil {
		t.Fatal(err)
	}
	var names [2]string
	for unit := 7800; unit < 7900; unit += 2 {
		near, far := fmt.Sprintf("feth%d", unit), fmt.Sprintf("feth%d", unit+1)
		if _, err := net.InterfaceByName(near); err == nil {
			continue
		}
		if _, err := net.InterfaceByName(far); err == nil {
			continue
		}
		names = [2]string{near, far}
		break
	}
	if names[0] == "" {
		t.Fatal("no free feth pair for discovery")
	}
	command := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ifconfig", args...).CombinedOutput(); err != nil {
			t.Fatalf("ifconfig %v: %v: %s", args, err, out)
		}
	}
	for _, name := range names {
		command(name, "create")
		t.Cleanup(func() {
			if out, err := exec.Command("ifconfig", name, "destroy").CombinedOutput(); err != nil {
				t.Errorf("destroy %s: %v: %s", name, err, out)
			}
		})
	}
	command(names[0], "peer", names[1])
	const network = "198.51.100.0/24"
	addresses := [2]netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("198.51.100.11")}
	var indices [2]int
	for i, name := range names {
		command(name, "inet", fmt.Sprintf("%s/24", addresses[i]), "up")
		link, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		indices[i] = link.Index
		// the owned interface removes these scoped routes when it is destroyed
		if out, err := exec.Command("route", "-n", "add", "-net", network, "-interface", name, "-ifscope", name).CombinedOutput(); err != nil {
			t.Fatalf("route subnet on %s: %v: %s", name, err, out)
		}
		if out, err := exec.Command("route", "-n", "add", "-host", discoveryBroadcast.String(), "-interface", name, "-ifscope", name).CombinedOutput(); err != nil {
			t.Fatalf("route broadcast on %s: %v: %s", name, err, out)
		}
	}
	// startUTUN owns the default fallback rejects and withdraws them before the
	// feth cleanups run. The default switch has no LAN allowance.
	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	u := startUTUNWithMode(t, t.TempDir(), mode)
	select {
	case <-u.routes.FirstPass():
	case <-time.After(utunBudget):
		t.Fatal("the default fallback did not install")
	}
	if rejects := switchRejects(t); len(rejects) == 0 {
		t.Fatal("the default fallback installed no rejects")
	}
	socket, err := listenDiscovery()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.conn.Close()
	_, d, _, peerWire := discoveryFixture(t)
	wire := d.wire
	read := func(index int, source netip.Addr) ([]byte, *ipv4.ControlMessage, netip.AddrPort) {
		t.Helper()
		if err := socket.conn.SetReadDeadline(time.Now().Add(discoveryDarwinReadTimeout)); err != nil {
			t.Fatal(err)
		}
		var buf [lan.DatagramSize + 1]byte
		for {
			n, cm, from, err := socket.packet.ReadFrom(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			addr := from.(*net.UDPAddr).AddrPort()
			if cm == nil || cm.TTL != 255 {
				t.Fatalf("discovery arrived without TTL and interface: %+v %v", cm, addr)
			}
			if cm.IfIndex == index && addr.Addr() == source {
				return buf[:n], cm, addr
			}
		}
	}
	for sender := range names {
		receiver := 1 - sender
		now := time.Now()
		query, err := wire.Send(lan.Query, 13000, addresses[sender], netip.Addr{}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := socket.send(query[:], indices[sender], addresses[sender], netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
			t.Fatal(err)
		}
		incoming, cm, from := read(indices[receiver], addresses[sender])
		arrival := lan.Arrival{Link: names[receiver], Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{netip.MustParsePrefix(network)}, Own: []netip.Addr{addresses[receiver]}}
		if v := peerWire.Receive(now, arrival, incoming); v.Reason != lan.Accepted || v.Duplicate {
			t.Fatalf("query on %s: %+v", names[receiver], v)
		}
		answer, err := peerWire.Send(lan.Answer, 13000, addresses[receiver], addresses[sender], now)
		if err != nil {
			t.Fatal(err)
		}
		if err := socket.send(answer[:], indices[receiver], addresses[receiver], from); err != nil {
			t.Fatal(err)
		}
		incoming, cm, from = read(indices[sender], addresses[receiver])
		arrival = lan.Arrival{Link: names[sender], Underlay: true, Source: from.Addr(), TTL: cm.TTL, Connected: []netip.Prefix{netip.MustParsePrefix(network)}, Own: []netip.Addr{addresses[sender]}}
		if v := wire.Receive(time.Now(), arrival, incoming); v.Reason != lan.Accepted {
			t.Fatalf("answer on %s: %+v", names[sender], v)
		}
	}
	t.Run("forwarding refuses discovery", func(t *testing.T) {
		t.Cleanup(func() {
			if err := setForwarding(0); err != nil {
				t.Error(err)
			}
		})
		if err := setForwarding(1); err != nil {
			t.Fatal(err)
		}
		for sender := range names {
			query, err := wire.Send(lan.Query, 13000, addresses[sender], netip.Addr{}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := socket.send(query[:], indices[sender], addresses[sender], netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); !errors.Is(err, errDiscoveryForwarding) {
				t.Fatalf("forwarding allowed discovery on %s: %v", names[sender], err)
			}
		}
		opened, err := listenDiscovery()
		if opened != nil {
			opened.conn.Close()
			t.Fatal("forwarding allowed a discovery socket")
		}
		if !errors.Is(err, errDiscoveryForwarding) {
			t.Fatalf("forwarding did not refuse discovery before binding: %v", err)
		}
		// the fixture's discovery runs on its own link alone: a datagram on a
		// feth end is one on no discovery link, which stops ahead of the host's
		// state and leaves discovery as it was, and one on the fixture's link
		// reads forwarding once the link takes it in and closes discovery
		reads := 0
		d.ready = func() error {
			reads++
			return discoveryPlatformReady()
		}
		link := d.links["link-a"]
		if link == nil {
			t.Fatal("the fixture's discovery link is missing")
		}
		outside := indices[0]
		if outside == link.index {
			outside = indices[1]
		}
		d.arrived(time.Now(), &ipv4.ControlMessage{IfIndex: outside, TTL: 255}, addresses[1], lan.DiscoveryPort, nil)
		if reads != 0 || d.wire == nil {
			t.Fatalf("an arrival on no discovery link read forwarding %d times, and discovery reads enabled %v", reads, d.wire != nil)
		}
		d.arrived(time.Now(), &ipv4.ControlMessage{IfIndex: link.index, TTL: 255}, addresses[1], lan.DiscoveryPort, nil)
		if reads != 1 || d.wire != nil || len(d.links) != 0 || d.retryAt.IsZero() || d.reason != errDiscoveryForwarding.Error() {
			t.Fatalf("forwarding left discovery active after an arrival on its link: forwarding read %d times, reason %q", reads, d.reason)
		}
		_, refreshing, _, _ := discoveryFixture(t)
		refreshing.ready = discoveryPlatformReady
		refreshing.sync(time.Now())
		if refreshing.wire != nil || len(refreshing.links) != 0 || refreshing.retryAt.IsZero() {
			t.Fatal("forwarding left discovery active after a refresh")
		}
		if err := socket.conn.SetReadDeadline(time.Now().Add(discoveryDarwinReadTimeout)); err != nil {
			t.Fatal(err)
		}
		var received [lan.DatagramSize + 1]byte
		if _, _, _, err := socket.packet.ReadFrom(received[:]); err == nil {
			t.Fatal("a refused discovery query reached a link")
		} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			t.Fatal(err)
		}
	})
	query, err := wire.Send(lan.Query, 13000, addresses[0], netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := socket.send(query[:], indices[0], addresses[0], netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort)); err != nil {
		t.Fatal(err)
	}
	read(indices[1], addresses[0])
}
