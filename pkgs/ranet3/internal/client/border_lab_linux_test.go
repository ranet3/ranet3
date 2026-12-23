// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

var (
	// labForged4 and labForged6 are the far host's addresses inside the overlay, which no packet from beyond the uplink may carry into the mesh
	labForged4 = netip.MustParsePrefix("203.0.113.100/32")
	labForged6 = netip.MustParsePrefix("3fff:a::200/128")
	// labOwn4 and labOwn6 are the exit's own mesh addresses, inside the overlay and outside the leaves' prefixes
	labOwn4 = netip.MustParsePrefix("203.0.113.129/32")
	labOwn6 = netip.MustParsePrefix("3fff:b::1/128")
)

// borderLab is the border's lab: the exit's node, its reconciler and its
// border built as main builds them, a far host beyond the uplink, and a
// capture of the mesh tun
type borderLab struct {
	exit, far *netnstest.Thread
	node      *Client
	border    *kernelexit.BorderFilter
	capture   int
	listeners [2]*net.UDPConn
	// stopBorder withdraws the border alone, and stop the border, the reconciler and the node
	stopBorder, stop func()
}

// The border in two namespaces. The exit runs a node
// started through New with cap.table, overlay and an egress segment whose
// leaves' addresses are a none class, which the chain entry lets in, with
// the reconciler and the border built as main builds them, and an uplink of a
// veth pair to a far host in a namespace of its own.
//   - a packet from the far host with a source outside the overlay, to a
//     mesh destination, crosses the mesh tun, so the path exists
//   - the same from a source inside the overlay never does, and the border
//     counts it
//   - a type 4 routing header, alone or behind one of type 0 or 2, passes the
//     border, and the tun read drops and counts it
//   - a packet to the local SID passes the border and never crosses the tun
//   - a packet from beyond the uplink to another node's SID, with no routing
//     header and an outer source outside the overlay, crosses the tun, and
//     the SID's owner refuses and counts it, delivering one from inside
//   - a packet the mesh writes into the tun with a mesh source reaches the far
//     host, so the tun is inside
//   - a packet the exit sends to a mesh address of its own reaches it, so lo
//     is inside
//   - with the border withdrawn and forwarding off, the packet of the first
//     arm no longer crosses the tun, so the host forwards nothing from its
//     links into the mesh without forwarding
//   - shutdown leaves no inet table of the border
func TestTUNBorderDropsAForgedSourceAtTheUplink(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("creating a tun needs root on linux")
	}
	lab := startBorderLab(t)
	for _, arm := range []struct {
		family     string
		from, leaf netip.Addr
	}{{"IPv4", labFar4.Addr(), labLeaf4}, {"IPv6", labFar6.Addr(), labHeadend}} {
		t.Run("a source outside the overlay over "+arm.family, func(t *testing.T) {
			payload := []byte("from outside the overlay over " + arm.family)
			labCaptureReply(t, lab.capture, arm.leaf, payload, lab.sender(t, arm.from, arm.leaf, payload))
		})
	}
	for _, arm := range []struct {
		family     string
		from, leaf netip.Addr
		spec       string
	}{
		{"IPv4", labForged4.Addr(), labLeaf4, "drop ipv4 source 203.0.113.0/24"},
		{"IPv6", labForged6.Addr(), labHeadend, "drop ipv6 source 3fff::/20"},
	} {
		t.Run("a source inside the overlay over "+arm.family, func(t *testing.T) {
			payload := []byte("forged inside the overlay over " + arm.family)
			before := lab.dropped(t, arm.spec)
			lab.quiet(t, payload, labReplyTo(arm.leaf, payload), lab.sender(t, arm.from, arm.leaf, payload))
			lab.counts(t, arm.spec, before)
		})
	}
	// a routing header the border passes crosses the tun, where the tun read drops and counts it
	// an address of the leaf's mesh prefix, which a packet the border passes reaches through the tun
	beyond := netip.MustParseAddr("3fff:a::d4")
	for _, arm := range []struct {
		name    string
		routing []uint8
	}{
		{"a type 4 routing header", []uint8{4}},
		{"a type 4 routing header behind a type 0", []uint8{0, 4}},
		{"a type 4 routing header behind a type 2", []uint8{2, 4}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			before := lab.node.Mesh.TransitCounters().RoutingHeader
			lab.raw(t, beyond, labOuter(labFar6.Addr(), beyond, arm.routing, []byte(arm.name+" from beyond the uplink")))
			waitFor(t, convergeBudget, "the tun read to count a routing header", func() bool { return lab.node.Mesh.TransitCounters().RoutingHeader > before })
		})
	}
	// the mesh's table holds the overlay unreachable, and the SID's /128 only as a rule at 5430 from it, so the kernel refuses a packet to it short of the tun
	t.Run("a packet to the local SID", func(t *testing.T) {
		payload := []byte("to the SID from beyond the uplink")
		before := lab.node.Mesh.SegmentCounters()
		lab.routeFar(t, netip.PrefixFrom(labSID, 128), labExit6.Addr())
		lab.quiet(t, payload, labReplyTo(labSID, payload), lab.sender(t, labFar6.Addr(), labSID, payload))
		if got := lab.node.Mesh.SegmentCounters(); got != before {
			t.Errorf("a packet to the SID from beyond the uplink moved the counters from %+v to %+v", before, got)
		}
	})
	t.Run("another node's SID from outside the overlay", func(t *testing.T) {
		// an address of the leaf's mesh prefix, standing for an End.DT46 SID of the leaf's
		other := netip.MustParseAddr("3fff:a::d46")
		// outer is a packet from source to other with no routing header, carrying an IPv4 packet with a mesh source
		outer := func(source netip.Addr, payload []byte) []byte { return labOuter(source, other, nil, payload) }
		// it carries no mesh source, so the border passes it into the mesh
		crossing := []byte("to another node's SID from beyond the uplink")
		crossed := false
		for deadline := time.Now().Add(convergeBudget); !crossed && time.Now().Before(deadline); {
			lab.raw(t, other, outer(labFar6.Addr(), crossing))
			crossed = labCaptured(lab.capture, labIPv6To(other, crossing))
		}
		if !crossed {
			t.Fatalf("the packet to %s never crossed the mesh tun", other)
		}

		// the SID's owner, here this node with the SID in the table it builds, refuses it, counts it and delivers nothing
		cfg := *lab.node.config()
		segment := *cfg.Cap.Segment
		segment.Local = append(slices.Clone(segment.Local), srv6.Segment{SID: schema.AddrFrom(other), Behavior: srv6.BehaviorEndDT46})
		cfg.Cap.Segment = &segment
		table, _, err := cfg.Segments().Tables(cfg.Overlay)
		if err != nil {
			t.Fatalf("build the owner's table: %v", err)
		}
		held := lab.node.Mesh.Segments()
		lab.node.Mesh.SetSegments(table)
		defer lab.node.Mesh.SetSegments(held)
		// the inner packet's destination is an address of the owner's host, as one cap.table assigns, so its mesh writes it to the tun
		// and the reconciler writes no route for it into the kernel, only its rule at 5430 from it
		owned := netip.PrefixFrom(labExit4.Addr(), 32)
		lab.node.Mesh.Routes.Set(netip.Prefix{}, owned, netstack.Assigned)
		defer lab.node.Mesh.Routes.Remove(netip.Prefix{}, owned)
		var listener *net.UDPConn
		if err := lab.exit.Do(func() (err error) {
			listener, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(labExit4.Addr(), labPort)))
			return err
		}); err != nil {
			t.Fatalf("listen at the owner: %v", err)
		}
		defer listener.Close()
		refused := lab.node.Mesh.SegmentCounters().Refused
		forged := []byte("forged through another node's SID")
		lab.node.Mesh.DeliverInbound(outer(labFar6.Addr(), forged), 0)
		labQuietFor(t, listener, forged)
		if got := lab.node.Mesh.SegmentCounters().Refused; got != refused+1 {
			t.Errorf("the owner counted %d refusals past %d, want one", got-refused, refused)
		}
		inside := []byte("through another node's SID from inside the overlay")
		if from := labReceive(t, listener, inside, func() { lab.node.Mesh.DeliverInbound(outer(labHeadend, inside), 0) }); from.Addr() != labLeaf4 {
			t.Errorf("from inside the overlay the owner's socket read %s, want %s", from, labLeaf4)
		}
	})
	lab.written(t)
	lab.itself(t)

	t.Run("forwarding off with the antispoof filter withdrawn", func(t *testing.T) {
		lab.stopBorder()
		lab.withoutTable(t)
		if err := lab.exit.Do(func() error {
			for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
				if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("turn forwarding off at the exit: %v", err)
		}
		for _, arm := range []struct{ from, leaf netip.Addr }{{labFar4.Addr(), labLeaf4}, {labFar6.Addr(), labHeadend}} {
			payload := []byte("with forwarding off from " + arm.from.String())
			lab.quiet(t, payload, labReplyTo(arm.leaf, payload), lab.sender(t, arm.from, arm.leaf, payload))
		}
	})
	lab.stop()
	lab.withoutTable(t)
}

// meshCarrying gives c a mesh writing to a device of the test's, holding the
// tables of its cap.segment, and returns the families of a steered packet to
// labSID whose inner packet the device received
func meshCarrying(t *testing.T, c *Client) func() [2]bool {
	t.Helper()
	cfg := c.config()
	segments, steering, err := cfg.Segments().Tables(cfg.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	mesh, device := labMesh(t, labLeafPrefixes())
	mesh.SetSegments(segments)
	mesh.SetSteering(steering)
	// the exit writes into the mesh's device, as the kernel exit writes into the tun
	mesh.SetExit(&fakeExit{write: mesh.WriteHost})
	c.Mesh = mesh
	return func() [2]bool {
		t.Helper()
		return labLeafCarried(t, mesh, device, func(inner []byte) []byte {
			outer, err := srv6.Encapsulate(inner, labHeadend, []netip.Addr{labSID})
			if err != nil {
				t.Fatalf("encapsulate toward %s: %v", labSID, err)
			}
			return outer
		})
	}
}

// startBorderLab makes the two namespaces and their uplink, and starts the
// exit's node, reconciler and border with the leaves' routes in the mesh and
// classes beside the leaves' own
func startBorderLab(t *testing.T, classes ...egress.Class) *borderLab {
	t.Helper()
	lab := &borderLab{exit: netnstest.StartThread(t), far: netnstest.StartThread(t)}
	labUplink(t, lab.exit, lab.far)
	cfg := labConfig(t)
	// the leaves' addresses are a none class, so a packet from beyond the uplink to one passes the chain entry, and the
	// border or the tun read stops it
	exit := *cfg.Cap.Egress
	exit.Translate = slices.Clone(exit.Translate)
	for _, prefix := range labLeafPrefixes() {
		exit.Translate = append(exit.Translate, egress.Class{From: schema.PrefixFrom(prefix), To: egress.Translation{None: true}})
	}
	exit.Translate = append(exit.Translate, classes...)
	cfg.Cap.Egress = &exit
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the exit's configuration with its none classes is refused: %v", err)
	}
	bus := events.New()
	if err := lab.exit.Do(func() (err error) {
		lab.node, err = New(cfg, t.TempDir(), bus)
		return err
	}); err != nil {
		t.Fatalf("start the exit: %v", err)
	}
	leaf := netstack.NewPeer("example/leaf", func(int) (netstack.BatchSealer, error) {
		return nil, errors.New("the leaf is synthetic")
	}, func([][]byte) error { return nil }, nil)
	t.Cleanup(leaf.Close)
	for _, prefix := range labLeafPrefixes() {
		lab.node.Mesh.Routes.Set(netip.Prefix{}, prefix, leaf)
	}
	var routes *kernel.Reconciler
	if err := lab.exit.Do(func() (err error) {
		initialTable, err := labStartupTable(lab.node)
		if err != nil {
			return err
		}
		if routes, err = kernel.New(initialTable, lab.node.KernelRuntime(), lab.node.Mesh.Routes); err != nil {
			return err
		}
		lab.border, err = kernelexit.NewBorderFilter(cfg.Border(), lab.node.BorderRuntime())
		return err
	}); err != nil {
		lab.node.Close()
		t.Fatalf("build the reconciler and the antispoof filter: %v", err)
	}
	lab.node.SetBorder(lab.border)
	borderCtx, cancelBorder := context.WithCancel(context.Background())
	borderDone := make(chan struct{})
	go func() {
		defer close(borderDone)
		if err := lab.border.Run(borderCtx); err != nil {
			t.Errorf("the antispoof filter: %v", err)
		}
	}()
	lab.stopBorder = sync.OnceFunc(func() {
		cancelBorder()
		<-borderDone
	})
	ctx, cancel := context.WithCancel(context.Background())
	var runs sync.WaitGroup
	runs.Go(func() {
		if err := routes.Run(ctx); err != nil {
			t.Errorf("the reconciler: %v", err)
		}
	})
	// as main stops them: the reconciler, then the border
	lab.stop = sync.OnceFunc(func() {
		cancel()
		runs.Wait()
		lab.stopBorder()
		lab.node.Close()
	})
	t.Cleanup(lab.stop)
	followsExit(t, lab.node)
	waitFor(t, convergeBudget, "the mesh table covering the leaves", func() bool {
		return labMeshRoute(t, lab.exit, labLeafPrefixes()[0]) && labMeshRoute(t, lab.exit, labLeafPrefixes()[1])
	})

	if err := lab.far.Do(func() error {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		if err := netlink.AddAddresses("labf", labForged4, labForged6); err != nil {
			return err
		}
		uplink, err := net.InterfaceByName("labf")
		if err != nil {
			return err
		}
		for _, leaves := range []struct {
			to      netip.Prefix
			gateway netip.Addr
		}{{labLeafPrefixes()[1], labExit4.Addr()}, {labLeafPrefixes()[0], labExit6.Addr()}} {
			if err := netlink.RouteVia(uplink.Index, leaves.to, leaves.gateway); err != nil {
				return fmt.Errorf("route %s through the exit: %w", leaves.to, err)
			}
		}
		for i, address := range []netip.Addr{labFar4.Addr(), labFar6.Addr()} {
			conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, labPort)))
			if err != nil {
				return err
			}
			lab.listeners[i] = conn
		}
		return nil
	}); err != nil {
		t.Fatalf("set up the far host: %v", err)
	}
	for _, conn := range lab.listeners {
		t.Cleanup(func() { _ = conn.Close() })
	}
	if err := lab.exit.Do(func() (err error) {
		lab.capture, err = openCapture(lab.node.Mesh.Name, labRetry)
		return err
	}); err != nil {
		t.Fatalf("capture the mesh tun: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(lab.capture) })
	return lab
}

// written sends a packet of each family from a leaf's address through the
// mesh into the tun, as a session would deliver it, and reads it at the far
// host: the border accepts the tun
// the mesh writes a packet to the tun for a destination it holds as this node's, or carries out as egress,
// so the far host's addresses are held as addresses cap.table assigns, for which the reconciler writes no route, only a rule at 5430 from each
func (lab *borderLab) written(t *testing.T) {
	t.Helper()
	for _, far := range []netip.Addr{labFar4.Addr(), labFar6.Addr()} {
		host := netip.PrefixFrom(far, far.BitLen())
		lab.node.Mesh.Routes.Set(netip.Prefix{}, host, netstack.Assigned)
		t.Cleanup(func() { lab.node.Mesh.Routes.Remove(netip.Prefix{}, host) })
	}
	for i, arm := range []struct{ leaf, far netip.Addr }{{labLeaf4, labFar4.Addr()}, {labHeadend, labFar6.Addr()}} {
		t.Run("a mesh source written into the tun from "+arm.leaf.String(), func(t *testing.T) {
			payload := []byte("written into the tun from " + arm.leaf.String())
			labReceive(t, lab.listeners[i], payload, func() { lab.node.Mesh.DeliverInbound(udpPacket(arm.leaf, arm.far, labLeafPort, labPort, payload), 0) })
		})
	}
}

// itself gives the exit's tun a mesh address of each family and sends from
// the exit to each, which arrives through lo with a source in the overlay:
// the border accepts lo
func (lab *borderLab) itself(t *testing.T) {
	t.Helper()
	if err := lab.exit.Do(func() error {
		// subscribed before the adds, so the insert of a local route an add leaves to the kernel's queued work is read
		routes, err := subscribeRoutes()
		if err != nil {
			return err
		}
		defer unix.Close(routes)
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		if err := netlink.AddAddresses(lab.node.Mesh.Name, labOwn4, labOwn6); err != nil {
			return err
		}
		// Linux acks an IPv6 address before its queued work inserts the local route, and until then a socket of the address meets the overlay's hold
		return awaitLocal(routes, labOwn4, labOwn6)
	}); err != nil {
		t.Fatalf("give the exit its own mesh addresses: %v", err)
	}
	for _, own := range []netip.Addr{labOwn4.Addr(), labOwn6.Addr()} {
		t.Run("the exit's own mesh address "+own.String()+" from the exit", func(t *testing.T) {
			var listener, conn *net.UDPConn
			if err := lab.exit.Do(func() (err error) {
				listener, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, labPort)))
				return err
			}); err != nil {
				t.Fatalf("listen at %s: %v", own, err)
			}
			defer listener.Close()
			if err := lab.exit.Do(func() (err error) {
				conn, err = net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, labPort)))
				return err
			}); err != nil {
				t.Fatalf("open a socket of the exit from %s: %v", own, err)
			}
			defer conn.Close()
			payload := []byte("from the exit to its own mesh address " + own.String())
			labReceive(t, listener, payload, func() { _, _ = conn.Write(payload) })
		})
	}
}

// subscribeRoutes is a route socket of this namespace that reads each route change of either family
func subscribeRoutes() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// awaitLocal returns once table local holds the local route of each of addresses, looking again after each change routes reads
// a notice lost to a full buffer is a change too, which the next dump reads
// convergeBudget bounds the whole wait and only fails it, so a notice of another route renews nothing
func awaitLocal(routes int, addresses ...netip.Prefix) error {
	notice := make([]byte, 1<<16)
	deadline := time.Now().Add(convergeBudget)
	for {
		held, err := dumpRoutes()
		if err != nil {
			return err
		}
		missing := slices.DeleteFunc(slices.Clone(addresses), func(address netip.Prefix) bool {
			return slices.ContainsFunc(held, func(route kernelRoute) bool {
				return route.destination == address && route.table == unix.RT_TABLE_LOCAL && route.kind == unix.RTN_LOCAL
			})
		})
		if len(missing) == 0 {
			return nil
		}
		// a receive timeout of zero is none, so a budget spent to under a microsecond fails here
		left := time.Until(deadline)
		if left < time.Microsecond {
			return fmt.Errorf("table local holds no local route of %v after %s", missing, convergeBudget)
		}
		timeout := unix.NsecToTimeval(left.Nanoseconds())
		if err := unix.SetsockoptTimeval(routes, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
			return err
		}
		if _, err := unix.Read(routes, notice); err != nil && err != unix.ENOBUFS && err != unix.EINTR {
			return fmt.Errorf("table local holds no local route of %v: %w", missing, err)
		}
	}
}

// sender is a UDP socket of the far host's from source to the leaf's port at
// leaf, and a send of payload on it
func (lab *borderLab) sender(t *testing.T, source, leaf netip.Addr, payload []byte) func() {
	t.Helper()
	var conn *net.UDPConn
	if err := lab.far.Do(func() (err error) {
		conn, err = net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(leaf, labLeafPort)))
		return err
	}); err != nil {
		t.Fatalf("open a socket of the far host from %s: %v", source, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return func() {
		// a send the kernel refuses is a packet that never left, which the caller's capture reads as such
		_, _ = conn.Write(payload)
	}
}

// raw sends packet, an IPv6 packet with its own header, from the far host to destination
func (lab *borderLab) raw(t *testing.T, destination netip.Addr, packet []byte) {
	t.Helper()
	if err := lab.far.Do(func() error {
		// IPPROTO_RAW over IPv6 takes the header from the packet
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, packet, 0, &unix.SockaddrInet6{Addr: destination.As16()})
	}); err != nil {
		t.Fatalf("send a raw packet to %s from the far host: %v", destination, err)
	}
}

// routeFar routes to through gateway at the far host
func (lab *borderLab) routeFar(t *testing.T, to netip.Prefix, gateway netip.Addr) {
	t.Helper()
	if err := lab.far.Do(func() error {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		uplink, err := net.InterfaceByName("labf")
		if err != nil {
			return err
		}
		return netlink.RouteVia(uplink.Index, to, gateway)
	}); err != nil {
		t.Fatalf("route %s through %s at the far host: %v", to, gateway, err)
	}
}

// dropped is the packets the border's rule spec has counted, read now in the exit's namespace
func (lab *borderLab) dropped(t *testing.T, spec string) uint64 {
	t.Helper()
	return borderDropped(t, lab.exit, lab.border, spec)
}

// borderDropped is the packets border's rule spec has counted, read now in
// the exit's namespace, where the debug read opens its socket
func borderDropped(t *testing.T, exit *netnstest.Thread, border *kernelexit.BorderFilter, spec string) uint64 {
	t.Helper()
	var debug egress.BorderDebug
	_ = exit.Do(func() error {
		debug = border.Debug()
		return nil
	})
	if debug.Err != "" {
		t.Fatalf("read the antispoof filter's chain: %s", debug.Err)
	}
	var rules []egress.BorderReading
	for _, chain := range debug.Chains {
		rules = append(rules, chain.Rules...)
	}
	index := slices.IndexFunc(rules, func(rule egress.BorderReading) bool { return rule.Spec == spec })
	if index < 0 || !rules[index].Held {
		t.Fatalf("the antispoof filter's chains hold no %q in %+v", spec, rules)
	}
	return rules[index].Packets
}

// counts waits for the border's rule spec to count a packet past before
func (lab *borderLab) counts(t *testing.T, spec string, before uint64) {
	t.Helper()
	waitFor(t, convergeBudget, "the antispoof filter to count a packet on "+spec, func() bool { return lab.dropped(t, spec) > before })
}

// quiet sends once and fails the test if the capture reads a packet match
// takes within labQuiet
func (lab *borderLab) quiet(t *testing.T, payload []byte, match func([]byte) bool, send func()) {
	t.Helper()
	send()
	for range labQuiet / labRetry {
		if labCaptured(lab.capture, match) {
			t.Errorf("%q crossed the mesh tun", payload)
			return
		}
	}
}

// labOuter is an IPv6 packet from source to destination carrying a routing
// header of each type in routing, in order, each naming destination with no
// segments left, then an IPv4 UDP packet from a leaf carrying payload
func labOuter(source, destination netip.Addr, routing []uint8, payload []byte) []byte {
	body := udpPacket(labLeaf4, labExit4.Addr(), labLeafPort, labPort, payload)
	next := uint8(srv6.NextHeaderIPv4)
	for _, kind := range slices.Backward(routing) {
		// one address, so a header length of 2 in units of 8 bytes past the first 8
		header := make([]byte, 24, 24+len(body))
		header[0], header[1], header[2] = next, 2, kind
		copy(header[8:], destination.AsSlice())
		body, next = append(header, body...), unix.IPPROTO_ROUTING
	}
	header := make([]byte, 40, 40+len(body))
	header[0], header[4], header[5], header[6], header[7] = 0x60, byte(len(body)>>8), byte(len(body)), next, 64
	copy(header[8:], source.AsSlice())
	copy(header[24:], destination.AsSlice())
	return append(header, body...)
}

// withoutTable fails the test if the exit holds an nftables table of the
// binary's name in a family the binary writes
func (lab *borderLab) withoutTable(t *testing.T) {
	t.Helper()
	if err := lab.exit.Do(func() error {
		for _, family := range []uint8{unix.NFPROTO_INET, unix.NFPROTO_IPV4, unix.NFPROTO_IPV6} {
			if err := labDeleteTable(family, nftables.Table); !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("deleting the exit's table of family %d answered %v, want it gone", family, err)
			}
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}
