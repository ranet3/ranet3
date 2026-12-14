// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	meshkernel "ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

var (
	// orderSourcedBlock is an exit's IPv6 none class, which cap.table.sourced
	// names whole
	orderSourcedBlock = netip.MustParsePrefix("2001:db8:76::/48")
	// orderSourcedLAN is a LAN inside it another node advertises for
	// orderSite alone
	orderSourcedLAN = netip.MustParsePrefix("2001:db8:76:6::/64")
	// orderSite holds the uplink's network, and orderNeighbor is a host on
	// that network, outside the overlay and every class
	orderSite     = netip.MustParsePrefix("2001:db8:a::/48")
	orderNeighbor = netip.MustParseAddr("2001:db8:a::2")
)

// startSourcedOrderLab starts the lab over IPv6 with orderSourcedBlock a none
// class and the destination of cap.table.sourced, the uplink's network the one
// link outside the mesh
func startSourcedOrderLab(t *testing.T) *orderLab {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real nftables path and a tun need root on linux")
	}
	lab := &orderLab{t: t, ns: netnstest.StartThread(t), routes: netstack.NewRouteTable(), peer: &netstack.Peer{ID: "example/router"}}
	lab.table = meshkernel.Table{
		Addresses: []schema.Prefix{schema.MustPrefix("3fff::1/128")},
		Sourced:   &meshkernel.Sourced{To: []schema.Prefix{schema.PrefixFrom(orderSourcedBlock)}},
	}
	lab.overlay = []schema.Prefix{schema.MustPrefix("3fff::/20")}
	uplink := netip.MustParsePrefix("2001:db8:a::1/64")
	network := meshkernel.NetworkState{IPv6: meshkernel.NetworkFamily{
		Addresses: []netip.Addr{uplink.Addr()},
		Links:     []meshkernel.Link{{Name: orderUplink, Prefixes: []netip.Prefix{uplink}}},
	}}
	runtime := meshkernel.Runtime{Interface: orderTun, Overlay: lab.overlay, Network: func() meshkernel.NetworkState { return network }}
	classes := []egress.Class{{From: schema.PrefixFrom(orderSourcedBlock), To: egress.Translation{None: true}}}
	cfg := &egress.Border{Overlay: lab.overlay}
	rt := egress.BorderRuntime{Tun: orderTun, Inside: []string{orderTun, "lo"}, Routes: lab.routes.Changes(), Sets: orderSets(classes, lab.routes)}
	if err := lab.ns.Do(func() error {
		lab.mesh, lab.up = benchOpenTun(t, orderTun), benchOpenTun(t, orderUplink)
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644); err != nil {
			return err
		}
		nl, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer nl.Close()
		if err := nl.AddAddresses(orderUplink, uplink); err != nil {
			return err
		}
		inner, err := newBorderBackend(cfg, rt)
		if err != nil {
			return err
		}
		lab.be = &orderBackend{borderBackend: inner}
		if lab.filter, err = startBorderFilter(cfg, rt, lab.be); err != nil {
			return err
		}
		lab.source = &heldSource{RouteSource: lab.filter.Routes(lab.routes)}
		lab.router, err = meshkernel.New(lab.table, runtime, lab.source)
		if err != nil {
			return errors.Join(err, lab.filter.Close())
		}
		return nil
	}); err != nil {
		t.Fatalf("start the filter and the reconciler: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	borderDone, routeDone := make(chan error, 1), make(chan error, 1)
	go func() { borderDone <- lab.filter.Run(ctx) }()
	// the first pass opens the socket the sourced filter is written through
	runner := netnstest.JoinThread(t, lab.ns.Path)
	go func() { routeDone <- runner.Do(func() error { return lab.router.Run(ctx) }) }()
	t.Cleanup(func() {
		cancel()
		if err := <-routeDone; err != nil {
			t.Errorf("the reconciler: %v", err)
		}
		if err := <-borderDone; err != nil {
			t.Errorf("the antispoof filter: %v", err)
		}
	})
	select {
	case <-lab.router.FirstPass():
	case <-time.After(orderWait):
		t.Fatal("the first route pass did not end")
	}
	if err := lab.router.FirstPassError(); err != nil {
		t.Fatalf("the first route pass: %v", err)
	}
	var chains []string
	if err := lab.ns.Do(func() error {
		conn, err := nftables.Dial()
		if err != nil {
			return err
		}
		defer conn.Close()
		chains, err = nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
		return err
	}); err != nil || !slices.Contains(chains, "sourced") {
		t.Fatalf("setup: the namespace holds the chains %v, err %v, want the sourced filter's among them", chains, err)
	}
	return lab
}

// awaitSourced waits until the reconciler's read of the kernel says whether
// the sourced table takes a packet from orderNeighbor to orderSourcedLAN into
// the tun
func (l *orderLab) awaitSourced(what string, taken bool) {
	l.t.Helper()
	host := orderSourcedLAN.Addr().Next()
	for deadline := time.Now().Add(orderWait); ; time.Sleep(orderPoll) {
		status, _ := l.router.SourcedStatus()
		if status.State == "active" && taken == slices.ContainsFunc(status.Answers, func(answer meshkernel.SourcedAnswer) bool {
			return answer.Kind == "tunnel" && answer.From.IsValid() && answer.From.Contains(orderNeighbor) && answer.To.Contains(host)
		}) {
			return
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("%s: want a tunnel answer from %s to %s %v in %+v", what, orderNeighbor, host, taken, status)
		}
	}
}

// entryDrops6 is the chain entry's IPv6 drops, read now
func (l *orderLab) entryDrops6() uint64 {
	l.t.Helper()
	var debug egress.BorderDebug
	if err := l.ns.Do(func() error {
		debug = l.filter.Debug()
		return nil
	}); err != nil {
		l.t.Fatal(err)
	}
	for _, chain := range debug.Chains {
		for _, rule := range chain.Rules {
			if rule.Spec == "drop ipv6 entering the mesh" {
				return rule.Packets
			}
		}
	}
	l.t.Fatalf("no drop ipv6 entering the mesh rule in the debug read %+v", debug)
	return 0
}

// sendTowardTun has source send one datagram to host from the uplink and
// waits until it comes out of the mesh tun or the chain entry drops it, one of
// which ends every packet a route takes to the tun. It reports which, and
// fails where neither comes
func (l *orderLab) sendTowardTun(source, host netip.Addr) (entered bool) {
	l.t.Helper()
	buf := make([]byte, 2048)
	drain(l.mesh, buf)
	before := l.entryDrops6()
	packet := benchUDP(source, host)
	if _, err := unix.Write(l.up, packet); err != nil {
		l.t.Fatal(err)
	}
	for deadline := time.Now().Add(orderWait); time.Now().Before(deadline); time.Sleep(orderPoll) {
		for {
			n, err := unix.Read(l.mesh, buf)
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if err != nil {
				l.t.Fatal(err)
			}
			// forwarding moves the hop limit alone
			if n == len(packet) && bytes.Equal(buf[8:n], packet[8:]) {
				return true
			}
		}
		if l.entryDrops6() > before {
			return false
		}
	}
	l.t.Fatalf("the datagram from %s to %s neither entered the tun nor met the chain entry within %v, so no route took it to the tun", source, host, orderWait)
	return false
}

// At an exit that writes cap.table.sourced over its none class, a LAN another
// node advertises for the uplink's site alone stands in the sourced table and
// not in the mesh's, and rule 5403 sends a packet from the uplink's network to
// that table. Such a LAN whose entry leaves the mesh's table and comes back,
// from another node, while the sourced table still holds its route, is not
// reached by a neighbor's datagram: the none set leaves the LAN's addresses out
// while the route is there, so the chain entry drops the datagram. The
// reconciler's writes wait, so the route stays as long as they do, and the
// filter's passes fail from the LAN's return on, so no pass takes the LAN out
// of the set again. Once the writes go on the route goes, and the next pass
// puts the addresses back.
func TestTUNEntryKeepsASourcedLANThatComesBackOutWhileItsRouteIsThere(t *testing.T) {
	lab := startSourcedOrderLab(t)
	host := orderSourcedLAN.Addr().Next()
	lab.routes.Set(orderSite, orderSourcedLAN, lab.peer)
	lab.awaitSourced("the LAN's route", true)
	if lab.sendTowardTun(orderNeighbor, host) {
		t.Fatal("setup: with the LAN learned and the filter's pass written, the neighbor's datagram entered the tun")
	}
	lab.source.held.Store(true)
	lab.routes.Remove(orderSite, orderSourcedLAN)
	if !lab.passNow("a pass after the removal") {
		t.Fatal("the pass after the removal left the filter not ready")
	}
	// a pass that skips its read fills first, so both fail
	lab.be.failRules.Store(orderFailing)
	lab.be.failFill.Store(orderFailing)
	lab.routes.Set(orderSite, orderSourcedLAN, &netstack.Peer{ID: "example/other"})
	if lab.sendTowardTun(orderNeighbor, host) {
		t.Errorf("the LAN back from another node, its route in the sourced table: the datagram from %s to %s entered the tun, want the chain entry to drop it", orderNeighbor, host)
	}
	lab.be.failRules.Store(0)
	lab.be.failFill.Store(0)
	lab.routes.Remove(orderSite, orderSourcedLAN)
	lab.source.held.Store(false)
	lab.awaitSourced("the route's removal", false)
	for deadline := time.Now().Add(orderWait); !lab.noneAdmits(host); time.Sleep(orderPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("once the route went no pass put %s back into the none set", host)
		}
	}
}
