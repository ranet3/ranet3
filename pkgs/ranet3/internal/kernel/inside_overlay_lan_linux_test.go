// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestNetlinkOwnOverlayLANMainRouteWithdrawal(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const meshDevice, lanDevice = "ranetsite0", "lansite0"
	createTUN(t, meshDevice)
	createTUN(t, lanDevice)
	meshLink, err := conn.link(0, meshDevice)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, meshLink.index, unix.IFF_UP)
	lanLink, err := conn.link(0, lanDevice)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, lanLink.index, unix.IFF_UP)
	lanAddress := prefix("192.0.2.130/25")
	if _, err := conn.execute(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, hostAddrMessage(lanLink.index, lanAddress)); err != nil {
		t.Fatal(err)
	}
	overlay, lan := prefix("192.0.2.0/24"), lanAddress.Masked()
	mesh := netstack.NewRouteTable()
	mesh.Set(netip.Prefix{}, overlay, &netstack.Peer{ID: "example/peer"})
	mesh.Set(netip.Prefix{}, lan, netstack.Local)
	r, err := New(Table{Addresses: prefixes(prefix("198.51.100.1/32"))}, Runtime{
		Interface: meshDevice,
		Overlay:   prefixes(overlay),
		Network: func() NetworkState {
			return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: lanDevice, Prefixes: []netip.Prefix{lanAddress}}}}}
		},
	}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.plat.Close() })
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	destination := netip.MustParseAddr("192.0.2.140")
	got, err := RouteGet(netip.Addr{}, destination, "")
	if err != nil || got.Table != uint32(schema.TableMain) || got.Prefix != lan || !slices.Equal(got.NextHops, []NextHop{{Device: lanDevice}}) {
		t.Fatalf("the LAN lookup used %+v (err %v), want the connected main route", got, err)
	}
	removed := hostRouteMessage(unix.RT_TABLE_MAIN, lanLink.index, lan, netip.Addr{})
	removed[5] = unix.RTPROT_KERNEL
	if _, err := conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, removed); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if _, err := RouteGet(netip.Addr{}, destination, ""); !errors.Is(err, syscall.EHOSTUNREACH) {
		t.Errorf("the LAN lookup after main withdrawal returned %v, want unreachable", err)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}
