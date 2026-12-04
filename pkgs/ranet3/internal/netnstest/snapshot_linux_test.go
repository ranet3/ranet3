// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSnapshotDiffSeesAnUnlistedLinkAddressAndRoute(t *testing.T) {
	before := networkState{"links": {"lo"}, "ipv4 addresses": {"loopback"}, "ipv4 routes": {"base route"}}
	after := networkState{"links": {"lo", "leak0"}, "ipv4 addresses": {"loopback", "added address"}, "ipv4 routes": {"base route", "added route"}}
	if got, want := changedState(before, after), []string{"ipv4 addresses", "ipv4 routes", "links"}; !slices.Equal(got, want) {
		t.Fatalf("changed network state %v, want %v", got, want)
	}
	if got, want := changedEntries(before, after), []string{"ipv4 addresses added added address", "ipv4 routes added added route", "links added leak0"}; !slices.Equal(got, want) {
		t.Fatalf("network state differences %v, want %v", got, want)
	}
}

func TestSnapshotKeepsIdentityAcrossDAD(t *testing.T) {
	link := make([]byte, unix.SizeofIfInfomsg)
	link[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(link[4:], 3)
	binary.NativeEndian.PutUint32(link[8:], unix.IFF_UP|unix.IFF_RUNNING)
	oldLink := snapshotEntry(unix.RTM_GETLINK, link, slices.Concat(Attr(unix.IFLA_IFNAME, CString("test0")), Attr(unix.IFLA_AF_SPEC, []byte{1})))
	binary.NativeEndian.PutUint32(link[8:], unix.IFF_UP|unix.IFF_LOWER_UP)
	newLink := snapshotEntry(unix.RTM_GETLINK, link, slices.Concat(Attr(unix.IFLA_IFNAME, CString("test0")), Attr(unix.IFLA_AF_SPEC, []byte{2})))
	if oldLink != newLink {
		t.Fatalf("link identity changed from %s to %s", oldLink, newLink)
	}
	renamed := snapshotEntry(unix.RTM_GETLINK, link, Attr(unix.IFLA_IFNAME, CString("leak0")))
	if renamed == newLink {
		t.Fatal("a link rename escaped the snapshot")
	}

	address := make([]byte, unix.SizeofIfAddrmsg)
	address[0], address[1], address[2] = unix.AF_INET6, 64, unix.IFA_F_PERMANENT|unix.IFA_F_TENTATIVE
	binary.NativeEndian.PutUint32(address[4:], 3)
	local := Attr(unix.IFA_LOCAL, netip.MustParseAddr("2001:db8::1").AsSlice())
	oldAddr := snapshotEntry(unix.RTM_GETADDR, address, slices.Concat(local, Attr(unix.IFA_FLAGS, U32(unix.IFA_F_PERMANENT|unix.IFA_F_TENTATIVE))))
	address[2] = unix.IFA_F_PERMANENT
	newAddr := snapshotEntry(unix.RTM_GETADDR, address, slices.Concat(local, Attr(unix.IFA_FLAGS, U32(unix.IFA_F_PERMANENT))))
	if oldAddr != newAddr {
		t.Fatalf("address identity changed from %s to %s", oldAddr, newAddr)
	}
	added := snapshotEntry(unix.RTM_GETADDR, address, Attr(unix.IFA_LOCAL, netip.MustParseAddr("2001:db8::2").AsSlice()))
	if added == newAddr {
		t.Fatal("another address escaped the snapshot")
	}

	route := []byte{unix.AF_INET6, 128, 0, 0, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL, 0, unix.RTN_LOCAL, 0, 0, 0, 0}
	linkLocal := netip.MustParseAddr("fe80::1")
	routeAttrs := slices.Concat(Attr(unix.RTA_DST, linkLocal.AsSlice()), Attr(unix.RTA_OIF, U32(3)))
	base := snapshotEntry(unix.RTM_GETROUTE, route, routeAttrs)
	if base == "" {
		t.Fatal("a link-local address route escaped the snapshot")
	}
	changed := snapshotEntry(unix.RTM_GETROUTE, route, slices.Concat(routeAttrs, Attr(unix.RTA_PRIORITY, U32(123))))
	if changed == base {
		t.Fatal("a route with changed attributes at an assigned destination escaped the snapshot")
	}
	if other := snapshotEntry(unix.RTM_GETROUTE, route, slices.Concat(Attr(unix.RTA_DST, linkLocal.AsSlice()), Attr(unix.RTA_OIF, U32(4)))); other == base {
		t.Fatal("a route on another link escaped the snapshot")
	}
	if other := snapshotEntry(unix.RTM_GETROUTE, route, Attr(unix.RTA_DST, netip.MustParseAddr("2001:db8::1").AsSlice())); other == base {
		t.Fatal("a non-link-local route escaped the snapshot")
	}
}

func TestSnapshotDetectsUnlistedLinkAndAddress(t *testing.T) {
	RunIsolated(t, func(t *testing.T) {
		before, err := networkSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		n, err := OpenNetlink()
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		body := slices.Concat(IfInfo(0, 0), Attr(unix.IFLA_IFNAME, CString("leak0")), Attr(unix.IFLA_LINKINFO, Attr(unix.IFLA_INFO_KIND, CString("dummy"))))
		if err := n.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil {
			t.Fatal(err)
		}
		linkState, err := networkSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(changedState(before, linkState), "links") {
			t.Fatal("an unlisted link escaped the network snapshot")
		}
		if err := DelLink("leak0"); err != nil {
			t.Fatal(err)
		}
		lo, err := net.InterfaceByName("lo")
		if err != nil {
			t.Fatal(err)
		}
		address := netip.MustParsePrefix("192.0.2.1/32")
		if err := n.AddAddress(lo.Index, address); err != nil {
			t.Fatal(err)
		}
		addressState, err := networkSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(changedState(before, addressState), "ipv4 addresses") {
			t.Fatal("an unlisted address escaped the network snapshot")
		}
		if err := n.DelAddress(lo.Index, address); err != nil {
			t.Fatal(err)
		}
		after, err := networkSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if changed := changedState(before, after); len(changed) != 0 {
			t.Fatalf("the probes changed %v", changed)
		}
	})
}
