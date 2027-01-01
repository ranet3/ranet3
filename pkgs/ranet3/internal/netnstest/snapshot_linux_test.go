// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

const (
	// timerWait bounds the wait for the timers of a bridge and of its port to run on
	timerWait = 5 * time.Second
	// timerPoll is one tick of those timers, which the kernel reports in hundredths of a second
	timerPoll = 10 * time.Millisecond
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

// the data of a bridge, of a port of one and of a link of another kind number their attributes alike
func TestSnapshotLeavesOutTheTimersOfABridgeAlone(t *testing.T) {
	for _, test := range []struct {
		name      string
		kind      string
		port      bool
		attribute uint16
		seen      bool
	}{
		{"hello timer", "bridge", false, unix.IFLA_BR_HELLO_TIMER, false},
		{"topology change notification timer", "bridge", false, unix.IFLA_BR_TCN_TIMER, false},
		{"topology change timer", "bridge", false, unix.IFLA_BR_TOPOLOGY_CHANGE_TIMER, false},
		{"garbage collection timer", "bridge", false, unix.IFLA_BR_GC_TIMER, false},
		{"ageing time", "bridge", false, unix.IFLA_BR_AGEING_TIME, true},
		{"multicast snooping numbered as the hold timer of a port", "bridge", false, unix.IFLA_BR_MCAST_SNOOPING, true},
		{"message age timer of a port", "bridge", true, unix.IFLA_BRPORT_MESSAGE_AGE_TIMER, false},
		{"forward delay timer of a port", "bridge", true, unix.IFLA_BRPORT_FORWARD_DELAY_TIMER, false},
		{"hold timer of a port", "bridge", true, unix.IFLA_BRPORT_HOLD_TIMER, false},
		{"cost of a port", "bridge", true, unix.IFLA_BRPORT_COST, true},
		{"designated cost of a port numbered as the hello timer", "bridge", true, unix.IFLA_BRPORT_DESIGNATED_COST, true},
		{"checksum of a vxlan numbered as the topology change timer", "vxlan", false, unix.IFLA_VXLAN_UDP_CSUM, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			kind, data := uint16(unix.IFLA_INFO_KIND), uint16(unix.IFLA_INFO_DATA)
			if test.port {
				kind, data = unix.IFLA_INFO_SLAVE_KIND, unix.IFLA_INFO_SLAVE_DATA
			}
			entry := func(values ...byte) string {
				info := slices.Concat(Attr(kind, CString(test.kind)), Attr(data, values))
				return snapshotEntry(unix.RTM_GETLINK, IfInfo(3, unix.IFF_UP), Attr(unix.IFLA_LINKINFO, info))
			}
			one, other := entry(Attr(test.attribute, U32(1))...), entry(Attr(test.attribute, U32(2))...)
			if (one != other) != test.seen {
				t.Errorf("a change seen %v, want %v, from %s to %s", one != other, test.seen, one, other)
			}
			if one == entry() {
				t.Errorf("a link that reports the value and one that does not read alike as %s", one)
			}
		})
	}
}

// the state of a bridge's multicast querier numbers its attributes on its own, by address, port and timer for each family
func TestSnapshotLeavesOutTheTimersOfABridgesQuerierAlone(t *testing.T) {
	const last = 8
	timers := []uint16{3, 7}
	entry := func(kind string, data []byte) string {
		info := slices.Concat(Attr(unix.IFLA_INFO_KIND, CString(kind)), Attr(unix.IFLA_INFO_DATA, data))
		return snapshotEntry(unix.RTM_GETLINK, IfInfo(3, unix.IFF_UP), Attr(unix.IFLA_LINKINFO, info))
	}
	querier := func(attribute uint16, value uint64) []byte {
		state := Attr(attribute, binary.NativeEndian.AppendUint64(nil, value))
		return Attr(unix.IFLA_BR_MCAST_QUERIER_STATE|unix.NLA_F_NESTED, state)
	}
	for attribute := uint16(1); attribute <= last; attribute++ {
		one, other := entry("bridge", querier(attribute, 1)), entry("bridge", querier(attribute, 2))
		if seen := one != other; seen == slices.Contains(timers, attribute) {
			t.Errorf("a change of attribute %d of the querier seen %v, want %v, from %s to %s", attribute, seen, !seen, one, other)
		}
		if one == entry("bridge", nil) {
			t.Errorf("a bridge that reports attribute %d of the querier and one that does not read alike as %s", attribute, one)
		}
		if entry("vxlan", querier(attribute, 1)) == entry("vxlan", querier(attribute, 2)) {
			t.Errorf("a change of attribute %d nested alike in a vxlan escaped the snapshot", attribute)
		}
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

// a bridge that is up counts down to its next garbage collection, and a port of it that came up to the end of its
// forward delay
func TestSnapshotHoldsWhileTheTimersOfABridgeRun(t *testing.T) {
	RunIsolated(t, func(t *testing.T) {
		n, err := OpenNetlink()
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		add := func(name, kind string, attributes ...byte) int {
			t.Helper()
			body := slices.Concat(IfInfo(0, unix.IFF_UP), Attr(unix.IFLA_IFNAME, CString(name)), attributes, Attr(unix.IFLA_LINKINFO, Attr(unix.IFLA_INFO_KIND, CString(kind))))
			if err := n.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil {
				t.Fatalf("add %s: %v", name, err)
			}
			link, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatal(err)
			}
			return link.Index
		}
		bridge := add("bridge0", "bridge")
		port := add("port0", "dummy", Attr(unix.IFLA_MASTER, U32(uint32(bridge)))...)
		links := func() networkState {
			t.Helper()
			state, err := networkSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			return networkState{"links": state["links"]}
		}

		before, first := links(), linkInfo(t)
		for deadline := time.Now().Add(timerWait); ; time.Sleep(timerPoll) {
			now := linkInfo(t)
			if now["bridge0"] != first["bridge0"] && now["port0"] != first["port0"] {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the timers of the bridge and of its port stood still for %s", timerWait)
			}
		}
		after := links()
		if changes := changedEntries(before, after); len(changes) != 0 {
			t.Fatalf("the timers of the bridge and of its port read as a change: %v", changes)
		}

		for _, change := range []struct {
			name  string
			index int
			info  []byte
		}{
			{"ageing time of the bridge", bridge, slices.Concat(Attr(unix.IFLA_INFO_KIND, CString("bridge")), Attr(unix.IFLA_INFO_DATA, Attr(unix.IFLA_BR_AGEING_TIME, U32(20000))))},
			{"cost of its port", port, slices.Concat(Attr(unix.IFLA_INFO_SLAVE_KIND, CString("bridge")), Attr(unix.IFLA_INFO_SLAVE_DATA, Attr(unix.IFLA_BRPORT_COST, U32(50))))},
		} {
			if err := n.Request(unix.RTM_NEWLINK, 0, slices.Concat(IfInfo(change.index, 0), Attr(unix.IFLA_LINKINFO, change.info))); err != nil {
				t.Fatalf("set the %s: %v", change.name, err)
			}
			set := links()
			if len(changedState(after, set)) == 0 {
				t.Errorf("a new %s escaped the snapshot", change.name)
			}
			after = set
		}

		add("bridge1", "bridge")
		with := links()
		if entries := changedEntries(after, with); len(entries) != 1 || !strings.HasPrefix(entries[0], "links added ") {
			t.Errorf("a bridge that came reads as %v, want one link added", entries)
		}
		if err := DelLink("bridge1"); err != nil {
			t.Fatal(err)
		}
		if entries := changedEntries(with, links()); len(entries) != 1 || !strings.HasPrefix(entries[0], "links removed ") {
			t.Errorf("a bridge that went away reads as %v, want one link removed", entries)
		}
	})
}

// linkInfo reads the IFLA_LINKINFO of each link by its name, as the kernel reports it
func linkInfo(t *testing.T) map[string]string {
	t.Helper()
	rib, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		t.Fatal(err)
	}
	infos := make(map[string]string)
	for _, message := range messages {
		if message.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		var name, info string
		for kind, value := range netlink.Attributes(message.Data[unix.SizeofIfInfomsg:]) {
			switch kind {
			case unix.IFLA_IFNAME:
				name = unix.ByteSliceToString(value)
			case unix.IFLA_LINKINFO:
				info = string(value)
			}
		}
		infos[name] = info
	}
	return infos
}
