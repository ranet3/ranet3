// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

const (
	// timerWait bounds waiting for the kernel to count the timers of a bridge down, which it does in hundredths of a second
	timerWait = 5 * time.Second
	timerPoll = 10 * time.Millisecond
	// lastAttribute is past every attribute of a bridge and of its port that a kernel has, among them those x/sys does not name yet
	lastAttribute = 128
)

// each link here has a kind and is a port of a link of another kind, since the kernel numbers the attributes of each kind on its own
func TestSnapshotLeavesOutNothingOfABridgeButItsTimers(t *testing.T) {
	data := func(attribute []byte) (link, port []byte) { return attribute, nil }
	port := func(attribute []byte) (link, port []byte) { return nil, attribute }
	querier := func(attribute []byte) (link, port []byte) {
		return Attr(unix.IFLA_BR_MCAST_QUERIER_STATE, attribute), nil
	}
	for _, c := range []struct {
		name, link, master string
		place              func(attribute []byte) (link, port []byte)
		timers             []uint16
	}{
		{"a bridge", "bridge", "vrf", data, []uint16{unix.IFLA_BR_HELLO_TIMER, unix.IFLA_BR_TCN_TIMER, unix.IFLA_BR_TOPOLOGY_CHANGE_TIMER, unix.IFLA_BR_GC_TIMER}},
		{"the querier a bridge heard", "bridge", "vrf", querier, []uint16{querierIPv4Timer, querierIPv6Timer}},
		{"a vrf's port that is a bridge", "bridge", "vrf", port, nil},
		{"a bridge's port", "vxlan", "bridge", port, []uint16{unix.IFLA_BRPORT_MESSAGE_AGE_TIMER, unix.IFLA_BRPORT_FORWARD_DELAY_TIMER, unix.IFLA_BRPORT_HOLD_TIMER}},
		{"a vxlan that is a bridge's port", "vxlan", "bridge", data, nil},
		{"a vxlan's attribute of the querier's number", "vxlan", "bridge", querier, nil},
	} {
		entry := func(attribute uint16, value uint32) string {
			// the value is an attribute too, as the querier's state holds
			link, port := c.place(Attr(attribute, Attr(1, U32(value))))
			info := slices.Concat(Attr(unix.IFLA_INFO_KIND, CString(c.link)), Attr(unix.IFLA_INFO_DATA, link),
				Attr(unix.IFLA_INFO_SLAVE_KIND, CString(c.master)), Attr(unix.IFLA_INFO_SLAVE_DATA, port))
			return snapshotEntry(unix.RTM_GETLINK, make([]byte, unix.SizeofIfInfomsg), Attr(unix.IFLA_LINKINFO, info))
		}
		for attribute := uint16(1); attribute <= lastAttribute; attribute++ {
			if out := entry(attribute, 1) == entry(attribute, 2); out != slices.Contains(c.timers, attribute) {
				t.Errorf("the snapshot leaves out attribute %d of %s: %t, want %t", attribute, c.name, out, !out)
			}
		}
	}
}

func TestSnapshotOfABridgeHoldsWhileItsTimersRun(t *testing.T) {
	// the kernel loads the bridge module as a bridge is made, which this test never asks of one that has not loaded it
	if _, err := os.Stat("/sys/module/bridge"); err != nil {
		t.Skip("the kernel has not loaded bridge")
	}
	RunIsolated(t, func(t *testing.T) {
		n, err := OpenNetlink()
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		add := func(name, kind string, data, master []byte) int {
			info := Attr(unix.IFLA_LINKINFO, slices.Concat(Attr(unix.IFLA_INFO_KIND, CString(kind)), data))
			if err := n.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(IfInfo(0, 0), Attr(unix.IFLA_IFNAME, CString(name)), info, master)); err != nil {
				t.Fatalf("add the %s %s: %v", kind, name, err)
			}
			if err := BringUp(name); err != nil {
				t.Fatal(err)
			}
			link, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatal(err)
			}
			return link.Index
		}
		// under the spanning tree protocol a port that comes up waits for its forward delay to run out
		bridge := add("bridge0", "bridge", Attr(unix.IFLA_INFO_DATA, Attr(unix.IFLA_BR_STP_STATE, U32(1))), nil)
		add("port0", "dummy", nil, Attr(unix.IFLA_MASTER, U32(uint32(bridge))))
		snapshot := func() networkState {
			t.Helper()
			state, err := networkSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			return state
		}

		before := snapshot()
		collection := linkData(t, "bridge0", unix.IFLA_INFO_DATA, unix.IFLA_BR_GC_TIMER)
		delay := linkData(t, "port0", unix.IFLA_INFO_SLAVE_DATA, unix.IFLA_BRPORT_FORWARD_DELAY_TIMER)
		for deadline := time.Now().Add(timerWait); linkData(t, "bridge0", unix.IFLA_INFO_DATA, unix.IFLA_BR_GC_TIMER) == collection ||
			linkData(t, "port0", unix.IFLA_INFO_SLAVE_DATA, unix.IFLA_BRPORT_FORWARD_DELAY_TIMER) == delay; time.Sleep(timerPoll) {
			if !time.Now().Before(deadline) {
				t.Fatalf("a timer of the bridge or of its port stood still for %s", timerWait)
			}
		}
		after := snapshot()
		if changed := changedState(before, after); len(changed) != 0 {
			t.Errorf("the timers of a bridge changed %v: %v", changed, changedEntries(before, after))
		}

		for _, change := range []struct {
			state string
			make  func() error
		}{
			{"ipv4 addresses", func() error { return n.AddAddress(bridge, netip.MustParsePrefix("192.0.2.1/24")) }},
			{"ipv4 routes", func() error {
				return n.RouteVia(bridge, netip.MustParsePrefix("198.51.100.0/24"), netip.MustParseAddr("192.0.2.2"))
			}},
			{"links", func() error {
				age := Attr(unix.IFLA_INFO_DATA, Attr(unix.IFLA_BR_AGEING_TIME, U32(100)))
				return n.Request(unix.RTM_NEWLINK, 0, slices.Concat(IfInfo(bridge, 0), Attr(unix.IFLA_LINKINFO, slices.Concat(Attr(unix.IFLA_INFO_KIND, CString("bridge")), age))))
			}},
		} {
			before := snapshot()
			if err := change.make(); err != nil {
				t.Fatalf("change the %s of the bridge: %v", change.state, err)
			}
			if changed := changedState(before, snapshot()); !slices.Contains(changed, change.state) {
				t.Errorf("a change of the %s of the bridge escaped the snapshot, which saw %v", change.state, changed)
			}
		}
	})
}

// linkData is the value of attribute in the nested data of the link name, as the kernel dumps it
func linkData(t *testing.T, name string, data, attribute uint16) string {
	t.Helper()
	rib, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		if message.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		var named bool
		for kind, value := range netlink.Attributes(message.Data[unix.SizeofIfInfomsg:]) {
			if kind == unix.IFLA_IFNAME {
				named = unix.ByteSliceToString(value) == name
			}
			if kind != unix.IFLA_LINKINFO || !named {
				continue
			}
			for kind, value := range netlink.Attributes(value) {
				if kind != data {
					continue
				}
				for kind, value := range netlink.Attributes(value) {
					if kind == attribute {
						return string(value)
					}
				}
			}
		}
	}
	t.Fatalf("the kernel dumps no attribute %d for %s", attribute, name)
	return ""
}
