// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// an address goes on with EXCL and never REPLACE, and the kernel's EEXIST reaches the reconciler: a replace takes over an entry
// already at the address, another writer's among them, which the reconciler would then own and remove
func TestLinuxAssignsAnAddressOnlyWhereNoneIsHeld(t *testing.T) {
	plat, conn := writePlatform(t)
	address := prefix("198.51.100.7/32")
	if err := plat.AddAddr(address); err != nil {
		t.Fatalf("assign %s: %v", address, err)
	}
	if sent := conn.sent[0]; sent.kind != unix.RTM_NEWADDR || sent.flags&unix.NLM_F_EXCL == 0 || sent.flags&unix.NLM_F_REPLACE != 0 {
		t.Errorf("wrote message type %d with flags %#x, want RTM_NEWADDR with EXCL and without REPLACE", sent.kind, sent.flags)
	}
	conn.err = unix.EEXIST
	if err := plat.AddAddr(address); !errors.Is(err, unix.EEXIST) {
		t.Errorf("the assignment of an address the kernel holds answered %v, want %v", err, unix.EEXIST)
	}
}

// stampedAddress is the RTM_NEWADDR the kernel reports for address on the tun of index, an entry created at stamp
func stampedAddress(index uint32, address netip.Prefix, stamp uint32) netlink.Message {
	cache := make([]byte, 16)
	binary.NativeEndian.PutUint32(cache[8:], stamp)
	return netlink.Message{Kind: unix.RTM_NEWADDR, Data: netlink.PutAttr(hostAddrMessage(index, address), unix.IFA_CACHEINFO, cache)}
}

// fakeWatch is an address notification subscription that hands the platform what its test queues
type fakeWatch struct {
	queued []netlink.Message
	err    error
}

func (w *fakeWatch) read() ([]netlink.Message, error) {
	queued, err := w.queued, w.err
	w.queued, w.err = nil, nil
	return queued, err
}

func (w *fakeWatch) Close() error { return nil }

// watchedPlatform is a write platform whose subscription to the address notifications is watch
func watchedPlatform(t *testing.T, watch *fakeWatch) (*netlinkPlatform, *fakeNetlink) {
	t.Helper()
	plat, conn := writePlatform(t)
	plat.openWatch = func() (addrWatch, error) { return watch, nil }
	return plat, conn
}

// fromWriter is message as another writer's request has the kernel send it, under that writer's port
func fromWriter(message netlink.Message) netlink.Message {
	message.Pid = 99
	return message
}

// the platform claims the IPv4 entry its own request made by the creation stamp the kernel echoes to that request, and a read right
// before the delete that shows another stamp at the prefix is another writer's entry, deleted and made again since, which it does
// not hold
func TestLinuxHoldsOnlyTheEntryItsRequestMade(t *testing.T) {
	address := prefix("198.51.100.7/32")
	plat, conn := writePlatform(t)
	conn.replies = []netlink.Message{stampedAddress(plat.index, address, 100)}
	if err := plat.AddAddr(address); err != nil {
		t.Fatalf("assign %s: %v", address, err)
	}
	if conn.sent[0].flags&unix.NLM_F_ECHO == 0 {
		t.Errorf("the assignment of %s asks for no echo of its creation", address)
	}
	if !plat.claimed(address) {
		t.Fatalf("the platform does not claim the %s its request made", address)
	}
	if ours, err := plat.intact(address); err != nil || !ours {
		t.Errorf("the entry at %s as made reads as intact %t: %v", address, ours, err)
	}
	conn.replies = []netlink.Message{stampedAddress(plat.index, address, 200)}
	if ours, err := plat.intact(address); err != nil || ours {
		t.Errorf("another writer's entry at %s, made later, reads as intact %t: %v", address, ours, err)
	}
	if plat.claimed(address) {
		t.Errorf("the platform still claims %s after reading another writer's entry there", address)
	}
	// a reply naming another prefix proves nothing about this one
	plat, conn = writePlatform(t)
	conn.replies = []netlink.Message{stampedAddress(plat.index, prefix("198.51.100.8/32"), 100)}
	if err := plat.AddAddr(address); err != nil || plat.claimed(address) {
		t.Errorf("the assignment of %s with no reply naming it claims it %t: %v", address, plat.claimed(address), err)
	}
}

// the subscription joined before the add sees every notification naming the prefix after the entry's creation, so another writer's
// delete and add of it within the creation stamp's hundredth of a second, which reads back alike, keeps the platform from holding the
// IPv4 entry, as do another writer's change to it and a notification the kernel dropped, and a notification naming the prefix before
// the claim keeps it from claiming
func TestLinuxHoldsNoEntryItsWitnessSawChange(t *testing.T) {
	address := prefix("198.51.100.7/32")
	created := stampedAddress(7, address, 100)
	deleted := created
	deleted.Kind = unix.RTM_DELADDR
	for _, test := range []struct {
		name            string
		before, after   []netlink.Message
		dropped         error
		claimed, intact bool
	}{
		{"quiet", []netlink.Message{created}, nil, nil, true, true},
		{"made again within the hundredth", []netlink.Message{created}, []netlink.Message{fromWriter(deleted), fromWriter(created)}, nil, true, false},
		{"changed by another writer", []netlink.Message{created}, []netlink.Message{fromWriter(created)}, nil, true, false},
		{"dropped", []netlink.Message{created}, nil, unix.ENOBUFS, true, false},
		{"named before the claim", []netlink.Message{created, fromWriter(deleted)}, nil, nil, false, false},
	} {
		watch := &fakeWatch{queued: test.before}
		plat, conn := watchedPlatform(t, watch)
		conn.replies = []netlink.Message{created}
		if err := plat.AddAddr(address); err != nil {
			t.Fatalf("%s: assign %s: %v", test.name, address, err)
		}
		if plat.claimed(address) != test.claimed {
			t.Errorf("%s: the platform claims %s %t, want %t", test.name, address, plat.claimed(address), test.claimed)
		}
		if !test.claimed {
			continue
		}
		watch.queued, watch.err = test.after, test.dropped
		if ours, err := plat.intact(address); err != nil || ours != test.intact {
			t.Errorf("%s: the entry at %s reads as intact %t, want %t: %v", test.name, address, ours, test.intact, err)
		}
	}
}

// a failed read of the subscription right after the add is reported, and nothing is claimed
func TestLinuxReportsAFailedWitnessReadAtItsClaim(t *testing.T) {
	address := prefix("198.51.100.7/32")
	plat, conn := watchedPlatform(t, &fakeWatch{err: unix.ENOBUFS})
	conn.replies = []netlink.Message{stampedAddress(plat.index, address, 100)}
	if err := plat.AddAddr(address); !errors.Is(err, unix.ENOBUFS) {
		t.Errorf("the assignment whose subscription failed to read answered %v, want %v", err, unix.ENOBUFS)
	}
	if plat.claimed(address) {
		t.Errorf("the platform claims %s with no read of its subscription", address)
	}
}

// notifications read one datagram after another through the same buffer each keep their own data
func TestNotificationsKeepTheirOwnDataAcrossReads(t *testing.T) {
	sent := []netlink.Message{stampedAddress(7, prefix("198.51.100.7/32"), 100), stampedAddress(7, prefix("2001:db8:7::7/128"), 100)}
	var datagrams [][]byte
	for i, message := range sent {
		datagrams = append(datagrams, netlink.AppendMessage(nil, message.Kind, 0, uint32(i+1), 0, message.Data))
	}
	read, err := readAddrNotifications(func(buf []byte) (int, error) {
		if len(datagrams) == 0 {
			return 0, unix.EAGAIN
		}
		n := copy(buf, datagrams[0])
		datagrams = datagrams[1:]
		return n, nil
	})
	if err != nil || len(read) != len(sent) {
		t.Fatalf("read %d notifications of %d: %v", len(read), len(sent), err)
	}
	plat, _ := writePlatform(t)
	for i, message := range read {
		got, _ := plat.decodeAddr(message)
		want, _ := plat.decodeAddr(sent[i])
		if got != want {
			t.Errorf("notification %d reads as %v after the next read, want %v", i, got, want)
		}
	}
}

// the kernel echoes no IPv6 creation, so the platform holds an IPv6 entry while no notification since its subscription, joined
// before the add, deletes the prefix: the entry's own notifications, the end of its DAD among them, leave it held, another writer's
// delete and add of the prefix does not, and a delete before the claim keeps it from claiming
func TestLinuxHoldsAnIPv6EntryWhileNoDeleteNamesIt(t *testing.T) {
	address := prefix("2001:db8:7::7/128")
	created := stampedAddress(7, address, 100)
	deleted := created
	deleted.Kind = unix.RTM_DELADDR
	for _, test := range []struct {
		name            string
		before, after   []netlink.Message
		claimed, intact bool
	}{
		{"its own notifications", []netlink.Message{created}, []netlink.Message{created}, true, true},
		{"made again", []netlink.Message{created}, []netlink.Message{fromWriter(deleted), fromWriter(created)}, true, false},
		{"deleted before the claim", []netlink.Message{created, fromWriter(deleted)}, nil, false, false},
	} {
		watch := &fakeWatch{queued: test.before}
		plat, _ := watchedPlatform(t, watch)
		if err := plat.AddAddr(address); err != nil {
			t.Fatalf("%s: assign %s: %v", test.name, address, err)
		}
		if plat.claimed(address) != test.claimed {
			t.Errorf("%s: the platform claims %s %t, want %t", test.name, address, plat.claimed(address), test.claimed)
		}
		if !test.claimed {
			continue
		}
		watch.queued = test.after
		if ours, err := plat.intact(address); err != nil || ours != test.intact {
			t.Errorf("%s: the entry at %s reads as intact %t, want %t: %v", test.name, address, ours, test.intact, err)
		}
	}
}

// the kernel echoes an IPv4 creation to a requester that asks with NLM_F_ECHO and an IPv6 one to nobody, so only an IPv4 entry has
// evidence of the request that made it
func TestNetlinkEchoesNoIPv6AddressCreation(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranetecho0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatalf("look up %s: %v", device, err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	add := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK | unix.NLM_F_ECHO)
	for _, address := range []netip.Prefix{prefix("198.51.100.10/32"), prefix("2001:db8:10::10/128")} {
		replies, err := conn.execute(unix.RTM_NEWADDR, add, hostAddrMessage(tun.index, address))
		if err != nil {
			t.Fatalf("assign %s: %v", address, err)
		}
		echoed := slices.ContainsFunc(replies, func(reply netlink.Message) bool { return reply.Kind == unix.RTM_NEWADDR })
		if echoed != address.Addr().Is4() {
			t.Errorf("the creation of %s was echoed %t, want %t", address, echoed, address.Addr().Is4())
		}
	}
}

// another writer deletes the reconciler's address and adds the same prefix back right after the claim, within its creation stamp's
// hundredth of a second, and the withdrawal leaves the new entry, whose delete and creation the subscription saw, of either family
func TestNetlinkWithdrawalLeavesAnAddressRecreatedSinceItsClaim(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranetanew0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatalf("look up %s: %v", device, err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	held := []netip.Prefix{prefix("198.51.100.9/32"), prefix("2001:db8:9::9/128")}
	tbl, rt := platformFor(device)
	tbl.Addresses = prefixes(held...)
	tbl = tbl.Normalized()
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	r := newReconciler(tbl, rt, tbl.Assigned(nil), netstack.NewRouteTable(), opened)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("assign: %v", err)
	}
	for _, address := range held {
		if !r.owned[address] {
			t.Fatalf("the reconciler does not own the %s it assigned", address)
		}
	}
	add := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
	for _, address := range held {
		if _, err := conn.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, hostAddrMessage(tun.index, address)); err != nil {
			t.Fatalf("delete %s as another writer: %v", address, err)
		}
		if _, err := conn.execute(unix.RTM_NEWADDR, add, hostAddrMessage(tun.index, address)); err != nil {
			t.Fatalf("assign %s again as another writer: %v", address, err)
		}
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	listed, err := opened.Addrs()
	if err != nil {
		t.Fatalf("list addresses: %v", err)
	}
	for _, address := range held {
		if !slices.Contains(listed, address) {
			t.Errorf("the withdrawal removed another writer's %s, leaving %v", address, listed)
		}
	}
}

// the kernel refuses the reconciler's assignment of an address another writer holds, IPv4's at the same length and IPv6's at any,
// and the other writer's entries read back as they were written
func TestNetlinkRefusesAnAddressAnotherWriterHolds(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranetheld0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatalf("look up %s: %v", device, err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	plat := &netlinkPlatform{index: tun.index, conn: conn}
	add := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
	held := []struct{ foreign, ours netip.Prefix }{
		{prefix("198.51.100.7/32"), prefix("198.51.100.7/32")},
		{prefix("2001:db8:7::7/128"), prefix("2001:db8:7::7/128")},
		{prefix("2001:db8:7::8/64"), prefix("2001:db8:7::8/128")},
	}
	for _, address := range held {
		if _, err := conn.execute(unix.RTM_NEWADDR, add, hostAddrMessage(tun.index, address.foreign)); err != nil {
			t.Fatalf("assign %s as another writer: %v", address.foreign, err)
		}
		if err := plat.AddAddr(address.ours); !errors.Is(err, unix.EEXIST) {
			t.Errorf("the assignment of %s over another writer's %s answered %v, want %v", address.ours, address.foreign, err, unix.EEXIST)
		}
	}
	listed, err := plat.Addrs()
	if err != nil {
		t.Fatalf("list addresses: %v", err)
	}
	for _, address := range held {
		if !slices.Contains(listed, address.foreign) {
			t.Errorf("another writer's %s is gone from %v", address.foreign, listed)
		}
	}
}
