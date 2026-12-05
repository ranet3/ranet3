// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// racedPlatform is the darwin platform with another writer's assignment of foreign landing between the reconciler's listing and its
// assignment, ahead of the platform's own listing before the ioctl
type racedPlatform struct {
	*routePlatform
	t       *testing.T
	foreign netip.Prefix
}

func (p *racedPlatform) AddAddr(prefix netip.Prefix) error {
	assignAsAnotherWriter(p.t, p.rt.Interface, p.foreign)
	return p.routePlatform.AddAddr(prefix)
}

// racedHost is the running kernel with another writer's assignment of foreign landing once armed, inside the window the platform's
// listing leaves before its ioctl: right after that listing returns, or with atIoctl right before the ioctl itself
type racedHost struct {
	runningKernel
	t       *testing.T
	foreign netip.Prefix
	atIoctl bool
	armed   bool
}

func (h *racedHost) Addresses(index int) ([]netip.Prefix, error) {
	held, err := h.runningKernel.Addresses(index)
	if h.armed && !h.atIoctl {
		h.armed = false
		device, nameErr := h.InterfaceName(index)
		if nameErr != nil {
			h.t.Fatal(nameErr)
		}
		assignAsAnotherWriter(h.t, device, h.foreign)
	}
	return held, err
}

func (h *racedHost) Assign(add bool, device string, prefix netip.Prefix) error {
	if add && h.armed && h.atIoctl {
		h.armed = false
		assignAsAnotherWriter(h.t, device, h.foreign)
	}
	return h.runningKernel.Assign(add, device, prefix)
}

// armedPlatform arms its host as the reconciler's assignment reaches the platform, after the reconciler's own listing
type armedPlatform struct {
	*routePlatform
	host *racedHost
}

func (p *armedPlatform) AddAddr(prefix netip.Prefix) error {
	p.host.armed = true
	return p.routePlatform.AddAddr(prefix)
}

// assignAsAnotherWriter puts prefix on device by the ioctl of its family, as ifconfig would
func assignAsAnotherWriter(t *testing.T, device string, prefix netip.Prefix) {
	t.Helper()
	family, number, build := unix.AF_INET, uintptr(unix.SIOCAIFADDR), aliasRequest4
	if prefix.Addr().Is6() {
		family, number, build = unix.AF_INET6, siocAIfAddrIn6, aliasRequest6
	}
	request, err := build(device, prefix)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := controlSocket(family)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := ioctlRequest(fd, number, request); err != nil {
		t.Fatalf("assign %s to %s as another writer: %v", prefix, device, err)
	}
}

// addressReconciler is a reconciler that assigns address on a test utun of its own, through host where one is given, which its
// runtime presents as the process's own where owns is set and as a device another writer may configure otherwise
func addressReconciler(t *testing.T, address netip.Prefix, host Host, owns bool) (*Reconciler, platform) {
	t.Helper()
	device := createUTUN(t)
	setInterfaceUp(t, device)
	tbl := (Table{ID: DefaultTable, Proto: DefaultProtocol, Addresses: prefixes(address)}).Normalized()
	rt := Runtime{Interface: device, OwnsDevice: owns, Host: host}
	plat, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the darwin platform on %s: %v", device, err)
	}
	t.Cleanup(func() { _ = plat.Close() })
	return newReconciler(tbl, rt, tbl.Assigned(nil), netstack.NewRouteTable(), plat), plat
}

// utunHolding is the prefix plat's utun holds address under, invalid where it holds none
func utunHolding(t *testing.T, plat platform, address netip.Addr) netip.Prefix {
	t.Helper()
	held, err := plat.Addrs()
	if err != nil {
		t.Fatalf("list the utun's addresses: %v", err)
	}
	for _, prefix := range held {
		if prefix.Addr() == address {
			return prefix
		}
	}
	return netip.Prefix{}
}

// the reconciler owns an address it assigned new on a utun, and its withdrawal takes it off again
func TestDarwinAssignmentOfANewAddressIsClaimedAndRemoved(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.77/32")
	r, plat := addressReconciler(t, ours, nil, true)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("assign %s: %v", ours, err)
	}
	if !r.owned[ours] {
		t.Fatalf("the reconciler does not own the %s it assigned", ours)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held.IsValid() {
		t.Fatalf("the withdrawal left %s on the utun", held)
	}
}

// another writer assigns the address at another length between the reconciler's listing and its assignment, before the platform's
// own listing ahead of the ioctl: the platform refuses the assignment even on a utun of the process's own, the reconciler owns
// nothing, and the other writer's entry keeps its length through the withdrawal, of either family
func TestDarwinAssignmentOfAnAddressAnotherWriterTookIsRefused(t *testing.T) {
	requireNetTest(t)
	for _, family := range []struct {
		name          string
		ours, foreign netip.Prefix
	}{
		{"ipv4", prefix("198.19.255.79/32"), prefix("198.19.255.79/24")},
		{"ipv6", prefix("2001:db8:fe::79/128"), prefix("2001:db8:fe::79/64")},
	} {
		t.Run(family.name, func(t *testing.T) {
			r, plat := addressReconciler(t, family.ours, nil, true)
			r.use(&racedPlatform{routePlatform: plat.(*routePlatform), t: t, foreign: family.foreign})
			if _, _, err := r.applyAddresses(); !errors.Is(err, errAddressHeld) {
				t.Errorf("the assignment over another writer's %s answered %v, want %v", family.foreign, err, errAddressHeld)
			}
			if r.owned[family.ours] {
				t.Errorf("the reconciler owns %s, which another writer holds as %s", family.ours, family.foreign)
			}
			if err := r.withdraw(nil); err != nil {
				t.Fatalf("withdraw: %v", err)
			}
			if held := utunHolding(t, plat, family.ours.Addr()); held != family.foreign {
				t.Fatalf("the utun holds %v after the withdrawal, want another writer's %s as written", held, family.foreign)
			}
		})
	}
}

// another writer assigns the address right after the platform's listing ahead of its ioctl returns, inside the window that listing
// leaves. For IPv4 the read of the kernel's events right before the ioctl finds that writer's KEV_INET_NEW_ADDR and refuses with no
// ioctl, so its entry keeps its length. IPv6 lists the device last, right before its ioctl, and posts no such event, so the ioctl
// rewrites the entry unseen. On a device the process does not own the reconciler owns nothing it cannot prove it made and the
// withdrawal leaves that writer's entry, and on a utun of the process's own, whose addresses are its own, it owns the address and the
// withdrawal takes it off
func TestDarwinAssignmentRacedAfterItsListingLeavesTheOtherWritersEntry(t *testing.T) {
	requireNetTest(t)
	for _, arm := range []struct {
		name          string
		ours, foreign netip.Prefix
		owns          bool
		refused       error
	}{
		{"ipv4", prefix("198.19.255.82/32"), prefix("198.19.255.82/24"), false, errAddressHeld},
		{"ipv6 on a shared device", prefix("2001:db8:fe::82/128"), prefix("2001:db8:fe::82/128"), false, nil},
		{"ipv6 on its own utun", prefix("2001:db8:fe::82/128"), prefix("2001:db8:fe::82/128"), true, nil},
	} {
		t.Run(arm.name, func(t *testing.T) {
			host := &racedHost{t: t, foreign: arm.foreign}
			r, plat := addressReconciler(t, arm.ours, host, arm.owns)
			r.use(&armedPlatform{routePlatform: plat.(*routePlatform), host: host})
			if _, _, err := r.applyAddresses(); !errors.Is(err, arm.refused) {
				t.Errorf("the assignment raced by another writer's %s answered %v, want %v", arm.foreign, err, arm.refused)
			}
			if r.owned[arm.ours] != arm.owns {
				t.Errorf("the reconciler owns %s %t, want %t", arm.ours, r.owned[arm.ours], arm.owns)
			}
			if err := r.withdraw(nil); err != nil {
				t.Fatalf("withdraw: %v", err)
			}
			held := utunHolding(t, plat, arm.ours.Addr())
			if arm.owns && held.IsValid() {
				t.Fatalf("the withdrawal left %s on the process's own utun", held)
			}
			if !arm.owns && held != arm.foreign {
				t.Fatalf("the utun holds %v after the withdrawal, want another writer's %s", held, arm.foreign)
			}
		})
	}
}

// another writer assigns the address at another length right before the ioctl, after the platform's last read of the kernel's events,
// the window darwin leaves with no exclusive assignment: SIOCAIFADDR rewrites that entry to the reconciler's length and answers as
// for a new one, its KEV_INET_CHANGED_ADDR beside that writer's KEV_INET_NEW_ADDR keeps the reconciler from owning the entry, and the
// withdrawal leaves it as the kernel rewrote it
func TestDarwinAssignmentOverAnotherWritersAddressIsNotClaimed(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.78/32")
	foreign := netip.PrefixFrom(ours.Addr(), 24)
	host := &racedHost{t: t, foreign: foreign, atIoctl: true}
	r, plat := addressReconciler(t, ours, host, false)
	r.use(&armedPlatform{routePlatform: plat.(*routePlatform), host: host})
	if _, _, err := r.applyAddresses(); err != nil {
		t.Errorf("the assignment over another writer's %s: %v", foreign, err)
	}
	if r.owned[ours] {
		t.Errorf("the reconciler owns %s, which it rewrote from another writer's %s", ours, foreign)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held != ours {
		t.Fatalf("the utun holds %v after the withdrawal, want another writer's entry as the kernel rewrote it, %s", held, ours)
	}
}

// another writer deletes the reconciler's address and assigns the same prefix again between two of its listings, which then read
// alike: the custody socket kept since the claim holds that writer's KEV_INET_ADDR_DELETED and KEV_INET_NEW_ADDR, so the withdrawal
// leaves the new entry
func TestDarwinWithdrawalLeavesAnAddressRecreatedSinceItsClaim(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.81/32")
	r, plat := addressReconciler(t, ours, nil, true)
	if _, _, err := r.applyAddresses(); err != nil || !r.owned[ours] {
		t.Fatalf("the first pass assigned %s and owns it %t: %v", ours, r.owned[ours], err)
	}
	device := plat.(*routePlatform).rt.Interface
	if err := (runningKernel{}).Assign(false, device, ours); err != nil {
		t.Fatalf("delete %s as another writer: %v", ours, err)
	}
	assignAsAnotherWriter(t, device, ours)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("the pass after: %v", err)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held != ours {
		t.Fatalf("the utun holds %v after the withdrawal, want another writer's %s", held, ours)
	}
}

// the reconciler owns an IPv6 address it assigned new on a utun, which SIOCAIFADDR_IN6 posts no event for, keeps it through the
// KEV_INET6_NEW_USER_ADDR its DAD posts as it ends, and its withdrawal takes it off again
func TestDarwinIPv6AssignmentIsClaimedAndRemovedAfterItsDAD(t *testing.T) {
	requireNetTest(t)
	ours := prefix("2001:db8:77::77/128")
	r, plat := addressReconciler(t, ours, nil, true)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("assign %s: %v", ours, err)
	}
	if !r.owned[ours] {
		t.Fatalf("the reconciler does not own the %s it assigned", ours)
	}
	waitHoleDAD(t, plat.(*routePlatform).rt.Interface)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("the pass after DAD: %v", err)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held.IsValid() {
		t.Fatalf("the withdrawal left %s on the utun", held)
	}
}

// on a device the process does not own nothing proves an IPv6 entry it assigned new, so the reconciler owns none, warns of the
// address by name, and the withdrawal leaves it
func TestDarwinIPv6AssignmentOnASharedDeviceIsLeftWithAWarning(t *testing.T) {
	requireNetTest(t)
	logs := captureKernelLogs(t)
	ours := prefix("2001:db8:77::77/128")
	r, plat := addressReconciler(t, ours, nil, false)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("assign %s: %v", ours, err)
	}
	if r.owned[ours] {
		t.Fatalf("the reconciler owns %s on a device it does not own", ours)
	}
	warned := logRecord(t, logs, "kernel assigned an address it cannot prove it created, so it never removes it")
	if warned == nil || warned["address"] != ours.String() {
		t.Errorf("the warning for %s is %v", ours, warned)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held != ours {
		t.Fatalf("the utun holds %v after the withdrawal, want %s left in place", held, ours)
	}
}

// another writer deletes the reconciler's IPv6 address and assigns it again between two of its listings, which then read alike: the
// custody socket kept since the claim holds that writer's KEV_INET6_ADDR_DELETED, so the withdrawal leaves the new entry
func TestDarwinWithdrawalLeavesAnIPv6AddressRecreatedSinceItsClaim(t *testing.T) {
	requireNetTest(t)
	ours := prefix("2001:db8:77::77/128")
	r, plat := addressReconciler(t, ours, nil, true)
	if _, _, err := r.applyAddresses(); err != nil || !r.owned[ours] {
		t.Fatalf("the first pass assigned %s and owns it %t: %v", ours, r.owned[ours], err)
	}
	device := plat.(*routePlatform).rt.Interface
	if err := (runningKernel{}).Assign(false, device, ours); err != nil {
		t.Fatalf("delete %s as another writer: %v", ours, err)
	}
	assignAsAnotherWriter(t, device, ours)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Fatalf("the pass after: %v", err)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held != ours {
		t.Fatalf("the utun holds %v after the withdrawal, want another writer's %s", held, ours)
	}
}

// an event that missed a socket between the claim and the withdrawal may have been another writer's delete and assignment of the
// address, so the withdrawal leaves it
func TestDarwinWithdrawalAfterAnEventMissedASocketLeavesTheAddress(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.83/32")
	r, plat := addressReconciler(t, ours, nil, true)
	if _, _, err := r.applyAddresses(); err != nil || !r.owned[ours] {
		t.Fatalf("the first pass assigned %s and owns it %t: %v", ours, r.owned[ours], err)
	}
	full, err := openKernelEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	fillKernelEvents(t, full)
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held != ours {
		t.Fatalf("the utun holds %v after the withdrawal, want %s left in place", held, ours)
	}
}

// a kernel event socket with no room misses the assignment's own KEV_INET_NEW_ADDR, which kevtstat counts before the ioctl returns,
// and an event missed while the assignment ran may have been its KEV_INET_CHANGED_ADDR, so the reconciler does not own the address
// and the withdrawal leaves it
func TestDarwinAssignmentWhileAnEventMissedASocketIsNotClaimed(t *testing.T) {
	requireNetTest(t)
	ours := prefix("198.19.255.80/32")
	r, plat := addressReconciler(t, ours, nil, true)
	full, err := openKernelEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	fillKernelEvents(t, full)
	if _, _, err := r.applyAddresses(); err != nil {
		t.Errorf("the assignment while a socket had no room: %v", err)
	}
	if r.owned[ours] {
		t.Errorf("the reconciler owns %s though an event missed a socket while it assigned it", ours)
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if held := utunHolding(t, plat, ours.Addr()); held != ours {
		t.Fatalf("the utun holds %v after the withdrawal, want %s left in place", held, ours)
	}
}

// fillKernelEvents leaves events, which the test never reads, too small for one event, and assigns addresses on a utun of its own until
// kevtstat counts an event that missed a socket
func fillKernelEvents(t *testing.T, events *os.File) {
	t.Helper()
	raw, err := events.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var shrink error
	if err := raw.Control(func(fd uintptr) { shrink = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 64) }); err != nil {
		t.Fatal(err)
	}
	if shrink != nil {
		t.Fatalf("shrink the event socket's buffer: %v", shrink)
	}
	filler := createUTUN(t)
	setInterfaceUp(t, filler)
	for i := range 64 {
		before, err := kernelEventsMissed()
		if err != nil {
			t.Fatal(err)
		}
		assignAsAnotherWriter(t, filler, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 19, 254, byte(i)}), 32))
		after, err := kernelEventsMissed()
		if err != nil {
			t.Fatal(err)
		}
		if after > before {
			return
		}
	}
	t.Fatal("no event missed a socket across 64 assignments")
}
