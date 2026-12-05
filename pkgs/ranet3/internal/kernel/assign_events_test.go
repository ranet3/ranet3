// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"net/netip"
	"testing"
)

const (
	// assignedLink is the utun of the SIOCAIFADDR whose events the tests below read, and assignedUnit its unit
	assignedLink = "utun5"
	assignedUnit = 5
	// inetChangedAddr is KEV_INET_CHANGED_ADDR, which SIOCAIFADDR posts for an entry it found at the address and rewrote
	inetChangedAddr = 2
	// inetAddrDeleted is KEV_INET_ADDR_DELETED, which SIOCDIFADDR posts
	inetAddrDeleted = 3
)

// assignedAddress is the address of the SIOCAIFADDR whose events the tests below read
var assignedAddress = netip.MustParseAddr("198.19.255.77")

// inetEvent is one event of the inet subclass of code on the utun of unit, naming address as struct kev_in_data does
func inetEvent(code, unit uint32, address netip.Addr) []byte {
	event := kernelEvent{vendor: darwinKEVVendorApple, class: darwinKEVNetworkClass, subclass: darwinKEVInet}
	// ia_addr, ia_net, ia_netmask, ia_subnet, ia_subnetmask, ia_netbroadcast and ia_dstaddr, a 32-bit word each
	raw := encodeKernelEvent(event, 7, code, true, "utun", unit, 28)
	four := address.As4()
	copy(raw[darwinKEVInetAddress:], four[:])
	return raw
}

// unrelatedEvents are events a socket of the network class holds beside the assignment's own: the address new on another utun, another
// address new on the same one, and an event of the data link subclass and one of NECP's
func unrelatedEvents() [][]byte {
	return [][]byte{
		inetEvent(darwinKEVInetNewAddr, assignedUnit+1, assignedAddress),
		inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress.Prev()),
		encodeKernelEvent(kernelEvent{vendor: darwinKEVVendorApple, class: darwinKEVNetworkClass, subclass: darwinKEVDL}, 7, 1, true, "utun", assignedUnit, 0),
		encodeKernelEvent(kernelEvent{vendor: darwinKEVVendorApple, class: darwinKEVNetworkClass, subclass: 8}, 7, 1, false, "", 0, 4),
	}
}

// the assignment's own KEV_INET_NEW_ADDR of the address on the utun, among unrelated events, proves it new
func TestAssignmentOfANewAddressIsClaimed(t *testing.T) {
	events := append(unrelatedEvents(), inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress))
	if !assignedAnew(events, 0, assignedLink, assignedAddress) {
		t.Fatal("the assignment's own new address event does not prove it new")
	}
}

// another writer put the address on the utun at another length before the socket opened, so the assignment rewrote that entry and
// posted KEV_INET_CHANGED_ADDR alone
func TestAssignmentOverAnotherWritersAddressIsNotClaimed(t *testing.T) {
	events := append(unrelatedEvents(), inetEvent(inetChangedAddr, assignedUnit, assignedAddress))
	if assignedAnew(events, 0, assignedLink, assignedAddress) {
		t.Fatal("a changed address event proves the assignment new")
	}
}

// another writer put the address on the utun after the socket opened and before the assignment, whose KEV_INET_CHANGED_ADDR follows
// that writer's KEV_INET_NEW_ADDR
func TestAssignmentRacedAfterItsSocketOpenedIsNotClaimed(t *testing.T) {
	events := append(unrelatedEvents(), inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress), inetEvent(inetChangedAddr, assignedUnit, assignedAddress))
	if assignedAnew(events, 0, assignedLink, assignedAddress) {
		t.Fatal("another writer's new address event proves new an assignment that changed its entry")
	}
}

// the full socket dropped the assignment's event, or the kernel posted none
func TestAssignmentWithoutItsNewAddressEventIsNotClaimed(t *testing.T) {
	for _, events := range [][][]byte{nil, unrelatedEvents()} {
		if assignedAnew(events, 0, assignedLink, assignedAddress) {
			t.Fatalf("%d events, none naming the address on the utun, prove the assignment new", len(events))
		}
	}
}

// an event that missed a socket while the assignment ran may have been its own KEV_INET_CHANGED_ADDR, whatever the socket holds
func TestAssignmentWhileAnEventMissedASocketIsNotClaimed(t *testing.T) {
	events := [][]byte{inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress)}
	if assignedAnew(events, 1, assignedLink, assignedAddress) {
		t.Fatal("the new address event proves the assignment new though an event missed a socket meanwhile")
	}
}

// an event of the inet subclass naming the address on the utun, of any code, may be another writer's assignment, change or delete of
// it, as may one that does not decode, while events naming another address or another utun are not
func TestEventsNamingTheAddressAreFound(t *testing.T) {
	if namesAddress(unrelatedEvents(), assignedLink, assignedAddress) {
		t.Error("unrelated events name the address")
	}
	changed := inetEvent(inetChangedAddr, assignedUnit, assignedAddress)
	for _, naming := range [][]byte{
		inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress),
		changed,
		inetEvent(inetAddrDeleted, assignedUnit, assignedAddress),
		changed[:len(changed)-1],
	} {
		if !namesAddress(append(unrelatedEvents(), naming), assignedLink, assignedAddress) {
			t.Errorf("the event %x does not name the address", naming)
		}
	}
}

// a read that does not decode may have been an event naming the address
func TestAssignmentBesideAnUndecodableEventIsNotClaimed(t *testing.T) {
	changed := inetEvent(inetChangedAddr, assignedUnit, assignedAddress)
	events := [][]byte{changed[:len(changed)-1], inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress)}
	if assignedAnew(events, 0, assignedLink, assignedAddress) {
		t.Fatal("an undecodable read beside the new address event proves the assignment new")
	}
}
