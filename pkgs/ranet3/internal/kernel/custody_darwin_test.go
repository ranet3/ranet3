// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// queuedAddressEvents is an AddressEvents whose reads return reads in turn, and nothing once they run out, and which counts no event
// that missed a socket
type queuedAddressEvents struct {
	reads  [][][]byte
	closed bool
}

func (e *queuedAddressEvents) Read() ([][]byte, error) {
	if len(e.reads) == 0 {
		return nil, nil
	}
	read := e.reads[0]
	e.reads = e.reads[1:]
	return read, nil
}

func (*queuedAddressEvents) Missed() (uint64, error) { return 0, nil }

func (e *queuedAddressEvents) Close() error {
	e.closed = true
	return nil
}

// eventsHost is the running kernel with events in place of its kernel event sockets, and with each assignment recorded rather than made
type eventsHost struct {
	runningKernel
	events   *queuedAddressEvents
	assigned []netip.Prefix
}

func (h *eventsHost) AddressEvents(netip.Addr) (AddressEvents, error) { return h.events, nil }

func (h *eventsHost) Assign(add bool, _ string, prefix netip.Prefix) error {
	if add {
		h.assigned = append(h.assigned, prefix)
	}
	return nil
}

// an IPv6 entry's custody keeps it through the KEV_INET6_NEW_USER_ADDR its DAD posts as it ends, which the withdrawal's read finds
// beside unrelated events, while a delete naming it on the utun ends the custody. XNU runs no DAD on a utun (in6.c, in6if_do_dad) and
// so posts that event for none, so a queue feeds it here
func TestDarwinCustodyKeepsAnIPv6EntryThroughTheEndOfItsDAD(t *testing.T) {
	ours := netip.PrefixFrom(assignedAddress6, 128)
	for _, arm := range []struct {
		name   string
		event  []byte
		intact bool
	}{
		{"end of DAD", inet6Event(darwinKEVInet6NewUserAddr, assignedUnit, assignedAddress6), true},
		{"delete", inet6Event(inet6AddrDeleted, assignedUnit, assignedAddress6), false},
	} {
		t.Run(arm.name, func(t *testing.T) {
			p, _ := testPlatform(t, Table{}, Runtime{Interface: assignedLink})
			events := &queuedAddressEvents{reads: [][][]byte{append(unrelatedEvents6(), arm.event)}}
			p.keepCustody(ours, events, 0)
			intact, err := p.intact(ours)
			if err != nil {
				t.Fatalf("read the custody of %s: %v", ours, err)
			}
			if intact != arm.intact || p.claimed(ours) != arm.intact || events.closed == arm.intact {
				t.Fatalf("after the event %x the entry reads intact %t, claimed %t and its custody closed %t, want intact and claimed %t",
					arm.event, intact, p.claimed(ours), events.closed, arm.intact)
			}
		})
	}
}

// the platform proves an IPv4 assignment by the address events of its host and keeps them as the address's custody: the host's
// KEV_INET_NEW_ADDR of the address on the utun after the ioctl claims it, and the host's event naming it before the ioctl refuses it
// with no ioctl
func TestDarwinAssignmentReadsTheEventsOfItsHost(t *testing.T) {
	ours := netip.PrefixFrom(assignedAddress, 32)
	named := inetEvent(darwinKEVInetNewAddr, assignedUnit, assignedAddress)
	for _, arm := range []struct {
		name    string
		reads   [][][]byte
		refused error
	}{
		{"claimed", [][][]byte{unrelatedEvents(), append(unrelatedEvents(), named)}, nil},
		{"refused", [][][]byte{append(unrelatedEvents(), named)}, errAddressHeld},
	} {
		t.Run(arm.name, func(t *testing.T) {
			host := &eventsHost{events: &queuedAddressEvents{reads: arm.reads}}
			p, _ := testPlatform(t, Table{}, Runtime{Interface: assignedLink})
			p.host = host
			t.Cleanup(func() { p.dropCustody(ours) })
			if err := p.AddAddr(ours); !errors.Is(err, arm.refused) {
				t.Fatalf("the assignment of %s answered %v, want %v", ours, err, arm.refused)
			}
			claimed := arm.refused == nil
			var want []netip.Prefix
			if claimed {
				want = []netip.Prefix{ours}
			}
			if !slices.Equal(host.assigned, want) {
				t.Errorf("the host assigned %v, want %v", host.assigned, want)
			}
			if custody := p.custody[ours]; claimed != (custody != nil) || claimed && custody.events != host.events {
				t.Errorf("the custody of %s is %+v, want one on the host's events %t", ours, custody, claimed)
			}
		})
	}
}
