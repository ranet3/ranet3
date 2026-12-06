// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egresstest

import (
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"
)

// a read of the flows that misses one the backend tracks, as a read of the kernel's connection tracking table does
// where an entry leaves the table ahead of where the listing's next page resumes, has the row read again rather than
// take the flow for one the backend never tracked
func TestTrackedReadsAgainPastAListingThatMissesTheFlow(t *testing.T) {
	to := netip.MustParseAddrPort("203.0.113.17:10000")
	want := timer{protocol: syscall.IPPROTO_UDP, from: netip.MustParseAddr("192.0.2.2"), to: to}
	flow := Flow{Protocol: syscall.IPPROTO_UDP, From: netip.MustParseAddrPort("192.0.2.2:40000"), To: to, Left: 29 * time.Second}
	other := Flow{Protocol: syscall.IPPROTO_TCP, From: netip.MustParseAddrPort("192.0.2.2:40001"), To: netip.MustParseAddrPort("203.0.113.17:10001")}
	reads := 0
	r := &rows{exit: &running{}, flows: func(Host) ([]Flow, error) {
		reads++
		if reads == 1 {
			return []Flow{other}, nil
		}
		return []Flow{other, flow}, nil
	}}
	if got := r.tracked(t, want); got != flow {
		t.Errorf("tracked answered %+v, want %+v", got, flow)
	}
	if reads != 2 {
		t.Errorf("tracked read the flows %d times, want 2", reads)
	}
}

// a flow one read misses and the next lists is still held, so keepsNone reads on past the read that missed it until
// two reads in a row list none
func TestKeepsNoneTakesNoFlowForGoneFromOneReadThatMissesIt(t *testing.T) {
	to := netip.MustParseAddrPort("203.0.113.17:10000")
	flow := Flow{Protocol: syscall.IPPROTO_UDP, From: netip.MustParseAddrPort("192.0.2.2:40000"), To: to}
	listings := [][]Flow{nil, {flow}, nil, nil}
	reads := 0
	r := &rows{exit: &running{}, flows: func(Host) ([]Flow, error) {
		reads++
		if reads > len(listings) {
			return nil, nil
		}
		return listings[reads-1], nil
	}}
	r.keepsNone(t, syscall.IPPROTO_UDP, flow.From.Addr(), to)
	if reads != len(listings) {
		t.Errorf("keepsNone read the flows %d times, want %d, past the first read, which missed the flow the second lists", reads, len(listings))
	}
}

// a flow either of two reads lists stands in flowsTwice's answer, so a check of absence fails where one read missed it
func TestFlowsTwiceHoldsAFlowEitherReadLists(t *testing.T) {
	flow := Flow{Protocol: syscall.IPPROTO_UDP, From: netip.MustParseAddrPort("192.0.2.2:40000"), To: netip.MustParseAddrPort("203.0.113.17:10000")}
	for _, listings := range [][][]Flow{{nil, {flow}}, {{flow}, nil}} {
		reads := 0
		got := flowsTwice(t, func(Host) ([]Flow, error) {
			reads++
			return listings[reads-1], nil
		}, Host{})
		if !slices.Contains(got, flow) || reads != 2 {
			t.Errorf("flowsTwice answered %v from %d reads of %v, want the flow from 2", got, reads, listings)
		}
	}
}
