// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egresstest

import (
	"net/netip"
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
