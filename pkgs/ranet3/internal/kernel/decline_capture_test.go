// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
)

func TestDeclineCaptureEligibility(t *testing.T) {
	root := netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 0)
	subnet := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 0}), 24)
	peer := new(netstack.Peer)
	snapshot := []sadr.Route[*netstack.Peer]{
		{Destination: root, Value: peer},
		{Destination: subnet, Value: peer},
	}
	learned := Route{Destination: root, Metric: 1024}
	ordinary := Route{Destination: subnet}

	for _, tc := range []struct {
		name string
		mode *ExitMode
	}{
		{"off-none-off", nil},
		{"auto-held-auto/none", &ExitMode{Fallback: FallbackNone}},
		{"auto-held-auto/uplink", &ExitMode{Fallback: FallbackUplink}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sessions int
			r := Reconciler{
				table: Table{mode: tc.mode},
				rt:    Runtime{Sessions: func() int { return sessions }},
			}
			liveness := captureLiveness{grace: DefaultGrace}
			sample := func(at time.Duration, live int, allowed, changed bool, want ...Route) {
				t.Helper()
				sessions = live
				got, flipped := liveness.sample(start.Add(at), r.rt.Sessions())
				if got != allowed || flipped != changed {
					t.Fatalf("at %s capture allowed %v changed %v, want %v and %v", at, got, flipped, allowed, changed)
				}
				r.capture = got
				checkDeclineRoutes(t, r.desired(snapshot, passNetwork{}), want...)
				r.table.decline = true
				checkDeclineRoutes(t, r.desired(snapshot, passNetwork{}), ordinary)
				r.table.decline = false
				checkDeclineRoutes(t, r.desired(snapshot, passNetwork{}), want...)
			}
			const expiry = time.Second + DefaultGrace
			sample(0, 0, false, false, ordinary)
			sample(time.Second, 1, true, true, learned, ordinary)
			sample(expiry-time.Nanosecond, 0, true, false, learned, ordinary)
			sample(expiry, 0, false, true, ordinary)
			sample(expiry+time.Nanosecond, 1, true, true, learned, ordinary)
		})
	}

	local := netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0)
	for _, tc := range []struct {
		name string
		rt   Runtime
	}{
		{"advertised", Runtime{Advertised: []netip.Prefix{local}}},
		{"announced", Runtime{Announced: []netip.Prefix{local}}},
		{"egress segment", Runtime{EgressSegment: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Reconciler{capture: true}
			checkDeclineRoutes(t, r.desired(snapshot, passNetwork{}), learned, ordinary)
			r.rt = tc.rt
			checkDeclineRoutes(t, r.desired(snapshot, passNetwork{}), ordinary)
		})
	}
}
