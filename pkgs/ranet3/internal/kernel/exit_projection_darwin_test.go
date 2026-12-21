// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestExitProjectionDefaults(t *testing.T) {
	var live int
	r, table, _ := harness(t, Table{}, Runtime{Overlay: coverOverlay, Sessions: func() int { return live }})
	r.now = func() time.Time { return start }
	p, _ := testPlatform(t, r.table, r.rt)
	p.host = projectedPieceHost{}
	r.use(p)
	if r.table.Sourced != nil || r.table.Mode() != nil || r.rules != nil || r.keyer == nil {
		t.Fatal("want mode off without sourced routing or policy rules and with separate overlay holds")
	}

	plain := Route{Destination: prefix("::/0"), Metric: defaultIPv6Metric}
	local := plain
	local.Source = prefix("3fff:c::/64")
	table.Set(plain.Source, plain.Destination, nil)
	table.Set(local.Source, local.Destination, nil)

	hold4 := Route{Destination: prefix("192.0.2.0/24"), Metric: holdMetric, Unreachable: true}
	hold6 := Route{Destination: prefix("3fff:c::/32"), Metric: holdMetric, Unreachable: true}
	for _, tc := range []struct {
		sessions int
		want     []Route
	}{
		{0, []Route{hold4, hold6}},
		{1, []Route{hold4, hold6, plain, local}},
	} {
		live = tc.sessions
		got := projectionDefaultPass(t, r, p)
		if r.capture != (live > 0) {
			t.Fatalf("capture %t with %d live sessions", r.capture, live)
		}
		if !r.holdsTun(local.Source) || r.ownsAddressIn(local.Source) {
			t.Fatalf("want unmanaged local source %v, listed %v, requested %v", local.Source, r.tun, r.addresses)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("with %d live sessions got %+v, want %+v", live, got, tc.want)
		}
		for _, want := range tc.want {
			if !slices.Contains(got, want) {
				t.Fatalf("with %d live sessions missing %+v from %+v", live, want, got)
			}
		}
		for _, route := range got {
			if route.Destination == plain.Destination && !platformWrites(route, r.tun, nil) {
				t.Fatalf("unsupported default %+v with addresses %v", route, r.tun)
			}
		}
	}
}

func projectionDefaultPass(t *testing.T, r *Reconciler, p *routePlatform) []Route {
	t.Helper()
	read := false
	p.addrs = func() ([]netip.Prefix, error) {
		read = true
		return slices.Clone(coverAddresses), nil
	}

	r.sampleCapture()
	snapshot := r.src.Snapshot()
	network := r.readNetwork()
	if len(snapshot) != 2 {
		t.Fatalf("want both defaults in the snapshot, got %v", snapshot)
	}
	rules := r.enterRules(network)
	r.refuseBlind(rules)
	held, listed, err := r.applyAddresses()
	if !listed && err == nil && r.snapshotReadsTun(snapshot) {
		held, listed = r.listTun()
	}
	if err != nil || !read || !listed {
		t.Fatalf("want current tun listing, read %t, listed %t, error %v", read, listed, err)
	}
	r.bare, r.tun = bareFamilies(held), held
	if view, status := r.exitPass(held, snapshot, network); view.on || status != nil {
		t.Fatalf("want mode off, got view %+v and status %+v", view, status)
	}
	return r.desired(snapshot, network)
}
