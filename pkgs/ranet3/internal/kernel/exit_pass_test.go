// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// A pass that the loop did not ask for publishes no report, whether it fails or not.
func TestExitPassPublishesNothing(t *testing.T) {
	address := prefix("192.0.2.1/32")
	stale := Route{Destination: prefix("198.51.100.0/24")}
	listErr := errors.New("address listing failed")
	deleteErr := errors.New("route deletion failed")
	r, _, f := harness(t, Table{})
	r.addresses = []netip.Prefix{address}
	f.failAddrs = listErr
	f.routes[stale] = true
	f.failDel[stale] = deleteErr
	before := r.exitReports.Load()

	check := func(want ...Route) {
		t.Helper()
		if got := f.snapshot(); !slices.Equal(got, want) {
			t.Fatalf("installed routes %v, want %v", got, want)
		}
		if _, installed := r.installed[stale]; installed != f.has(stale) {
			t.Fatalf("installed record %v disagrees with kernel for %v", r.installed, stale)
		}
		got, last, changed, finished := r.ExitReports()
		if r.exitReports.Load() != before || got != (ExitReport{}) || last != 0 || changed != before.changed {
			t.Fatalf("pass published %+v with last applied %d", got, last)
		}
		select {
		case <-changed:
			t.Fatal("pass signaled an exit report")
		case <-finished:
			t.Fatal("pass signaled the end of the loop")
		default:
		}
	}

	report, err := r.reconcileTurn()
	if !errors.Is(err, listErr) || !errors.Is(err, deleteErr) || report.RouteError == "" || report.OtherError == "" {
		t.Fatalf("the pass returned %+v and %v, want %v and %v in both", report, err, listErr, deleteErr)
	}
	check(stale)

	f.failAddrs = nil
	delete(f.failDel, stale)
	report, err = r.reconcileTurn()
	if err != nil || report.RouteError != "" || report.OtherError != "" {
		t.Fatalf("the retry returned %+v and %v", report, err)
	}
	if !f.addrs[address] {
		t.Fatalf("the retry left the addresses %v, want %v", f.addrs, address)
	}
	check()
}
