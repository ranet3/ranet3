// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"
)

// A change is in place by its routes, its rules and the switch as asked, with nothing left of a refused table and no doubt in the report. A
// fault of another step does not count, and only Verified asks for none.
func TestExitReportIsInPlaceByWhatTheChangeNeeds(t *testing.T) {
	holding := ExitReport{Change: 1, Judged: true, RoutesJudged: true, RulesJudged: true, AskedKnown: true, Asked: true, Switch: ExitSwitchHolding}
	deleted := holding
	deleted.Asked, deleted.Switch = false, ExitSwitchDeleted
	for _, tc := range []struct {
		name  string
		edit  func(*ExitReport)
		place bool
	}{
		{"nothing failed", func(*ExitReport) {}, true},
		{"another step failed", func(r *ExitReport) { r.OtherError = "refused" }, true},
		{"another step failed that leaves the change in doubt", func(r *ExitReport) { r.OtherError, r.Doubt = "refused", true }, false},
		{"it is another change", func(r *ExitReport) { r.Change = 2 }, false},
		{"the reconciler is stopped", func(r *ExitReport) { r.Stopped = true }, false},
		{"the mode was not judged", func(r *ExitReport) { r.Judged = false }, false},
		{"the routes were not judged", func(r *ExitReport) { r.RoutesJudged = false }, false},
		{"a route waits", func(r *ExitReport) { r.RoutePending = "held" }, false},
		{"a route failed", func(r *ExitReport) { r.RouteError = "refused" }, false},
		{"the rules were not judged", func(r *ExitReport) { r.RulesJudged = false }, false},
		{"a rule failed", func(r *ExitReport) { r.RuleError = "refused" }, false},
		{"what the table asked for is unknown", func(r *ExitReport) { r.AskedKnown = false }, false},
		{"the table asked for the other", func(r *ExitReport) { r.Asked = !r.Asked }, false},
		{"the switch failed", func(r *ExitReport) { r.SwitchError = "refused" }, false},
		{"the switch was not attempted", func(r *ExitReport) { r.Switch = ExitSwitchNotAttempted }, false},
		{"a refused table left something", func(r *ExitReport) { r.Left = "an address stayed" }, false},
		{"its own table could not be adopted", func(r *ExitReport) { r.Blocked, r.AdoptionError = 1, "refused" }, false},
		{"an adoption without an error", func(r *ExitReport) { r.Blocked = 2 }, false},
		{"another table could not be adopted", func(r *ExitReport) { r.Blocked, r.AdoptionError = 2, "refused" }, true},
		{"what leads the host into the tun", func(r *ExitReport) { r.Leads = ExitLeads{IPv4: ExitLeadNoAddress, IPv6: ExitLeadTUN} }, true},
	} {
		for asked, r := range map[bool]ExitReport{true: holding, false: deleted} {
			tc.edit(&r)
			if got := r.InPlace(1, asked); got != tc.place {
				t.Errorf("%s: with the switch asked for %t the change is in place %t, want %t", tc.name, asked, got, tc.place)
			}
			if got, want := r.Verified(1, asked), tc.place && r.OtherError == ""; got != want {
				t.Errorf("%s: with the switch asked for %t the change is verified %t, want %t", tc.name, asked, got, want)
			}
		}
	}
}

// A pass whose routes, rules and switch are in can fail elsewhere. The tun's addresses tell which families an exit takes, so an exit is in
// doubt where one did not go in, and direct egress only where they were not read. A lookup leaves neither in doubt.
func TestExitReportTellsWhichFaultLeavesTheChangeInDoubt(t *testing.T) {
	path := Table{}.WithExit(&ExitMode{Fallback: FallbackNone}, steeredSource, []netip.Addr{exitSID}, false, 0)
	unread := errors.New("lookups cannot be asked")
	for _, tc := range []struct {
		name  string
		fails func(*lookingKernel)
		// exit and direct say whether the change is in place under each
		exit, direct bool
	}{
		{"no fault", func(*lookingKernel) {}, true, true},
		{"a lookup another program takes", func(k *lookingKernel) {
			k.answer = func(RouteRead) BatchAnswer { return answeredBy(300, "eth0") }
		}, true, true},
		{"lookups that cannot be asked", func(k *lookingKernel) { k.err = unread }, true, true},
		{"an address that does not go in", func(k *lookingKernel) { k.failAssign = map[netip.Prefix]error{leadAddresses[0].Prefix: syscall.EACCES} }, false, true},
		{"a listing of the addresses that fails", func(k *lookingKernel) { k.failAddrs = syscall.ENOBUFS }, false, false},
	} {
		for name, table := range map[string]Table{"an exit": path, "direct egress": {}} {
			t.Run(tc.name+" under "+name, func(t *testing.T) {
				table.Addresses, table.change = leadAddresses, 7
				r, routes, fake := lookingHarness(t, table, Runtime{Overlay: exitPassOverlay, Sessions: func() int { return 1 }, Network: (&hostNetwork{state: exitPassHost()}).read})
				routes.Set(netip.Prefix{}, netip.PrefixFrom(exitSID, 128), learned)
				tc.fails(fake)
				report, _ := r.reconcileTurn()
				report.Change = r.table.change
				want := tc.direct
				if name == "an exit" {
					want = tc.exit
				}
				if got := report.InPlace(7, name == "an exit"); got != want || (report.OtherError == "") != (tc.name == "no fault") {
					t.Errorf("the change is in place %t by %+v, want %t", got, report, want)
				}
			})
		}
	}
}
