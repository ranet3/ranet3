// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// leadCase is a reconciler whose report the test reads turn by turn
type leadCase struct {
	r    *Reconciler
	fake *fakeKernel
	// learn gives or takes the mesh's route to a destination
	learn func(prefix netip.Prefix, held bool)
}

func leadOf(t *testing.T, tbl Table, ruled bool, learnedTo ...netip.Prefix) *leadCase {
	t.Helper()
	r, table, fake := harness(t, tbl, Runtime{Overlay: exitPassOverlay, Sessions: func() int { return 1 }, Network: (&hostNetwork{state: exitPassHost()}).read})
	if !ruled {
		onCovering(r, fake)
	}
	l := &leadCase{r: r, fake: fake, learn: func(prefix netip.Prefix, held bool) {
		if held {
			table.Set(netip.Prefix{}, prefix, learned)
		} else {
			table.Remove(netip.Prefix{}, prefix)
		}
	}}
	for _, prefix := range learnedTo {
		l.learn(prefix, true)
	}
	return l
}

func (l *leadCase) run(t *testing.T) *leadCase {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	})
	return l
}

func (l *leadCase) until(t *testing.T, what string, shown func(ExitReport) bool) {
	t.Helper()
	waitFor(t, func() bool { report, _, _, _ := l.r.ExitReports(); return shown(report) })
	if report, _, _, _ := l.r.ExitReports(); !shown(report) {
		t.Fatalf("%s: the report is %+v", what, report)
	}
}

func (l *leadCase) edit(change func(*fakeKernel)) {
	l.fake.mu.Lock()
	defer l.fake.mu.Unlock()
	change(l.fake)
}

// leadRule sends what the host sends without a source to the mesh's table
func leadRule(l *leadCase, family Family) Rule {
	return Rule{Family: family, Priority: priorityCatchAll, IIF: linuxLoopback, Table: l.r.table.ID}
}

var leadAddresses = prefixes(prefix("192.0.2.7/32"), prefix("3fff::7/128"))

func (k *coveringKernel) unscoped(r Route) bool {
	return slices.ContainsFunc(k.snapshot(), func(held Route) bool { return held.Destination == r.Destination && !held.Scoped })
}

// The lead of a family goes by the default route the kernel holds and by the rule that sends the host's traffic to it, and
// names what is missing.
func TestExitReportNamesWhatLeadsTheHostIntoTheTun(t *testing.T) {
	both := func(lead ExitLead) ExitLeads { return ExitLeads{lead, lead} }
	busy := func(l *leadCase, families ...Family) {
		held := countedHeld(l.fake, exitPassOverlay)
		l.edit(func(k *fakeKernel) {
			for _, route := range held {
				if slices.Contains(families, familyOf(route.Destination.Addr())) {
					k.failDel[route] = syscall.EBUSY
				}
			}
		})
	}
	free := func(l *leadCase) { l.edit(func(k *fakeKernel) { clear(k.failDel) }); l.r.wakeLoop() }
	path := modeThree(exitSID)
	path.Addresses = leadAddresses
	for _, tc := range []struct {
		name string
		// drops says that the stop takes the down set out too, so that it reads the rules and leaves none
		ruled, drops bool
		stopped      ExitLead
	}{
		{"a path", true, false, ExitLeadNoRule},
		{"a path whose stop leaves no rule", true, true, ExitLeadNoRule},
		{"a path without rules on the platform", false, false, ExitLeadTUN},
	} {
		ruled, stopped := tc.ruled, tc.stopped
		t.Run(tc.name, func(t *testing.T) {
			l := leadOf(t, path, ruled, netip.PrefixFrom(exitSID, 128)).run(t)
			l.until(t, "the path resolves", func(r ExitReport) bool { return r.Judged && r.Leads == both(ExitLeadTUN) })
			busy(l, FamilyIPv4)
			l.learn(netip.PrefixFrom(exitSID, 128), false)
			l.until(t, "the path is lost and one default stays", func(r ExitReport) bool { return r.RouteError != "" && r.Leads == ExitLeads{IPv4: ExitLeadTUN} })
			free(l)
			l.until(t, "the defaults are gone", func(r ExitReport) bool { return r.RouteError == "" && r.Leads == ExitLeads{} })
			l.learn(netip.PrefixFrom(exitSID, 128), true)
			l.until(t, "the path is back", func(r ExitReport) bool { return r.Leads == both(ExitLeadTUN) })
			busy(l, FamilyIPv4, FamilyIPv6)
			if tc.drops {
				l.r.DropHold()
			}
			if err := l.r.SetEnabled(context.Background(), false); err != nil {
				t.Fatal(err)
			}
			l.until(t, "the stop leaves the defaults", func(r ExitReport) bool { return r.Stopped && r.OtherError != "" && r.Leads == both(stopped) })
			free(l)
			l.until(t, "the stop is complete", func(r ExitReport) bool { return r.Stopped && r.OtherError == "" && r.Leads == ExitLeads{} })
		})
	}
	t.Run("a stop that fails ahead of its listing behind a pass that could not list the rules", func(t *testing.T) {
		l := leadOf(t, path, true, netip.PrefixFrom(exitSID, 128))
		if _, err := l.r.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		l.fake.failRules = errors.New("rules cannot be listed")
		if _, err := l.r.reconcileTurn(); !errors.Is(err, l.fake.failRules) {
			t.Fatalf("the pass returned %v", err)
		}
		// the fake platform withdraws no sourced key, which is a stop's first step
		l.r.sourcedCleanup, l.r.routePass = &Sourced{}, Stats{Stopped: true}
		err := l.r.withdraw(errStopped)
		if err == nil {
			t.Fatal("the stop took the sourced key out")
		}
		l.r.publishExit(ExitReport{Stopped: true, OtherError: exitFailure(err)})
		l.until(t, "the rules are still not read", func(r ExitReport) bool { return r.Leads == both(ExitLeadUnread) })
	})
	t.Run("a rule that does not go in", func(t *testing.T) {
		l := leadOf(t, Table{Addresses: leadAddresses}, true, netip.PrefixFrom(exitSID, 128)).run(t)
		l.until(t, "direct egress", func(r ExitReport) bool { return r.Judged && r.Leads == ExitLeads{} })
		l.edit(func(k *fakeKernel) {
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				k.failAddRule[leadRule(l, family)] = syscall.ENOBUFS
			}
		})
		if err := l.r.setTable(path, exitPassOverlay, nil); err != nil {
			t.Fatal(err)
		}
		l.until(t, "neither family has its rule", func(r ExitReport) bool { return r.RuleError != "" && r.Leads == both(ExitLeadNoRule) })
		l.edit(func(k *fakeKernel) { delete(k.failAddRule, leadRule(l, FamilyIPv6)) })
		l.r.wakeLoop()
		l.until(t, "one family has it", func(r ExitReport) bool { return r.RuleError != "" && r.Leads == ExitLeads{ExitLeadNoRule, ExitLeadTUN} })
		l.edit(func(k *fakeKernel) { k.failRules = errors.New("rules cannot be listed") })
		l.r.wakeLoop()
		l.until(t, "the rules are not read", func(r ExitReport) bool { return r.Leads == both(ExitLeadUnread) })
		l.edit(func(k *fakeKernel) { k.failRules = nil; clear(k.failAddRule) })
		l.r.wakeLoop()
		l.until(t, "both families have it", func(r ExitReport) bool { return r.RuleError == "" && r.Leads == both(ExitLeadTUN) })
	})
	for _, own := range leadAddresses {
		other, alone, beside := ipv4Zero, ExitLeads{IPv4: ExitLeadNoAddress}, ExitLeads{ExitLeadNoAddress, ExitLeadTUN}
		if own.Addr().Is4() {
			other, alone, beside = ipv6Zero, ExitLeads{IPv6: ExitLeadNoAddress}, ExitLeads{ExitLeadTUN, ExitLeadNoAddress}
		}
		for _, ruled := range []bool{true, false} {
			t.Run(fmt.Sprintf("auto on %s alone, rules on the platform %t", own, ruled), func(t *testing.T) {
				tbl := Table{Addresses: []schema.Prefix{own}}.WithMode(&ExitMode{Fallback: FallbackNone})
				l := leadOf(t, tbl, ruled, other).run(t)
				l.until(t, "a default of the other family", func(r ExitReport) bool { return r.Judged && r.Leads == alone })
				l.learn(ipv4Zero, true)
				l.learn(ipv6Zero, true)
				l.until(t, "a default of each family", func(r ExitReport) bool { return r.Leads == beside })
			})
		}
	}
	off := Table{Addresses: leadAddresses}
	t.Run("no exit", func(t *testing.T) {
		for _, ruled := range []bool{true, false} {
			l := leadOf(t, off, ruled, ipv4Zero, ipv6Zero).run(t)
			waitFor(t, func() bool { return len(countedHeld(l.fake, exitPassOverlay)) == 2 })
			l.until(t, "the mesh's own defaults", func(r ExitReport) bool { return r.Judged && !r.Leads.Any(ExitLeadTUN) })
		}
	})
	// Without rules an unscoped default leads there whatever is asked for, and a scoped one never does.
	auto := off.WithMode(&ExitMode{Fallback: FallbackNone})
	for name, learnedTo := range map[string][]netip.Prefix{
		"beside the mesh's own": {ipv4Zero, ipv6Zero},
		"at the same keys":      {prefix("128.0.0.0/1"), prefix("8000::/1")},
	} {
		t.Run("an exit left whose defaults stay "+name+" without rules", func(t *testing.T) {
			l := leadOf(t, auto, false, learnedTo...).run(t)
			l.until(t, "the exit", func(r ExitReport) bool { return r.Judged && r.Leads == both(ExitLeadTUN) })
			busy(l, FamilyIPv4, FamilyIPv6)
			if err := l.r.setTable(off, exitPassOverlay, nil); err != nil {
				t.Fatal(err)
			}
			l.until(t, "its defaults stay", func(r ExitReport) bool { return r.RouteError != "" && r.Leads == both(ExitLeadTUN) })
			free(l)
			l.until(t, "its defaults are gone", func(r ExitReport) bool { return r.RouteError == "" && r.Leads == ExitLeads{} })
		})
	}
	t.Run("a stop with no exit whose defaults stay without rules", func(t *testing.T) {
		l := leadOf(t, off, false, ipv4Zero, ipv6Zero).run(t)
		waitFor(t, func() bool { return len(countedHeld(l.fake, exitPassOverlay)) == 2 })
		busy(l, FamilyIPv4, FamilyIPv6)
		if err := l.r.SetEnabled(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		l.until(t, "the stop leaves them", func(r ExitReport) bool { return r.Stopped && r.OtherError != "" && r.Leads == ExitLeads{} })
		free(l)
		l.until(t, "the stop is complete", func(r ExitReport) bool { return r.Stopped && r.OtherError == "" })
	})
	t.Run("an address that goes while the defaults of its family stay without rules", func(t *testing.T) {
		l := leadOf(t, auto, false, ipv4Zero, ipv6Zero).run(t)
		l.until(t, "both families", func(r ExitReport) bool { return r.Judged && r.Leads == both(ExitLeadTUN) })
		busy(l, FamilyIPv6)
		tbl := auto
		tbl.Addresses = leadAddresses[:1]
		if err := l.r.setTable(tbl, exitPassOverlay, nil); err != nil {
			t.Fatal(err)
		}
		l.until(t, "the defaults stay", func(r ExitReport) bool { return r.RouteError != "" && r.Leads == both(ExitLeadTUN) })
		free(l)
		l.until(t, "the defaults are gone", func(r ExitReport) bool {
			return r.RouteError == "" && r.Leads == ExitLeads{ExitLeadTUN, ExitLeadNoAddress}
		})
	})
}

// A pass whose routes fail still takes out the rule of an exit that a crash left, and its report says that the rules are the ones asked for.
func TestPassTakesTheRuleOfAnExitOutThoughItsRoutesFail(t *testing.T) {
	const change = 5
	l := leadOf(t, Table{Addresses: leadAddresses}.WithExitChange(change), true, ipv4Zero, ipv6Zero).run(t)
	l.until(t, "a whole pass", func(r ExitReport) bool { return r.Applied(change) && r.Ruled(change) })
	held, left := countedHeld(l.fake, exitPassOverlay), leadRule(l, FamilyIPv6)
	if len(held) == 0 {
		t.Fatal("the pass installed no default, so none can fail")
	}
	l.edit(func(k *fakeKernel) {
		for _, route := range held {
			delete(k.routes, route)
			k.failAdd[route] = syscall.EBUSY
		}
		k.rules[left] = true
	})
	l.r.wakeLoop()
	l.until(t, "routes that fail", func(r ExitReport) bool { return r.RouteError != "" && r.Ruled(change) && !r.Applied(change) })
	l.edit(func(k *fakeKernel) {
		if k.rules[left] {
			t.Error("the report counts the rules as those asked for with an exit's rule among them")
		}
		k.failRules = errors.New("rules cannot be listed")
	})
	l.r.wakeLoop()
	l.until(t, "rules that are not read", func(r ExitReport) bool { return r.RuleError != "" && !r.Ruled(change) })
	l.edit(func(k *fakeKernel) { k.failRules = nil })
	l.r.wakeLoop()
	l.until(t, "rules that are read again", func(r ExitReport) bool { return r.RouteError != "" && r.Ruled(change) })
}

// A turn beside a reservation attempts no deletion, and the switch is still the one that read back as deleted until a turn
// asks for another.
func TestExitReportKeepsADeletedSwitchThroughAReservation(t *testing.T) {
	mode := func(fallback Fallback) Table {
		return Table{Addresses: leadAddresses}.WithMode(&ExitMode{Fallback: fallback})
	}
	l := leadOf(t, mode(FallbackUplink), true).run(t)
	turn := func(what string, want ExitSwitch, still bool) {
		t.Helper()
		l.until(t, what, func(r ExitReport) bool { return r.Judged && r.Switch == want && r.StillDeleted == still })
	}
	reserved := func(then func()) {
		t.Helper()
		release, wait, err := l.r.ReserveTable()
		if err != nil || wait != nil {
			t.Fatalf("reserve: %v, %v", wait, err)
		}
		then()
		release()
	}
	turn("the start", ExitSwitchDeleted, false)
	reserved(func() {
		for range 2 {
			_, _, turned, _ := l.r.ExitReports()
			l.r.wakeLoop()
			<-turned
			turn("beside a reservation", ExitSwitchNotAttempted, true)
		}
	})
	l.r.wakeLoop()
	turn("the reservation released", ExitSwitchDeleted, false)
	if err := l.r.setTable(mode(FallbackNone), exitPassOverlay, nil); err != nil {
		t.Fatal(err)
	}
	turn("a switch asked for", ExitSwitchHolding, false)
}
