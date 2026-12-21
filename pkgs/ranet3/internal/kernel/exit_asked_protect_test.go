// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

type askedProtectKernel struct {
	*fakeKernel
	r     *Reconciler
	calls []string
}

func (k *askedProtectKernel) readFallback(sets fallbackSets) (fallbackRead, error) {
	read, err := k.fakeKernel.readFallback(sets)
	k.calls = append(k.calls, "read")
	if read.fault != "" {
		k.calls = append(k.calls, read.fault)
	}
	return read, err
}

func (k *askedProtectKernel) writeFallback(sets fallbackSets, remake bool) error {
	k.calls = append(k.calls, "write")
	return k.fakeKernel.writeFallback(sets, remake)
}

func (k *askedProtectKernel) AddRule(rule Rule) error {
	err := k.fakeKernel.AddRule(rule)
	if rule.Priority == priorityRefused && err == nil {
		k.calls = append(k.calls, "refuse "+string(rule.Family))
	}
	return err
}

func (k *askedProtectKernel) AddRoute(route Route) error {
	k.calls = append(k.calls, "add route")
	return k.fakeKernel.AddRoute(route)
}

func (k *askedProtectKernel) DelRoute(route Route) error {
	k.calls = append(k.calls, "delete route")
	return k.fakeKernel.DelRoute(route)
}

func askedProtectReload(t *testing.T, add bool) *askedProtectKernel {
	t.Helper()
	table := func(decline bool) Table {
		return fallbackTestTable().WithExit(&ExitMode{}, netip.Addr{}, nil, decline, 0)
	}
	r, routes, fake := harness(t, table(add), Runtime{Overlay: exitPassOverlay, Sessions: func() int { return 1 }})
	routes.Set(netip.Prefix{}, meshSubnet.Destination, learned)
	def := steered()[0].Destination
	routes.Set(netip.Prefix{}, def, learned)
	// The first pass assigns the addresses. The next lists both families.
	for range 2 {
		if _, err := r.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
	}
	before := countedHeld(fake, exitPassOverlay)
	exit := r.Stats().Exit
	if len(r.installed) == 0 || fake.fallback == nil || exit == nil || exit.Fallback == nil {
		t.Fatalf("initial routes %v and exit %+v", fake.snapshot(), exit)
	}
	if add {
		if len(before) != 0 || exit.Fallback.State != FallbackHolding || exit.Fallback.Fault != "" {
			t.Fatalf("held exit has defaults %v and switch %+v", before, exit.Fallback)
		}
	} else if len(before) != 1 || before[0].Destination != def || exit.Fallback.State != FallbackPassing {
		t.Fatalf("active exit has defaults %v and switch %+v", before, exit.Fallback)
	}

	k := &askedProtectKernel{fakeKernel: fake, r: r}
	r.use(k)
	if _, err := r.SetTable(table(!add), exitPassOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !r.adopt() {
		t.Fatal("exit change was not adopted")
	}
	return k
}

func (k *askedProtectKernel) askedProtectPass(t *testing.T, state FallbackState, fault string,
	outcome ExitSwitch, diagnostic string, calls ...string) (ExitReport, error) {
	t.Helper()
	k.fallbackDropped = 7
	deletes := k.fallbackDeletes
	report, err := k.r.reconcilePass()
	if k.fallbackDeletes != deletes {
		t.Error("requested pass deleted the switch")
	}
	if !slices.Equal(k.calls, calls) {
		t.Errorf("protection and route calls %q, want %q", k.calls, calls)
	}
	exit := k.r.Stats().Exit
	if exit == nil || exit.Fallback == nil {
		t.Fatal("missing switch status")
	}
	status := exit.Fallback
	if status.State != state || status.Fault != fault || !status.DropsRead || status.Dropped != 7 {
		t.Errorf("switch status %+v, want %s with %q and 7 drops", status, state, fault)
	}
	if !report.Judged || !report.AskedKnown || !report.Asked || report.Switch != outcome || report.SwitchError != diagnostic ||
		report.RoutePending != "" || report.OtherError != "" {
		t.Errorf("exit report %+v, want requested %s with switch error %q", report, outcome, diagnostic)
	}
	return report, err
}

func TestExitAskedProtect(t *testing.T) {
	const (
		note    = "no ipv6 default from the mesh is installed"
		stale   = "the pass did not list the routes, so the state reads the last listing, " + note
		blocked = "kernel: leave routes unchanged until exit refusal is installed"
		spoiled = "its set lan4 holds { }"
	)
	refusal := Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
	loseRule := func(t *testing.T, k *askedProtectKernel) {
		t.Helper()
		if !k.rules[refusal] {
			t.Fatal("initial IPv4 refusal is missing")
		}
		if err := k.DelRule(refusal); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("restore refusal before first default", func(t *testing.T) {
		k := askedProtectReload(t, true)
		loseRule(t, k)
		report, err := k.askedProtectPass(t, FallbackPassing, note, ExitSwitchPassing, "", "read", "refuse ipv4", "add route")
		if err != nil || !report.RoutesJudged || !report.RulesJudged || report.RouteError != "" || report.RuleError != "" {
			t.Errorf("protected addition returned %v with report %+v", err, report)
		}
		if got := countedHeld(k.fakeKernel, exitPassOverlay); len(got) != 1 || got[0].Destination != steered()[0].Destination {
			t.Errorf("installed defaults %v, want only the IPv4 default", got)
		}
	})
	t.Run("withdraw last default", func(t *testing.T) {
		k := askedProtectReload(t, false)
		report, err := k.askedProtectPass(t, FallbackHolding, "", ExitSwitchHolding, "", "read", "delete route")
		if err != nil || !report.RoutesJudged || !report.RulesJudged || report.RouteError != "" || report.RuleError != "" {
			t.Errorf("protected withdrawal returned %v with report %+v", err, report)
		}
		if got := countedHeld(k.fakeKernel, exitPassOverlay); len(got) != 0 {
			t.Errorf("withdrawal left defaults %v", got)
		}
	})

	checkBlocked := func(t *testing.T, k *askedProtectKernel, before []Route, report ExitReport) {
		t.Helper()
		after := k.snapshot()
		if !slices.Equal(after, before) || report.RoutesJudged || report.RouteError != blocked {
			t.Errorf("refusal left routes %v from %v and report %+v", after, before, report)
		}
	}
	t.Run("failed rule keeps passing default", func(t *testing.T) {
		k := askedProtectReload(t, false)
		before := k.snapshot()
		loseRule(t, k)
		failure := errors.New("refusal rule rejected")
		k.failAddRule[refusal] = failure
		report, err := k.askedProtectPass(t, FallbackPassing, stale, ExitSwitchPassing, "", "read")
		checkBlocked(t, k, before, report)
		if !errors.Is(err, failure) || !strings.Contains(report.RuleError, failure.Error()) || err.Error() != blocked+"\n"+report.RuleError {
			t.Errorf("rule refusal returned %v with report %+v", err, report)
		}
	})
	t.Run("fault after rewrite keeps default", func(t *testing.T) {
		k := askedProtectReload(t, false)
		before := k.snapshot()
		k.fallback, k.spoiled = nil, spoiled
		report, err := k.askedProtectPass(t, FallbackNotHolding, spoiled, ExitSwitchNotHolding, spoiled,
			"read", "its chains are missing", "write", "read", spoiled)
		checkBlocked(t, k, before, report)
		if err == nil || err.Error() != blocked || report.RuleError != "" {
			t.Errorf("readback fault returned %v with report %+v", err, report)
		}
	})
	t.Run("failed rewrite keeps default", func(t *testing.T) {
		k := askedProtectReload(t, false)
		before := k.snapshot()
		failure := errors.New("rewrite rejected")
		k.spoiled, k.failWrite = spoiled, failure
		fault := spoiled + ", and the write failed: " + failure.Error()
		diagnostic := "write the kill switch, " + fakeTableForm.where + ": " + fault
		report, err := k.askedProtectPass(t, FallbackNotHolding, fault, ExitSwitchNotHolding, diagnostic, "read", spoiled, "write")
		checkBlocked(t, k, before, report)
		if !errors.Is(err, failure) || err.Error() != blocked+"\n"+diagnostic || report.RuleError != "" {
			t.Errorf("rewrite failure returned %v with report %+v", err, report)
		}
	})
}
