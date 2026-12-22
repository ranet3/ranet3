// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func exitChangeEvidenceSelection(t *testing.T, change uint64) exitSelection {
	t.Helper()
	automatic := "auto"
	cfg := prepareExitMatrixConfig(&exitchoice.File{Default: &automatic})
	selected, err := prepareExit(cfg, nil, nil, change)
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

type exitChangeEvidenceSource struct {
	calls       int
	report      kernel.ExitReport
	lastApplied uint64
	changed     chan struct{}
	finished    chan struct{}
}

func exitChangeEvidenceReader(s *exitChangeEvidenceSource) Reconciler {
	return Reconciler{Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
		s.calls++
		return s.report, s.lastApplied, s.changed, s.finished
	}}
}

func TestExitChangeEvidenceWithoutStamp(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested exitSelection
	}{
		{"no table", exitSelection{}},
		{"unstamped table", exitChangeEvidenceSelection(t, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{requested: tc.requested, exitChange: 1}
			var source exitChangeEvidenceSource
			c.SetReconciler(exitChangeEvidenceReader(&source))
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			got := c.readExit()
			if source.calls != 0 || got != (exitRead{}) || c.replaced != nil {
				t.Fatalf("read = %+v, calls = %d, replaced = %v, want zero values", got, source.calls, c.replaced)
			}
		})
	}
}

func TestExitChangeEvidenceReader(t *testing.T) {
	const change = 7
	c := &Client{requested: exitChangeEvidenceSelection(t, change), exitChange: change + 2}
	read := func() exitRead {
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		return c.readExit()
	}
	first := read()
	if first.replaced == nil || first != (exitRead{change: change, replaced: first.replaced}) {
		t.Fatalf("without reports got %+v, want only change %d and a replacement signal", first, change)
	}

	report := kernel.ExitReport{
		Change: change + 1, Stopped: true, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: kernel.ExitSwitchNotHolding,
		RoutePending: "pending", RouteError: "route", RuleError: "rule",
		OtherError: "other", SwitchError: "switch", Blocked: change + 2, AdoptionError: "adoption",
	}
	changed, finished := make(chan struct{}, 1), make(chan struct{}, 1)
	changed <- struct{}{}
	finished <- struct{}{}
	var prior exitChangeEvidenceSource
	current := exitChangeEvidenceSource{report: report, lastApplied: change, changed: changed, finished: finished}
	c.SetReconciler(exitChangeEvidenceReader(&prior))
	c.SetReconciler(exitChangeEvidenceReader(&current))
	got := read()
	if prior.calls != 0 || current.calls != 1 {
		t.Fatalf("report calls on prior and current readers = %d and %d, want 0 and 1", prior.calls, current.calls)
	}
	want := exitRead{
		change: change, report: report, applied: true,
		replaced: first.replaced, changed: changed, finished: finished,
	}
	c.SetReconciler(Reconciler{})
	after := read()
	if got != want {
		t.Fatalf("read = %+v, want %+v", got, want)
	}
	if after != first || current.calls != 1 {
		t.Fatalf("after removing reader got %+v and %d total calls, want %+v and one call", after, current.calls, first)
	}
	if len(changed) != 1 || len(finished) != 1 {
		t.Fatalf("signals left on changed and finished = %d and %d, want one each", len(changed), len(finished))
	}
}

func TestExitChangeEvidenceHistory(t *testing.T) {
	const current, next uint64 = 11, 12
	c := &Client{requested: exitChangeEvidenceSelection(t, current), exitChange: next}
	replacement := exitChangeEvidenceSelection(t, next)
	source := exitChangeEvidenceSource{finished: make(chan struct{})}
	c.SetReconciler(exitChangeEvidenceReader(&source))
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	requested := current
	check := func(step string, report kernel.ExitReport, last uint64, want exitRead) {
		t.Helper()
		source.report, source.lastApplied = report, last
		source.changed = make(chan struct{})
		before := source.calls
		got := c.readExit()
		if calls := source.calls - before; calls != 1 {
			t.Fatalf("%s read reports %d times, want once", step, calls)
		}
		want.change, want.report = requested, report
		want.replaced, want.changed, want.finished = c.replaced, source.changed, source.finished
		if got != want {
			t.Fatalf("%s got %+v, want %+v", step, got, want)
		}
	}

	good := kernel.ExitReport{
		Change: current, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: kernel.ExitSwitchHolding,
	}
	failed := good
	failed.RouteError = "route failed"
	check("first failure", failed, 0, exitRead{})
	check("success overwritten before read", failed, current, exitRead{applied: true})
	check("verified", good, current, exitRead{applied: true, settles: true, verified: true})
	check("failed retry", failed, current, exitRead{applied: true})
	check("recovered", good, current, exitRead{applied: true, settles: true, verified: true})

	unverified := good
	unverified.SwitchError = "switch failed"
	check("switch failure", unverified, current, exitRead{applied: true})
	unverified.SwitchError, unverified.OtherError = "", "other failure"
	check("other failure", unverified, current, exitRead{applied: true, settles: true})

	blocked := good
	blocked.Blocked, blocked.AdoptionError = next, "refused"
	check("other request refused", blocked, current, exitRead{applied: true, settles: true, verified: true})
	blocked.Blocked = current
	check("current request blocked", blocked, current, exitRead{applied: true})
	blocked.Blocked = 0
	check("error without blocked request", blocked, current, exitRead{applied: true, settles: true})
	blocked.Blocked, blocked.AdoptionError = next, ""
	check("blocked request without error", blocked, current, exitRead{applied: true, settles: true})

	check("missing application", good, 0, exitRead{settles: true})
	check("different application", good, next, exitRead{settles: true})
	other := good
	other.Change = 0
	check("unstamped report", other, current, exitRead{applied: true})
	other.Change = next
	check("different report", other, current, exitRead{applied: true})
	check("restored request", good, current, exitRead{applied: true, settles: true, verified: true})

	c.acceptExit(replacement)
	requested = next
	check("old success after replacement", good, current, exitRead{})
	check("new report with old application", other, current, exitRead{settles: true})
	check("old report with new application", good, next, exitRead{applied: true})
	check("new success", other, next, exitRead{applied: true, settles: true, verified: true})
	stopped := other
	stopped.Stopped = true
	check("stopped", stopped, next, exitRead{applied: true, emptied: true})
	stopped.OtherError = "a rule stayed"
	check("stopped with something left", stopped, next, exitRead{applied: true})
	stopped.OtherError = ""
	stopped.Outdated = true
	check("stopped before a start", stopped, next, exitRead{applied: true})
	outdated := other
	outdated.Outdated = true
	check("success before a stop", outdated, next, exitRead{applied: true})
	check("success behind it", other, next, exitRead{applied: true, settles: true, verified: true})
}
