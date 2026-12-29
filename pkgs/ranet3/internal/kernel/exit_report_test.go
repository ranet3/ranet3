// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

func TestExitReportJudgment(t *testing.T) {
	check := func(name string, r ExitReport, change uint64, asked, applied, verified bool) {
		t.Helper()
		if got := r.Applied(change); got != applied {
			t.Errorf("%s, Applied(%d) = %t, want %t for %+v", name, change, got, applied, r)
		}
		if got := r.Verified(change, asked); got != verified {
			t.Errorf("%s, Verified(%d, %t) = %t, want %t for %+v", name, change, asked, got, verified, r)
		}
	}

	holding := ExitReport{
		Change: 1, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: "holding",
	}
	deleted := ExitReport{
		Change: 1, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: false, Switch: "deleted",
	}

	zero := holding
	zero.Change = 0
	later := deleted
	later.Change = 3
	stopped := holding
	stopped.Stopped = true
	unjudged := holding
	unjudged.Judged = false
	noRoutes := holding
	noRoutes.RoutesJudged = false
	pending := holding
	pending.RoutePending = "missing tun listing"
	noRules := holding
	noRules.RulesJudged = false
	noSwitch := deleted
	noSwitch.Switch = ExitSwitchNotAttempted

	for _, tc := range []struct {
		name              string
		report            ExitReport
		change            uint64
		asked             bool
		applied, verified bool
	}{
		{"empty report", ExitReport{}, 0, false, false, false},
		{"matching zero change", zero, 0, true, false, false},
		{"missing report change", zero, 1, true, false, false},
		{"zero request", holding, 0, true, false, false},
		{"newer request", holding, 2, true, false, false},
		{"older request", later, 1, false, false, false},
		{"stopped", stopped, 1, true, false, false},
		{"unjudged exit with earlier status", unjudged, 1, true, false, false},
		{"routes skipped", noRoutes, 1, true, false, false},
		{"pending routes marked judged", pending, 1, true, false, false},
		{"required rules skipped", noRules, 1, true, false, false},
		{"switch in place", holding, 1, true, true, true},
		{"switch gone", deleted, 1, false, true, true},
		{"later change without an exit", later, 3, false, true, true},
		{"platform without a switch", noSwitch, 1, false, true, false},
	} {
		check(tc.name, tc.report, tc.change, tc.asked, tc.applied, tc.verified)
	}

	for name, tc := range map[string]struct {
		edit  func(*ExitReport)
		ruled bool
	}{
		"whole":              {func(*ExitReport) {}, true},
		"a route failed":     {func(r *ExitReport) { r.RouteError = "write failed" }, true},
		"no route judged":    {func(r *ExitReport) { r.RoutesJudged = false }, true},
		"a route pending":    {func(r *ExitReport) { r.RoutePending = "missing tun listing" }, true},
		"a rule failed":      {func(r *ExitReport) { r.RuleError = "write failed" }, false},
		"no rule judged":     {func(r *ExitReport) { r.RulesJudged = false }, false},
		"no exit judged":     {func(r *ExitReport) { r.Judged = false }, false},
		"stopped":            {func(r *ExitReport) { r.Stopped = true }, false},
		"another table":      {func(r *ExitReport) { r.Change = 2 }, false},
		"a table not taken":  {func(r *ExitReport) { r.Blocked = 1 }, false},
		"a table without id": {func(r *ExitReport) { r.Change = 0 }, false},
	} {
		r := deleted
		tc.edit(&r)
		if got := r.Ruled(1); got != tc.ruled {
			t.Errorf("%s, Ruled(1) = %t, want %t for %+v", name, got, tc.ruled, r)
		}
	}

	for _, tc := range []struct {
		result        ExitSwitch
		with, without bool
	}{
		{"holding", true, false},
		{"passing", true, false},
		{"not holding", false, false},
		{"deleted", false, true},
		{"deletion failed", false, false},
		{"kept for a newer table", false, false},
		{"not attempted", false, false},
		{"", false, false},
		{"unexpected", false, false},
	} {
		r := holding
		r.Switch = tc.result
		check("switch requested", r, 1, true, true, tc.with)
		check("caller expects absence", r, 1, false, true, false)
		r.Asked = false
		check("no switch requested", r, 1, false, true, tc.without)
		check("caller expects switch", r, 1, true, true, false)

		r.AskedKnown = false
		check("unknown request with clear bit", r, 1, false, true, false)
		check("unknown request when switch expected", r, 1, true, true, false)
		r.Asked = true
		check("unknown request when absence expected", r, 1, false, true, false)
		check("unknown request with set bit", r, 1, true, true, false)
	}

	for _, tc := range []struct {
		name              string
		blocked           uint64
		failure           string
		change            uint64
		applied, verified bool
	}{
		{"change 2 blocked over 1", 2, "cannot stand", 1, true, true},
		{"change 3 blocked over 1", 3, "cannot stand", 1, true, true},
		{"blocked owner", 2, "cannot stand", 2, false, false},
		{"unrelated owner", 2, "cannot stand", 3, false, false},
		{"settled owner blocked", 1, "cannot stand", 1, false, false},
		{"settled owner blocked without error", 1, "", 1, false, false},
		{"blocked owner without error", 2, "", 1, true, false},
		{"adoption error without owner", 0, "cannot stand", 1, true, false},
	} {
		r := holding
		r.Blocked, r.AdoptionError = tc.blocked, tc.failure
		check(tc.name, r, tc.change, true, tc.applied, tc.verified)
	}

	later.Blocked, later.AdoptionError = 2, "cannot stand"
	check("blocked identity below settled identity", later, 3, false, true, true)

	for _, failure := range []string{"write failed", exitFailure(errors.New(""))} {
		r := holding
		r.RouteError = failure
		check("route failure", r, 1, true, false, false)
		r = holding
		r.RuleError = failure
		check("rule failure", r, 1, true, false, false)
		r = holding
		r.OtherError = failure
		check("other failure", r, 1, true, true, false)
		r = holding
		r.SwitchError = failure
		check("switch failure despite holding", r, 1, true, true, false)
		r.Switch = "passing"
		check("switch failure despite passing", r, 1, true, true, false)
		r = deleted
		r.OtherError = failure
		check("address listing failed with mode off", r, 1, false, true, false)
		r = deleted
		r.SwitchError = failure
		check("switch failure despite deletion", r, 1, false, true, false)
		r = deleted
		r.Blocked, r.AdoptionError = 2, failure
		check("failed adoption of another table", r, 1, false, true, true)
	}
}

// Where the switch is asked for, a change settles by its routes, its rules and
// the whole switch, and else by its routes and rules, with nothing left of a
// refused table. No other step counts.
func TestExitReportSettlesByWhatTheChangeNeeds(t *testing.T) {
	for _, tc := range []struct {
		name            string
		edit            func(*ExitReport)
		asked, notAsked bool
	}{
		{"the switch holds", func(*ExitReport) {}, true, true},
		{"it passes", func(r *ExitReport) { r.Switch = ExitSwitchPassing }, true, true},
		{"it does not hold", func(r *ExitReport) { r.Switch = ExitSwitchNotHolding }, false, true},
		{"it was not attempted", func(r *ExitReport) { r.Switch = ExitSwitchNotAttempted }, false, true},
		{"it was deleted", func(r *ExitReport) { r.Switch = ExitSwitchDeleted }, false, true},
		{"it was kept for a newer table", func(r *ExitReport) { r.Switch = ExitSwitchKeptForNewerTable }, false, true},
		{"its result is unknown", func(r *ExitReport) { r.Switch = "" }, false, true},
		{"its write failed", func(r *ExitReport) { r.SwitchError = "refused" }, false, true},
		{"the table asked for none", func(r *ExitReport) { r.Asked = false }, false, true},
		{"what the table asked for is unknown", func(r *ExitReport) { r.AskedKnown = false }, false, true},
		{"another step failed", func(r *ExitReport) { r.OtherError = "refused" }, true, true},
		{"a refused table left something", func(r *ExitReport) { r.Left = "an address stayed" }, false, false},
		{"another table could not be adopted", func(r *ExitReport) { r.Blocked, r.AdoptionError = 2, "refused" }, true, true},
		{"its own table could not be adopted", func(r *ExitReport) { r.Blocked, r.AdoptionError = 1, "refused" }, false, false},
		{"a route failed", func(r *ExitReport) { r.RouteError = "refused" }, false, false},
		{"a rule failed", func(r *ExitReport) { r.RuleError = "refused" }, false, false},
		{"the reconciler is stopped", func(r *ExitReport) { r.Stopped = true }, false, false},
		{"it is another change", func(r *ExitReport) { r.Change = 2 }, false, false},
	} {
		r := ExitReport{
			Change: 1, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Asked: true, Switch: ExitSwitchHolding,
		}
		tc.edit(&r)
		if asked, notAsked := r.Settles(1, true), r.Settles(1, false); asked != tc.asked || notAsked != tc.notAsked {
			t.Errorf("%s: the change settles %t with the switch asked for and %t without, want %t and %t", tc.name, asked, notAsked, tc.asked, tc.notAsked)
		}
	}
}

func TestExitReportFailure(t *testing.T) {
	if got := exitFailure(nil); got != "" {
		t.Errorf("exitFailure(nil) = %q, want empty text", got)
	}
	if exitFailure(errors.New("")) == "" {
		t.Error("exitFailure lost an error with empty text")
	}

	const message = "route write failed\n"
	text := (message + strings.Repeat("x", 4096))[:len(message)]
	got := exitFailure(errors.New(text))
	if got != message {
		t.Errorf("exitFailure returned %q, want %q", got, message)
	} else if unsafe.StringData(got) == unsafe.StringData(text) {
		t.Error("exitFailure retained the original backing string")
	}
}

func TestExitReportHistory(t *testing.T) {
	applied := ExitReport{
		Change: 7, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: "holding",
	}
	failed := applied
	failed.RouteError = "route write failed"

	stopped := ExitReport{Change: 1, Stopped: true, Switch: "not attempted"}
	blocked := applied
	blocked.Change = 1
	blocked.Blocked, blocked.AdoptionError = 2, "switch write failed"
	retry := blocked
	retry.RuleError = "rule write failed"
	newer := blocked
	newer.Blocked, newer.AdoptionError = 3, "switch read failed"
	uncleared := ExitReport{
		Change: 3, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Switch: "deletion failed", SwitchError: "switch deletion failed",
	}

	closed := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case _, ok := <-ch:
			if ok {
				t.Fatal("previous change signal received a value instead of closing")
			}
		default:
			t.Fatal("previous change signal stayed open")
		}
	}

	type turn struct {
		report ExitReport
		last   uint64
	}
	for _, history := range [][]turn{
		{{failed, 0}},
		{{applied, 7}, {failed, 7}, {failed, 7}},
		{{applied, 7}, {stopped, 7}, {retry, 7}, {blocked, 1}, {newer, 1}, {uncleared, 3}},
	} {
		r, _, _ := harness(t, Table{})
		finished := r.finished
		read := func(want turn) (<-chan struct{}, <-chan struct{}) {
			t.Helper()
			got, last, changed, done := r.ExitReports()
			if got != want.report || last != want.last {
				t.Fatalf("got report %+v and last applied %d, want %+v and %d", got, last, want.report, want.last)
			}
			if finished == nil || done != finished || r.finished != finished {
				t.Fatal("exit report lost the original finished signal")
			}
			if changed == nil || changed == finished {
				t.Fatal("exit report needs a separate change signal")
			}

			got.Stopped = !got.Stopped
			again, lastAgain, late, end := r.ExitReports()
			if again.Stopped == got.Stopped {
				t.Fatal("editing a copy changed the stored report")
			}
			if again != want.report || lastAgain != last || late != changed || end != finished {
				t.Fatal("successive exit report reads disagree")
			}
			select {
			case <-changed:
				t.Fatal("current change signal is ready")
			case <-finished:
				t.Fatal("finished is ready before Run")
			default:
			}
			return changed, late
		}

		first, late := read(turn{})
		for _, next := range history {
			r.publishExit(next.report)
			closed(first)
			current, other := read(next)
			if current == first {
				t.Fatal("publication reused the previous change signal")
			}
			closed(late)
			first, late = current, other
		}
	}
}

func TestExitReportFinished(t *testing.T) {
	r, _, _ := harness(t, Table{})
	report, last, changed, finished := r.ExitReports()
	if report != (ExitReport{}) || last != 0 {
		t.Fatalf("got initial report %+v and last applied %d, want zero values", report, last)
	}
	if changed == nil || finished == nil || finished != r.finished || changed == finished {
		t.Fatal("invalid initial exit report signals")
	}
	select {
	case <-changed:
		t.Fatal("changed is ready before Run")
	case <-finished:
		t.Fatal("finished is ready before Run")
	default:
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case _, ok := <-finished:
		if ok {
			t.Fatal("finished received a value instead of closing")
		}
	default:
		t.Fatal("Run returned with finished open")
	}

	got, applied, next, done := r.ExitReports()
	if got != report || applied != last || next != changed || done != finished || r.finished != finished {
		t.Fatal("shutdown replaced the initial exit report or its signals")
	}
	select {
	case <-changed:
		t.Fatal("shutdown woke a reader on changed")
	default:
	}
}

func TestExitReportConcurrent(t *testing.T) {
	const (
		readers = 4
		bursts  = 16
		pairs   = 64
	)
	r, _, _ := harness(t, Table{})
	finished := r.finished

	type snapshot struct {
		report            ExitReport
		lastApplied       uint64
		changed, finished <-chan struct{}
	}
	read := func() snapshot {
		report, last, changed, finished := r.ExitReports()
		return snapshot{report, last, changed, finished}
	}

	var previous <-chan struct{}
	publish := func(want *snapshot) {
		r.publishExit(want.report)
		got := read()
		// Only the writer can advance the report, so its read identifies the signal.
		want.changed = got.changed
		if got != *want {
			t.Errorf("writer read %+v, want %+v", got, *want)
		}
		if got.changed == nil || got.changed == finished {
			t.Errorf("change %d has no separate signal", want.report.Change)
		}
		select {
		case <-got.changed:
			t.Errorf("change %d already signaled", want.report.Change)
		default:
		}
		if previous != nil {
			select {
			case _, ok := <-previous:
				if ok {
					t.Errorf("change %d sent on the previous signal", want.report.Change)
				}
			default:
				t.Errorf("change %d left the previous signal open", want.report.Change)
			}
		}
		previous = got.changed
	}

	for burst := range bursts {
		var want [2 * pairs]snapshot
		first := uint64(burst*len(want) + 1)
		// Only the first change of each pair applies. Each blocks a different successor.
		for i := range pairs {
			id := first + uint64(2*i)
			applied := ExitReport{
				Change: id, Judged: true, RoutesJudged: true, RulesJudged: true,
				AskedKnown: true, Asked: true, Switch: "holding",
				Blocked: id + 1, AdoptionError: "adoption failed",
			}
			failed := ExitReport{
				Change: id + 1, Judged: true, RoutesJudged: true, RulesJudged: true,
				AskedKnown: true, Switch: "deleted", RouteError: "route failed",
				Blocked: id + 2, AdoptionError: "adoption failed",
			}
			want[2*i] = snapshot{report: applied, lastApplied: id, finished: finished}
			want[2*i+1] = snapshot{report: failed, lastApplied: id, finished: finished}
		}

		publish(&want[0])
		var seen [readers][len(want) + 2]snapshot
		var ready, done sync.WaitGroup
		ready.Add(readers)
		done.Add(readers)
		start, end := make(chan struct{}), make(chan struct{})
		for i := range seen {
			samples := seen[i][:]
			go func() {
				defer done.Done()
				samples[0] = read()
				ready.Done()
				<-start
				for j := 1; j < len(samples)-1; j++ {
					samples[j] = read()
				}
				<-end
				samples[len(samples)-1] = read()
			}()
		}
		ready.Wait()
		close(start)
		for i := 1; i < len(want); i++ {
			publish(&want[i])
		}
		close(end)
		done.Wait()

		last := first + uint64(len(want)-1)
		for i := range seen {
			samples := seen[i][:]
			a, b := samples[0].report.Change, samples[len(samples)-1].report.Change
			if a != first || b != last {
				t.Fatalf("reader %d saw changes %d and %d at the barriers, want %d and %d", i, a, b, first, last)
			}
			// Only this sequence assigns identities in publication order.
			earliest := first
			for j, got := range samples {
				id := got.report.Change
				if id < earliest || id > last {
					t.Fatalf("reader %d sample %d saw change %d, want %d through %d", i, j, id, earliest, last)
				}
				if got != want[id-first] {
					t.Fatalf("reader %d sample %d got %+v, want %+v", i, j, got, want[id-first])
				}
				earliest = id
			}
		}
	}
}
