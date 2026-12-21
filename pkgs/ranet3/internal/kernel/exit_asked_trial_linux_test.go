// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

type askedTrialSwitch struct {
	switcher
	calls []string
}

func (s *askedTrialSwitch) readFallback(sets fallbackSets) (fallbackRead, error) {
	read, err := s.switcher.readFallback(sets)
	s.calls = append(s.calls, "read("+read.fault+")")
	return read, err
}

func (s *askedTrialSwitch) writeFallback(sets fallbackSets, remake bool) error {
	s.calls = append(s.calls, "write")
	return s.switcher.writeFallback(sets, remake)
}

func TestExitAskedTrial(t *testing.T) {
	for _, tc := range []struct{ name, fault string }{
		{"clean restoration", ""},
		{"fault on restoration", "restored chains differ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				askedTrialRun(t, tc.fault)
			})
		})
	}
}

func askedTrialRun(t *testing.T, restoreFault string) {
	const (
		earlierFault = "earlier chains differ"
		trialFault   = "trial chains differ"
	)
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	p := r.plat.(*sourcedTransactionPlatform)
	sw := &askedTrialSwitch{switcher: fake}
	r.sw = sw
	r.rt.Sessions = func() int { return 1 }

	current := r.Table().WithMode(&ExitMode{Fallback: FallbackNone})
	current.change = 1
	trial := current
	trial.change = 2
	current.Reconcile *= 4
	_, _, changed, finished := r.ExitReports()
	passes := p.passes.Load()

	// Retirement follows the switch reread and rule pass, before confirmation.
	resume := make(chan struct{})
	t.Cleanup(func() { close(resume) })
	retire := func() error {
		<-resume
		return nil
	}
	p.failRetire.Store(&retire)
	advance := func() {
		t.Helper()
		select {
		case resume <- struct{}{}:
		default:
			t.Fatal("the pass did not reach retirement")
		}
	}
	atRetirement := func(table Table, trigger, fault string) {
		t.Helper()
		synctest.Wait()
		passes++
		if p.passes.Load() != passes || r.trigger != trigger || r.table.change != table.change || r.table.Sourced == nil {
			t.Fatalf("sourced pass %d on %s for %d, want %d on %s for %d", p.passes.Load(), r.trigger, r.table.change, passes, trigger, table.change)
		}
		if r.table.Reconcile != table.Reconcile {
			t.Fatalf("%s sweep %s, want %s", trigger, r.table.Reconcile.Duration(), table.Reconcile.Duration())
		}
		if _, _, next, _ := r.ExitReports(); next != changed {
			t.Fatalf("%s published before the pass finished", trigger)
		}
		state := FallbackHolding
		calls := []string{"read()"}
		if fault != "" {
			state = FallbackNotHolding
			calls = []string{"read(" + fault + ")", "write", "read(" + fault + ")"}
		} else if trigger == "reload" {
			calls = []string{"read(its chains are missing)", "write", "read()"}
		}
		if !slices.Equal(sw.calls, calls) || fake.fallbackDeletes != 0 {
			t.Fatalf("%s switch calls %q and %d deletes, want %q and no deletes", trigger, sw.calls, fake.fallbackDeletes, calls)
		}
		sw.calls = nil
		if !r.switchAsked || r.exitStatus == nil || r.exitStatus.Fallback == nil {
			t.Fatalf("%s did not judge a requested switch", trigger)
		}
		if got := r.exitStatus.Fallback; got.State != state || got.Fault != fault {
			t.Fatalf("%s switch %s with %q, want %s with %q", trigger, got.State, got.Fault, state, fault)
		}
	}
	settle := func(trigger, fault string) {
		t.Helper()
		advance()
		synctest.Wait()
		report, last, next, _ := r.ExitReports()
		select {
		case <-changed:
		default:
			t.Fatalf("%s did not publish a report", trigger)
		}
		want := ExitReport{
			Change: current.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Asked: true, Switch: ExitSwitchHolding,
		}
		if fault != "" {
			want.Switch, want.SwitchError = ExitSwitchNotHolding, fault
		}
		if report != want || next == changed || last != current.change || r.Table().change != current.change || r.Stats().Err != "" {
			t.Fatalf("%s published %+v, last applied %d, confirmed %d, pass error %q, want %+v", trigger, report, last, r.Table().change, r.Stats().Err, want)
		}
		if !report.Applied(current.change) || report.Applied(trial.change) || report.Verified(trial.change, true) ||
			report.Verified(current.change, true) != (fault == "") {
			t.Fatalf("%s credited the wrong change or switch in %+v", trigger, report)
		}
		if p.passes.Load() != passes {
			t.Fatalf("%s started another pass immediately", trigger)
		}
		changed = next
	}
	checkReply := func(what string, answer <-chan error, want error) {
		t.Helper()
		if len(answer) != 1 {
			t.Fatalf("%s settled without its reply", what)
		}
		if got := owedReply(t, r, what, answer); got != want {
			t.Fatalf("%s returned %v, want %v", what, got, want)
		}
	}
	wake := func(delay time.Duration, trigger, fault string) {
		t.Helper()
		<-time.After(delay - time.Nanosecond)
		synctest.Wait()
		if p.passes.Load() != passes {
			t.Fatalf("a pass started before the %s due in %s", trigger, delay)
		}
		select {
		case <-changed:
			t.Fatalf("unexpected publication before %s at %s", trigger, delay)
		case <-finished:
			t.Fatalf("loop stopped before %s", trigger)
		default:
		}
		<-time.After(time.Nanosecond)
		atRetirement(current, trigger, fault)
		settle(trigger, fault)
	}

	initial := owedTable(t, r, current)
	atRetirement(current, "reload", "")
	settle("reload", "")
	checkReply("initial table", initial, nil)
	fake.spoiled = earlierFault
	networkWake(t, r)
	atRetirement(current, "network", earlierFault)
	settle("network", earlierFault)

	// The next doubling must exceed the trial sweep but precede the restored sweep.
	backoff := minRetryInterval
	for 2*backoff <= trial.Reconcile.Duration() {
		wake(backoff, "retry", earlierFault)
		backoff *= 2
	}
	retry := 2 * backoff
	sweep := current.Reconcile.Duration()
	if retry >= sweep {
		t.Fatalf("retry %s must precede the restored sweep %s", retry, sweep)
	}

	fake.spoiled = trialFault
	answer := owedTable(t, r, trial)
	pending := func() {
		t.Helper()
		_, last, _, _ := r.ExitReports()
		if last != current.change || r.Table().change != current.change || r.activeReload != answer || len(answer) != 0 {
			t.Fatalf("%s settled the trial before restoration finished", r.trigger)
		}
	}
	atRetirement(trial, "reload", trialFault)
	pending()
	if !r.LeaveTable(answer) {
		t.Fatal("withdrawal lost before confirmation")
	}
	fake.spoiled = restoreFault
	advance()
	atRetirement(current, "reload restore", restoreFault)
	pending()
	if stats := r.Stats(); stats.Err != "" || stats.Exit == nil || stats.Exit.Fallback == nil || stats.Exit.Fallback.Fault != trialFault {
		t.Fatalf("withdrawn pass recorded error %q and exit %+v, want only the trial fault", stats.Err, stats.Exit)
	}
	fake.spoiled = ""
	settle("reload restore", restoreFault)
	checkReply("withdrawn trial", answer, ErrTableLeft)

	if restoreFault != "" {
		wake(retry, "retry", "")
		sweep -= retry
	}
	wake(sweep, "sweep", "")
}
