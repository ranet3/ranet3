// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

type orderWithdrawnPlatform struct {
	*sourcedTransactionPlatform
	resume  chan struct{}
	trigger atomic.Value
}

func (p *orderWithdrawnPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	status, err := p.sourcedTransactionPlatform.sourcedObserved(r, routes)
	// A retry or sweep overwrites r.trigger before the next resume.
	p.trigger.Store(r.trigger)
	if err == nil && p.resume != nil {
		<-p.resume
	}
	return status, err
}

type orderWithdrawnSwitch struct {
	switcher
	r            *Reconciler
	guardedRetry bool
}

func (s *orderWithdrawnSwitch) deleteFallback() error {
	s.guardedRetry = s.r.trigger == "retry" && s.r.clearDone != nil && s.r.activeReload == nil
	return s.switcher.deleteFallback()
}

func TestExitOrderWithdrawn(t *testing.T) {
	for _, tc := range []struct {
		name           string
		backend, stand bool
	}{
		{"trial stood the switch", true, true},
		{"cached clearance", true, false},
		{"no backend", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				orderWithdrawnRun(t, tc.backend, tc.stand)
			})
		})
	}
}

func orderWithdrawnRun(t *testing.T, backend, stand bool) {
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	p := &orderWithdrawnPlatform{sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform)}
	r.use(p)
	sw := &orderWithdrawnSwitch{switcher: fake, r: r}
	ordinary := ExitSwitchNotAttempted
	if backend {
		r.sw = sw
		ordinary = ExitSwitchDeleted
	} else {
		r.sw = nil
	}
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read

	current := r.Table()
	current.change = 1
	current.Reconcile = schema.Duration(64 * minRetryInterval)
	trial := current
	if stand {
		trial = trial.WithMode(&ExitMode{Fallback: FallbackNone})
	}
	trial.change = 2

	_, _, changed, finished := r.ExitReports()
	passes := p.passes.Load()
	lastTrigger := func() string {
		trigger, _ := p.trigger.Load().(string)
		return trigger
	}
	settled := func(trigger string, result ExitSwitch) {
		t.Helper()
		synctest.Wait()
		report, last, next, _ := r.ExitReports()
		select {
		case <-changed:
		default:
			t.Fatalf("no publication after %s", trigger)
		}
		want := ExitReport{
			Change: current.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: result, StillDeleted: result != ExitSwitchDeleted && r.fallbackClear,
		}
		if report != want || last != current.change || next == changed || r.Table().change != current.change ||
			!report.Applied(current.change) || report.Verified(current.change, false) != (result == ExitSwitchDeleted) {
			t.Fatalf("%s published %+v, last applied %d, confirmed %d, want %+v", trigger, report, last, r.Table().change, want)
		}
		if r.activeReload != nil || lastTrigger() != trigger || p.passes.Load() != passes || r.Stats().Err != "" {
			t.Fatalf("want %s settled on pass %d, got %s on pass %d with error %q", trigger, passes, lastTrigger(), p.passes.Load(), r.Stats().Err)
		}
		changed = next
	}
	reply := func(answer <-chan error, want error) {
		t.Helper()
		if len(answer) != 1 {
			t.Fatalf("%s settled without a reply", lastTrigger())
		}
		if got := owedReply(t, r, lastTrigger(), answer); got != want {
			t.Fatalf("%s replied %v, want %v", lastTrigger(), got, want)
		}
	}

	initial := owedTable(t, r, current)
	passes++
	settled("reload", ordinary)
	reply(initial, nil)
	if r.fallbackClear != backend || fake.fallback != nil || (r.sw != nil) != backend {
		t.Fatalf("initial clearance %t with backend %t and switch present %t", r.fallbackClear, r.sw != nil, fake.fallback != nil)
	}
	writes, deletes := fake.fallbackWrites, fake.fallbackDeletes

	p.resume = make(chan struct{})
	t.Cleanup(func() { close(p.resume) })
	unpublished := func() {
		t.Helper()
		select {
		case <-changed:
			t.Fatalf("unexpected publication during %s", lastTrigger())
		case <-finished:
			t.Fatal("loop stopped before the sweep")
		default:
		}
		if p.passes.Load() != passes || r.Table().change != current.change {
			t.Fatalf("got %d passes with change %d in force, want %d with change %d", p.passes.Load(), r.Table().change, passes, current.change)
		}
	}
	observed := func(trigger string, change uint64, active <-chan error) {
		t.Helper()
		synctest.Wait()
		passes++
		unpublished()
		if r.trigger != trigger || r.table.change != change || r.activeReload != active || len(active) != 0 {
			t.Fatalf("want %s observing change %d with %d in force, got %s on %d with %d replies", trigger, change, current.change, r.trigger, r.table.change, len(active))
		}
	}
	resume := func() {
		t.Helper()
		select {
		case p.resume <- struct{}{}:
		default:
			t.Fatalf("%s did not reach successful observation", r.trigger)
		}
	}

	answer := owedTable(t, r, trial)
	observed("reload", trial.change, answer)
	held := fake.fallback
	if stand {
		writes++
		if r.exitStatus == nil || r.exitStatus.Fallback == nil || r.exitStatus.Fallback.State != FallbackHolding || r.exitStatus.Fallback.Fault != "" {
			t.Fatalf("trial did not verify protection, exit %+v", r.exitStatus)
		}
	}
	if r.switchAsked != stand || (held != nil) != stand {
		t.Fatalf("trial asked %t with switch present %t, want both %t", r.switchAsked, held != nil, stand)
	}
	cached := backend && !stand
	checkSwitch := func() {
		t.Helper()
		if fake.fallback != held || r.fallbackClear != cached || fake.fallbackWrites != writes || fake.fallbackDeletes != deletes {
			t.Fatalf("%s left switch present %t, clearance %t, writes %d, deletes %d, want %t, %t, %d, %d",
				lastTrigger(), fake.fallback != nil, r.fallbackClear, fake.fallbackWrites, fake.fallbackDeletes, held != nil, cached, writes, deletes)
		}
	}
	checkSwitch()
	if !r.LeaveTable(answer) {
		t.Fatal("withdrawal lost after successful trial observation")
	}
	resume()
	observed("reload restore", current.change, answer)
	if r.switchAsked || r.Stats().Err != "" {
		t.Fatalf("restoration asked %t after trial error %q", r.switchAsked, r.Stats().Err)
	}
	checkSwitch()
	resume()
	settled("reload restore", ExitSwitchNotAttempted)
	reply(answer, ErrTableLeft)
	checkSwitch()

	wake := func(delay time.Duration, trigger string) {
		t.Helper()
		<-time.After(delay - time.Nanosecond)
		synctest.Wait()
		unpublished()
		checkSwitch()
		<-time.After(time.Nanosecond)
		observed(trigger, current.change, nil)
		checkSwitch()
		resume()
		settled(trigger, ordinary)
	}
	sweep := current.Reconcile.Duration()
	if stand {
		wake(minRetryInterval, "retry")
		if !sw.guardedRetry {
			t.Fatal("the ordinary retry did not delete under the guard")
		}
		held, cached = nil, true
		deletes++
		checkSwitch()
		sweep -= minRetryInterval
	}
	wake(sweep, "sweep")
	checkSwitch()
}
