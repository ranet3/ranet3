// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

type orderConfirmedPlatform struct {
	*sourcedTransactionPlatform
	switcher
	observe, remove chan struct{}
	trigger         string
	observed, calls int
}

func (p *orderConfirmedPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	status, err := p.sourcedTransactionPlatform.sourcedObserved(r, routes)
	if err == nil && p.observe != nil {
		p.ordinary.mu.Lock()
		p.trigger = r.trigger
		p.observed++
		p.ordinary.mu.Unlock()
		<-p.observe
	}
	return status, err
}

func (p *orderConfirmedPlatform) deleteFallback() error {
	p.ordinary.mu.Lock()
	p.calls++
	p.ordinary.mu.Unlock()
	if p.remove != nil {
		<-p.remove
	}
	return p.switcher.deleteFallback()
}

func (p *orderConfirmedPlatform) counts() (observed, calls int) {
	p.ordinary.mu.Lock()
	defer p.ordinary.mu.Unlock()
	return p.observed, p.calls
}

func TestExitOrderConfirmedRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		orderConfirmedRun(t, nil)
	})
}

func TestExitOrderConfirmedDeletionFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		orderConfirmedRun(t, errors.New("switch deletion refused"))
	})
}

func orderConfirmedRun(t *testing.T, failure error) {
	t.Helper()
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	p := &orderConfirmedPlatform{
		sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform),
		switcher:                   fake,
	}
	r.use(p)
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read

	held := r.Table().WithMode(&ExitMode{Fallback: FallbackNone})
	held.Reconcile = schema.Duration(64 * minRetryInterval)
	held.change = 3
	if err := answered(t, "initial switch", owedTable(t, r, held)); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	before, last, changed, finished := r.ExitReports()
	_, initialCalls := p.counts()
	if held.Sourced == nil || r.Table().change != held.change || last != held.change ||
		!before.Verified(held.change, true) || before.Switch != ExitSwitchHolding ||
		fake.fallback == nil || r.fallbackClear || initialCalls != 0 {
		t.Fatalf("initial report %+v, last applied %d, deletion calls %d", before, last, initialCalls)
	}
	passes, writes, deletes := p.passes.Load(), fake.fallbackWrites, fake.fallbackDeletes
	table := held.WithMode(nil)
	table.change = 2
	sweep := time.Now().Add(table.Reconcile.Duration())
	answer := orderConfirmedStall(t, r, p, table, failure)
	synctest.Wait()
	fake.mu.Lock()
	fake.failFallback = nil
	fake.mu.Unlock()

	settled := func(trigger string, attempts int, fault error) {
		t.Helper()
		select {
		case <-changed:
		default:
			t.Fatalf("missing publication on %s", trigger)
		}
		got, applied, next, _ := r.ExitReports()
		want := ExitReport{
			Change: table.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: ExitSwitchDeleted,
		}
		if fault != nil {
			want.Switch, want.SwitchError = ExitSwitchDeletionFailed, fault.Error()
		} else {
			deletes++
		}
		if next == changed || got != want || applied != table.change || !got.Applied(table.change) ||
			got.Verified(table.change, false) != (fault == nil) || got.Verified(table.change, true) {
			t.Fatalf("%s published %+v, last applied %d, want %+v and %d", trigger, got, applied, want, table.change)
		}
		changed = next
		// On retry, Run sets r.trigger before taking this lock at observation and clearing the switch.
		p.ordinary.mu.Lock()
		defer p.ordinary.mu.Unlock()
		if r.Table().change != table.change || r.table.change != table.change || p.trigger != trigger || r.Stats().Err != "" {
			t.Fatalf("%s left change %d in force, running %d on %q with error %q",
				trigger, r.Table().change, r.table.change, p.trigger, r.Stats().Err)
		}
		if r.activeReload != nil || r.owed.Load() != nil || len(answer) != 0 || r.clearDone != nil {
			t.Fatalf("%s left a pending reload, extra answer or unfinished deletion", trigger)
		}
		if p.passes.Load() != passes+int64(attempts) || p.observed != attempts || p.calls != attempts {
			t.Fatalf("%s ran %d passes, %d observations and %d deletions, want %d each",
				trigger, p.passes.Load()-passes, p.observed, p.calls, attempts)
		}
		clear := fault == nil
		if fake.fallbackWrites != writes || fake.fallbackDeletes != deletes || (fake.fallback == nil) != clear || r.fallbackClear != clear {
			t.Fatalf("%s left switch present %t, cached clear %t, writes %d, deletes %d",
				trigger, fake.fallback != nil, r.fallbackClear, fake.fallbackWrites, fake.fallbackDeletes)
		}
	}
	quiet := func(d time.Duration) {
		t.Helper()
		count := p.passes.Load()
		_, calls := p.counts()
		<-time.After(d)
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("loop stopped before the sweep")
		case <-changed:
			t.Fatalf("unexpected publication within %v", d)
		default:
		}
		_, got := p.counts()
		if p.passes.Load() != count || got != calls {
			t.Fatalf("unexpected pass or deletion within %v", d)
		}
	}

	settled("reload", 1, failure)
	if failure != nil {
		quiet(minRetryInterval - time.Nanosecond)
		<-time.After(time.Nanosecond)
		synctest.Wait()
		settled("retry", 2, nil)
	}
	quiet(time.Until(sweep) - time.Nanosecond)
}

func orderConfirmedStall(t *testing.T, r *Reconciler, p *orderConfirmedPlatform, table Table, failure error) <-chan error {
	t.Helper()
	before, last, changed, _ := r.ExitReports()
	unpublished := func() {
		t.Helper()
		select {
		case <-changed:
			t.Fatal("exit report signaled before deletion returned")
		default:
		}
		if got, applied, next, _ := r.ExitReports(); got != before || applied != last || next != changed {
			t.Fatalf("pending deletion changed exit report to %+v and last applied to %d", got, applied)
		}
	}

	// The next observation must differ from the last published status to signal a change.
	r.publishSourced(SourcedStatus{State: "failing", Error: "previous observation failed"})
	sourced := *r.sourcedChanged.Load()
	select {
	case <-sourced:
	default:
	}
	p.observe = make(chan struct{})
	resume := sync.OnceFunc(func() { close(p.observe) })
	p.remove = make(chan struct{})
	defer close(p.remove)
	defer resume()
	answer := owedTable(t, r, table)
	synctest.Wait()
	trial := r.judgedReload
	observed, calls := p.counts()
	if observed != 1 || calls != 0 || trial == nil || trial.done != answer || r.activeReload != answer ||
		r.owed.Load() != trial || trial.outcome.Load() != tableTaken || !r.judging ||
		r.table.change != table.change || r.Table().change != last {
		t.Fatalf("change %d was not tentative at observation, observations %d, deletion calls %d", table.change, observed, calls)
	}
	unpublished()
	select {
	case err := <-answer:
		t.Fatalf("answered during observation with %v", err)
	case <-sourced:
		t.Fatal("published sourced status during observation")
	default:
	}

	resume()
	synctest.Wait()
	_, calls = p.counts()
	if calls != 1 || p.ordinary.fallback == nil {
		t.Fatalf("want one stalled deletion with the switch still present, got %d calls", calls)
	}
	if !r.ending.TryLock() {
		t.Fatal("deletion held the ending lock")
	}
	r.ending.Unlock()
	current := r.Table()
	if trial.outcome.Load() != tableConfirmed || current.change != table.change || current.Mode() != nil || current.Sourced == nil {
		t.Fatalf("deletion preceded commitment of change %d, in force %d, outcome %d", table.change, current.change, trial.outcome.Load())
	}
	if r.judging || r.owed.Load() != nil || r.activeReload != nil || r.judgedReload != nil ||
		r.reloadPrevious != nil || r.reloadState != nil || r.sourcedTentative != nil {
		t.Fatal("deletion began with the reload still under judgment")
	}
	select {
	case <-sourced:
	default:
		t.Fatal("deletion preceded publication of the sourced status")
	}
	if len(answer) != 1 {
		t.Fatal("confirmed reply was not buffered before deletion")
	}
	if err, ok := <-answer; !ok || err != nil {
		t.Fatalf("confirmed reply %v, present %t, want nil", err, ok)
	}
	unpublished()

	next := table
	next.change = 1
	reply, err := r.SetTable(next, r.rt.Overlay, r.rt.Announced)
	if reply != nil || err == nil || err.Error() != "kernel: cannot accept cap.table during kill switch deletion" ||
		r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatalf("offer during deletion got reply channel %t and error %v", reply != nil, err)
	}
	p.ordinary.failFallback = failure
	return answer
}
