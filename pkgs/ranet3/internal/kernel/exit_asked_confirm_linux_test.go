// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

type askedConfirmRead struct {
	trigger, fault string
	writes         int
}

type askedConfirmPlatform struct {
	*sourcedTransactionPlatform
	switcher
	r     *Reconciler
	reads []askedConfirmRead
}

func (p *askedConfirmPlatform) readFallback(sets fallbackSets) (fallbackRead, error) {
	read, err := p.switcher.readFallback(sets)
	p.reads = append(p.reads, askedConfirmRead{p.r.trigger, read.fault, p.ordinary.fallbackWrites})
	return read, err
}

func TestExitAskedConfirm(t *testing.T) {
	synctest.Test(t, askedConfirmRun)
}

func askedConfirmRun(t *testing.T) {
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	p := &askedConfirmPlatform{
		sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform),
		switcher:                   fake,
		r:                          r,
	}
	r.use(p)
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read

	table := r.Table().WithMode(&ExitMode{Fallback: FallbackNone})
	table.Reconcile = schema.Duration(64 * minRetryInterval)
	table.change = 3
	answer := owedTable(t, r, table)
	if err := answered(t, "initial switch", answer); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	report, last, changed, finished := r.ExitReports()
	if !report.Verified(3, true) || report.Switch != ExitSwitchHolding || last != 3 || r.Table().change != 3 {
		t.Fatalf("initial report %+v, last applied %d, confirmed %d", report, last, r.Table().change)
	}

	passes := p.passes.Load()
	writes := fake.fallbackWrites
	deletes := fake.fallbackDeletes
	spoil := func(fault string) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		p.reads = nil
		fake.spoiled = fault
		if fault != "" {
			fake.fallback = nil
		}
	}
	quiet := func(d time.Duration) {
		t.Helper()
		<-time.After(d)
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("the loop stopped before the sweep")
		case <-changed:
			t.Fatalf("unexpected publication within %v", d)
		default:
		}
		if got := p.passes.Load(); got != passes {
			t.Fatalf("within %v, passes went from %d to %d", d, passes, got)
		}
	}
	settled := func(trigger, fault string) {
		t.Helper()
		synctest.Wait()
		got, applied, next, _ := r.ExitReports()
		select {
		case <-changed:
		default:
			t.Fatalf("no publication for %s of change %d, latest %+v", trigger, table.change, got)
		}
		passes++
		if next == changed || p.passes.Load() != passes || r.activeReload != nil {
			t.Fatalf("want one settled %s on pass %d, got %d passes and report %+v", trigger, passes, p.passes.Load(), got)
		}
		changed = next
		want := ExitReport{
			Change: table.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Asked: true, Switch: ExitSwitchHolding,
		}
		state := FallbackHolding
		reads := []askedConfirmRead{{trigger, "", writes}}
		if fault != "" {
			want.Switch, want.SwitchError = ExitSwitchNotHolding, fault
			state = FallbackNotHolding
			reads = []askedConfirmRead{{trigger, "its chains are missing", writes}, {trigger, fault, writes + 1}}
			writes++
		}
		if !slices.Equal(p.reads, reads) || fake.fallbackWrites != writes || fake.fallbackDeletes != deletes {
			t.Fatalf("%s reads %v, writes %d, deletes %d, want %v, %d, %d", trigger, p.reads, fake.fallbackWrites, fake.fallbackDeletes, reads, writes, deletes)
		}
		stats := r.Stats()
		if stats.Err != "" || stats.Exit == nil || stats.Exit.Fallback == nil {
			t.Fatalf("%s returned %q with exit %+v", trigger, stats.Err, stats.Exit)
		}
		if status := stats.Exit.Fallback; status.State != state || status.Fault != fault {
			t.Fatalf("%s switch %s with %q, want %s with %q", trigger, status.State, status.Fault, state, fault)
		}
		if got != want || applied != table.change || r.Table().change != table.change ||
			!got.Applied(table.change) || got.Verified(table.change, true) != (fault == "") {
			t.Fatalf("%s published %+v, last applied %d, confirmed %d, want %+v", trigger, got, applied, r.Table().change, want)
		}
	}
	confirm := func(change uint64, fault string) {
		t.Helper()
		table.change = change
		spoil(fault)
		answer := askedConfirmTrial(t, r, p, table)
		settled("reload", fault)
		select {
		case err, ok := <-answer:
			if !ok || err != nil {
				t.Fatalf("change %d got reply %v, present %t, want a nil reply", change, err, ok)
			}
		default:
			t.Fatalf("confirmed change %d has no reply", change)
		}
	}
	retry := func(delay time.Duration, fault string) {
		t.Helper()
		quiet(delay - time.Nanosecond)
		spoil(fault)
		<-time.After(time.Nanosecond)
		settled("retry", fault)
	}

	confirm(2, "output chain differs")
	retry(minRetryInterval, "fallback chain differs")
	retry(2*minRetryInterval, "routed chain differs")
	retry(4*minRetryInterval, "output rule differs")

	// The next confirmation must replace the pending retry and keep its backoff.
	quiet(8*minRetryInterval - time.Nanosecond)
	confirm(1, "fallback rule differs")
	retry(16*minRetryInterval, "")
	quiet(table.Reconcile.Duration() - 16*minRetryInterval - time.Nanosecond)
}

func askedConfirmTrial(t *testing.T, r *Reconciler, p *askedConfirmPlatform, table Table) <-chan error {
	t.Helper()
	before, last, changed, _ := r.ExitReports()
	release := make(chan struct{})
	defer close(release)
	reached := false
	retire := func() error {
		reached = true
		<-release
		return nil
	}
	p.failRetire.Store(&retire)
	defer p.failRetire.Store(nil)
	answer := owedTable(t, r, table)
	synctest.Wait()
	if !reached || r.activeReload != answer || r.table.change != table.change || len(p.reads) != 2 {
		t.Fatalf("change %d did not reach retirement after the switch reread, reads %v", table.change, p.reads)
	}
	select {
	case <-changed:
		t.Fatalf("change %d signaled before confirmation", table.change)
	case err := <-answer:
		t.Fatalf("change %d replied before confirmation with %v", table.change, err)
	default:
	}
	got, applied, next, _ := r.ExitReports()
	if got != before || applied != last || next != changed || r.Table().change != last {
		t.Fatalf("trial %d changed report %+v or history %d before confirmation, got %+v and %d", table.change, before, last, got, applied)
	}
	return answer
}
