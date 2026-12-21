// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitOrderReserved(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend bool
		again   bool
	}{
		{"release", true, false},
		{"second offer", true, true},
		{"no backend", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				orderReservedRun(t, tc.backend, tc.again)
			})
		})
	}
}

func orderReservedRun(t *testing.T, backend, again bool) {
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	p := r.plat.(*sourcedTransactionPlatform)
	sw := &clearCallerSwitch{switcher: fake}
	r.sw = sw
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read

	const (
		sweep  = 64 * minRetryInterval
		window = sweep/2 - time.Nanosecond
	)
	table := r.Table().WithMode(&ExitMode{Fallback: FallbackNone})
	table.Reconcile = schema.Duration(sweep)
	table.change = 1
	if err := answered(t, "initial switch", owedTable(t, r, table)); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	report, last, changed, finished := r.ExitReports()
	held := fake.fallback
	if held == nil || r.fallbackClear || report.Switch != ExitSwitchHolding ||
		!report.Verified(table.change, true) || last != table.change || r.Table().change != table.change {
		t.Fatalf("initial switch present %t, report %+v, last applied %d", held != nil, report, last)
	}
	sw.calls = nil
	if !backend {
		r.sw = nil
	}

	release, wait, err := r.ReserveTable()
	if err != nil || release == nil || wait != nil {
		t.Fatalf("reservation returned release %t, wait %t and error %v", release != nil, wait != nil, err)
	}
	release = sync.OnceFunc(release)
	defer release()

	passes := p.passes.Load()
	published := func(want ExitSwitch) {
		t.Helper()
		synctest.Wait()
		select {
		case <-changed:
		default:
			t.Fatalf("no publication for change %d", table.change)
		}
		got, applied, next, _ := r.ExitReports()
		passes++
		if next == changed || p.passes.Load() != passes || r.trigger != "reload" || r.activeReload != nil || r.next.Load() != nil {
			t.Fatalf("want one settled reload at pass %d, got %d passes on %q", passes, p.passes.Load(), r.trigger)
		}
		changed = next
		expect := ExitReport{
			Change: table.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: want,
		}
		if got != expect || applied != table.change || r.Table().change != table.change ||
			!got.Applied(table.change) || got.Verified(table.change, false) != (want == ExitSwitchDeleted) {
			t.Fatalf("report %+v, last applied %d, confirmed %d, want %+v", got, applied, r.Table().change, expect)
		}
	}
	quiet := func() {
		t.Helper()
		<-time.After(window)
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("loop stopped before the sweep")
		case <-changed:
			t.Fatal("unexpected publication before the sweep")
		default:
		}
		if got := p.passes.Load(); got != passes {
			t.Fatalf("passes went from %d to %d before the sweep", passes, got)
		}
	}
	kept := func() {
		t.Helper()
		if len(sw.calls) != 0 || fake.fallback != held || r.fallbackClear {
			t.Fatalf("switch calls %v, original switch present %t, cached clear %t", sw.calls, fake.fallback == held, r.fallbackClear)
		}
	}
	confirm := func(final bool) {
		t.Helper()
		table.change++
		answer := orderReservedReply(t, r, p, table, final)
		published(ExitSwitchNotAttempted)
		if len(answer) != 1 {
			t.Fatalf("change %d has no buffered reply", table.change)
		}
		if err, ok := <-answer; !ok || err != nil {
			t.Fatalf("change %d got reply %v, present %t", table.change, err, ok)
		}
		if !r.tableReserved || r.parked != nil || r.retryClear != backend || r.clearDone != nil {
			t.Fatalf("confirmed change %d left active %t, parked %t, deferred clear %t", table.change, r.tableReserved, r.parked != nil, r.retryClear)
		}
		orderReservedCompete(t, r)
		quiet()
		kept()
	}

	table.mode = nil
	confirm(false)
	if again {
		confirm(true)
	}
	release()
	synctest.Wait()
	if r.tableReserved || r.parked != nil || r.retryClear || r.clearDone != nil {
		t.Fatal("release left a reservation or pending clear")
	}
	if backend {
		published(ExitSwitchDeleted)
	}
	quiet()
	if !backend {
		kept()
	} else if !slices.Equal(sw.calls, []string{"delete"}) || fake.fallback != nil || !r.fallbackClear {
		t.Fatalf("after release got calls %v, switch present %t, cached clear %t", sw.calls, fake.fallback != nil, r.fallbackClear)
	}
}

// The refusal of a final table hands the reservation back for the way to the table before it, which keeps the switch
// until the release. No other refusal hands it back.
func TestExitOrderReservedRefusal(t *testing.T) {
	for _, final := range []bool{false, true} {
		t.Run(fmt.Sprintf("final %t", final), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, fake, _, stop := sourcedTransactionHarness(t)
				t.Cleanup(stop)
				synctest.Wait()
				r.sw = fake
				r.rt.Sessions = func() int { return 1 }
				r.rt.Network = (&hostNetwork{state: exitPassHost()}).read
				table := r.Table()
				table.Reconcile = schema.Duration(64 * minRetryInterval)
				table.change = 1
				if err := answered(t, "initial table", owedTable(t, r, table)); err != nil {
					t.Fatal(err)
				}
				// The reply comes ahead of the deletion, which a reservation would wait for.
				synctest.Wait()
				release, wait, err := r.ReserveTable()
				if err != nil || wait != nil {
					t.Fatalf("reservation returned wait %t and error %v", wait != nil, err)
				}
				release = sync.OnceFunc(release)
				defer release()
				before := fake.fallbackDeletes

				trial := table.WithMode(&ExitMode{Fallback: FallbackNone})
				trial.change = 2
				r.plat.(*sourcedTransactionPlatform).failStatusOnce = true
				var answer <-chan error
				if final {
					send, err := r.PrepareFinalTable(trial, r.rt.Overlay, r.rt.Announced)
					if err != nil {
						t.Fatal(err)
					}
					if answer, err = send(); err != nil {
						t.Fatal(err)
					}
				} else {
					answer = owedTable(t, r, trial)
				}
				if err := owedReply(t, r, "refused trial", answer); err == nil {
					t.Fatal("the trial was not refused")
				}
				check := func(when string, want ExitSwitch, stands bool, deletes int) {
					t.Helper()
					synctest.Wait()
					got, _, _, _ := r.ExitReports()
					if got.Change != table.change || got.Switch != want || got.SwitchError != "" || (fake.fallback != nil) != stands ||
						fake.fallbackWrites != 1 || fake.fallbackDeletes-before != deletes {
						t.Fatalf("%s left the switch %t after %d writes and %d deletes, report %+v", when, fake.fallback != nil, fake.fallbackWrites, fake.fallbackDeletes-before, got)
					}
				}
				if final {
					check("the refusal", ExitSwitchNotAttempted, true, 0)
				} else {
					check("the refusal", ExitSwitchDeleted, false, 1)
				}
				release()
				check("the release", ExitSwitchDeleted, false, 1)
			})
		})
	}
}

func orderReservedCompete(t *testing.T, r *Reconciler) {
	t.Helper()
	other, wait, err := r.ReserveTable()
	if other != nil {
		other()
	}
	if other != nil || wait != nil || err == nil || errors.Is(err, ErrStopping) {
		t.Fatalf("competing reservation returned release %t, wait %t and error %v", other != nil, wait != nil, err)
	}
}

func orderReservedReply(t *testing.T, r *Reconciler, p *sourcedTransactionPlatform, table Table, final bool) <-chan error {
	t.Helper()
	before, last, changed, _ := r.ExitReports()
	resume := make(chan struct{})
	defer close(resume)
	reached := false
	retire := func() error {
		reached = true
		<-resume
		return nil
	}
	p.failRetire.Store(&retire)
	defer p.failRetire.Store(nil)
	var answer <-chan error
	if final {
		send, err := r.PrepareFinalTable(table, r.rt.Overlay, r.rt.Announced)
		if err != nil || send == nil {
			t.Fatalf("preparing the next offer returned a sender %t and error %v", send != nil, err)
		}
		answer, err = send()
		if err != nil {
			t.Fatal(err)
		}
	} else {
		answer = owedTable(t, r, table)
	}
	synctest.Wait()
	offer := r.judgedReload
	if !reached || offer == nil || offer.done != answer || r.activeReload != answer || r.table.change != table.change ||
		!r.judging || offer.outcome.Load() != tableTaken || r.Table().change != last {
		t.Fatalf("change %d did not reach retirement under judgment", table.change)
	}
	if r.owed.Load() != offer || r.parked != offer || r.tableReserved || r.retryClear {
		t.Fatalf("change %d did not park its own reservation", table.change)
	}
	orderReservedCompete(t, r)
	if cap(answer) != 1 || len(answer) != 0 {
		t.Fatalf("trial reply buffer has length %d and capacity %d", len(answer), cap(answer))
	}

	// A full reply buffer stops the loop at the send, before the caller can continue.
	marker := errors.New("occupied reply buffer")
	offer.done <- marker
	defer func() {
		if got := <-answer; got != marker {
			t.Errorf("reply buffer held %v, want the marker", got)
		}
	}()
	resume <- struct{}{}
	synctest.Wait()
	if offer.outcome.Load() != tableConfirmed || r.Table().change != table.change || r.judging || r.owed.Load() != nil {
		t.Fatalf("change %d reached its reply before confirmation and retirement", table.change)
	}
	if !r.tableReserved || r.parked != nil || r.retryClear || r.clearDone != nil || r.fallbackClear {
		t.Fatalf("before reply for %d got active %t, parked %t, deferred clear %t, cached clear %t",
			table.change, r.tableReserved, r.parked != nil, r.retryClear, r.fallbackClear)
	}
	if got, applied, next, _ := r.ExitReports(); got != before || applied != last || next != changed {
		t.Fatalf("change %d published %+v and history %d before the reply", table.change, got, applied)
	}
	return answer
}
