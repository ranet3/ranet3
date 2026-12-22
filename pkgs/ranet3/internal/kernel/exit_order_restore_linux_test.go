// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

type orderRestorePlatform struct {
	*sourcedTransactionPlatform
	switcher
	observed chan struct{}
	trigger  string // Run sets retry and sweep triggers before the first pass callback.
	readErr  error
	disarms  []uint64
}

func (p *orderRestorePlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	status, err := p.sourcedTransactionPlatform.sourcedObserved(r, routes)
	p.trigger = r.trigger
	if p.observed != nil && r.activeReload != nil && r.trigger == "reload" {
		p.readErr = err
		<-p.observed
	}
	return status, err
}

func (p *orderRestorePlatform) disarmSourcedPeers(r *Reconciler) error {
	p.trigger = r.trigger
	p.disarms = append(p.disarms, r.table.change)
	return p.sourcedTransactionPlatform.disarmSourcedPeers(r)
}

type orderRestoreCase struct {
	name                     string
	asked, withdrawn         bool
	stand, retire, write     error
	clear                    error
	trials                   int
	sweep, trialSweep, delay time.Duration
}

func TestExitOrderRestore(t *testing.T) {
	const (
		short = 64 * minRetryInterval
		long  = 3 * short
	)
	stand := errors.New("restored stand failed")
	retire := errors.New("restored retirement failed")
	write := errors.New("restored switch write failed")
	refused := errors.New("switch deletion refused")
	for _, tc := range []orderRestoreCase{
		{name: "failed observation"},
		{name: "failed observation over holding", asked: true},
		{name: "second failed observation", trials: 2, delay: 2 * minRetryInterval},
		// Each sweep must bound the delay independently.
		{name: "trial sweep limits backoff", trials: 8, sweep: long, trialSweep: short, delay: short},
		{name: "restored sweep limits timer", trials: 8, sweep: short, trialSweep: long, delay: short},
		{name: "failed observation and refused deletion", clear: refused},
		{name: "second refused deletion", clear: refused, trials: 2, delay: 2 * minRetryInterval},
		{name: "withdrawal before refused deletion", withdrawn: true, clear: refused},
		{name: "withdrawal", withdrawn: true, delay: long},
		{name: "withdrawal over holding", asked: true, withdrawn: true, delay: long},
		{name: "withdrawal before failed stand", stand: stand},
		{name: "withdrawal before failed retirement", retire: retire},
		{name: "withdrawal restores holding with error", asked: true, retire: retire},
		{name: "withdrawal before failed switch write", asked: true, write: write},
	} {
		tc.trials = cmp.Or(tc.trials, 1)
		tc.sweep = cmp.Or(tc.sweep, long)
		tc.trialSweep = cmp.Or(tc.trialSweep, short)
		tc.delay = cmp.Or(tc.delay, minRetryInterval)
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				orderRestoreRun(t, tc)
			})
		})
	}
}

func orderRestoreRun(t *testing.T, tc orderRestoreCase) {
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	sw := &clearCallerSwitch{switcher: fake}
	p := &orderRestorePlatform{
		sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform),
		switcher:                   sw,
	}
	r.use(p)
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read

	protect := &ExitMode{Fallback: FallbackNone}
	uplink := &ExitMode{Fallback: FallbackUplink}
	current := r.Table().WithMode(uplink)
	if tc.asked {
		current = current.WithMode(protect)
	}
	current.change = 1
	current.Reconcile = schema.Duration(tc.sweep)
	if err := answered(t, "initial table", owedTable(t, r, current)); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	before, last, changed, finished := r.ExitReports()
	if !before.Verified(current.change, tc.asked) || last != current.change || (fake.fallback != nil) != tc.asked {
		t.Fatalf("initial report %+v, last applied %d, switch present %t", before, last, fake.fallback != nil)
	}

	p.observed = make(chan struct{})
	restoring := make(chan struct{})
	t.Cleanup(func() {
		close(p.observed)
		close(restoring)
	})
	var ordinary []string
	stand := func() error {
		if r.activeReload == nil {
			ordinary = append(ordinary, r.trigger)
		} else if r.trigger == "reload restore" {
			<-restoring
			return tc.stand
		}
		return nil
	}
	retire := func() error {
		if r.trigger == "reload restore" {
			return tc.retire
		}
		return nil
	}
	p.failStand.Store(&stand)
	p.failRetire.Store(&retire)
	advance := func(barrier chan struct{}) {
		t.Helper()
		select {
		case barrier <- struct{}{}:
		default:
			t.Fatalf("no pass waiting on %s for change %d", r.trigger, r.table.change)
		}
		synctest.Wait()
	}

	passes := p.passes.Load()
	deletes := fake.fallbackDeletes
	healthy := ExitReport{
		Change: current.change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: tc.asked, Switch: ExitSwitchDeleted,
	}
	if tc.asked {
		healthy.Switch = ExitSwitchHolding
	}
	settled := func(want ExitReport, verified bool) {
		t.Helper()
		got, applied, next, _ := r.ExitReports()
		select {
		case <-changed:
		default:
			t.Fatalf("no publication after %s, latest %+v", r.trigger, got)
		}
		if next == changed || r.activeReload != nil || r.Table().change != current.change || p.passes.Load() != passes {
			t.Fatalf("unfinished %s or extra pass, table %d, passes %d, want %d", r.trigger, r.Table().change, p.passes.Load(), passes)
		}
		if got != want || applied != current.change || got.Applied(current.change) != (want.Judged && want.RoutesJudged && want.RulesJudged) ||
			got.Verified(current.change, tc.asked) != verified || got.Verified(current.change, !tc.asked) {
			t.Fatalf("%s published %+v, last applied %d, want %+v, verified %t", r.trigger, got, applied, want, verified)
		}
		before, changed = got, next
	}
	quiet := func(d time.Duration) {
		t.Helper()
		// Publish the test's switch accesses to the next timed stand through its hook.
		p.failStand.Store(&stand)
		<-time.After(d)
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("loop stopped before recovery")
		case <-changed:
			t.Fatalf("unexpected publication within %v on %s", d, r.trigger)
		default:
		}
		if p.passes.Load() != passes {
			t.Fatalf("unexpected pass within %v on %s", d, r.trigger)
		}
	}

	restoreErr := cmp.Or(tc.stand, tc.retire, tc.write)
	failObservation := restoreErr == nil && !tc.withdrawn
	trialAsked := !tc.asked
	said := logged(t)
	for i := range tc.trials {
		trial := current.WithMode(uplink)
		if trialAsked {
			trial = current.WithMode(protect)
		}
		trial.change = uint64(i + 2)
		trial.Reconcile = schema.Duration(tc.trialSweep)
		p.failStatusOnce = failObservation
		sw.calls, p.disarms = nil, nil
		stands := fake.fallback != nil
		answer := owedTable(t, r, trial)
		synctest.Wait()
		pending := func(table Table, trigger string) {
			t.Helper()
			got, applied, next, _ := r.ExitReports()
			if got != before || applied != current.change || next != changed || r.Table().change != current.change ||
				r.activeReload != answer || len(answer) != 0 || r.trigger != trigger || r.table.change != table.change ||
				r.table.Reconcile != table.Reconcile || p.passes.Load() != passes {
				t.Fatalf("expected pending %s of %d, got %s of %d with report %+v and %d passes", trigger, table.change, r.trigger, r.table.change, got, p.passes.Load())
			}
			if fake.fallback == nil || fake.fallbackDeletes != deletes || slices.Contains(sw.calls, "delete") || r.fallbackClear {
				t.Fatalf("%s lost protection, switch calls %v, deletes %d", trigger, sw.calls, fake.fallbackDeletes-deletes)
			}
		}
		passes++
		pending(trial, "reload")
		if r.switchAsked != trialAsked || slices.Contains(sw.calls, "write") == stands ||
			p.failStatusOnce || (p.readErr != nil) != failObservation {
			t.Fatalf("trial %d asked %t with calls %v and observation error %v", trial.change, r.switchAsked, sw.calls, p.readErr)
		}
		if !failObservation && !r.LeaveTable(answer) {
			t.Fatal("withdrawal lost after successful observation")
		}
		held, writes := fake.fallback, fake.fallbackWrites
		passes++
		advance(p.observed)
		pending(current, "reload restore")
		if !slices.Equal(p.disarms, []uint64{trial.change}) || r.table.Mode() == nil || fake.fallback != held || fake.fallbackWrites != writes {
			t.Fatalf("trial %d cleanup had disarms %v and %d extra writes, switch intact %t", trial.change, p.disarms, fake.fallbackWrites-writes, fake.fallback == held)
		}
		trialError := r.Stats().Err
		if p.readErr == nil && trialError != "" || p.readErr != nil && !strings.Contains(trialError, p.readErr.Error()) {
			t.Fatalf("trial recorded %q for observation error %v", trialError, p.readErr)
		}
		if tc.write != nil {
			fake.mu.Lock()
			fake.spoiled = "restored chains differ"
			fake.failWrite = tc.write
			fake.mu.Unlock()
		}
		if tc.clear != nil {
			fake.mu.Lock()
			fake.failFallback = tc.clear
			fake.mu.Unlock()
			said.Reset()
		}
		// A timer armed on the trial must count from the end of restoration.
		if failObservation && i == tc.trials-1 {
			quiet(tc.trialSweep / 2)
		}
		sw.calls = nil
		advance(restoring)
		fake.mu.Lock()
		fake.spoiled, fake.failWrite, fake.failFallback = "", nil, nil
		fake.mu.Unlock()
		if len(answer) != 1 {
			t.Fatal("restoration finished without a reply")
		}
		reply := owedReply(t, r, "refused trial", answer)
		// The table in force again keeps the switch it asks for, and the trial's goes with this pass.
		gone := !tc.asked && tc.clear == nil
		if gone {
			held = nil
			deletes++
		}
		if p.trigger != "reload restore" || fake.fallback != held || fake.fallbackDeletes != deletes ||
			fake.fallbackWrites != writes || r.fallbackClear != gone || slices.Contains(sw.calls, "delete") == tc.asked {
			t.Fatalf("after %s, switch calls %v, writes %d, deletes %d", p.trigger, sw.calls, fake.fallbackWrites-writes, fake.fallbackDeletes-deletes)
		}

		want := healthy
		if tc.clear != nil {
			want.Switch, want.SwitchError = ExitSwitchDeletionFailed, tc.clear.Error()
			if text := said.String(); !strings.Contains(text, "kernel could not delete a kill switch") || !strings.Contains(text, tc.clear.Error()) {
				t.Fatalf("the refused deletion logged %q", text)
			}
		}
		stats := r.Stats()
		if failObservation {
			if reply == nil || !errors.Is(reply, p.readErr) || reply.Error() != trialError || stats.Err != "" {
				t.Fatalf("observation failure returned %v, trial error %q, restored error %q", reply, trialError, stats.Err)
			}
		} else if restoreErr == nil {
			if reply != ErrTableLeft || stats.Err != "" || !slices.Equal(p.disarms, []uint64{trial.change}) {
				t.Fatalf("withdrawal returned %v, restored error %q, disarms %v", reply, stats.Err, p.disarms)
			}
		} else {
			if !errors.Is(reply, ErrTableLeft) || !errors.Is(reply, restoreErr) || !strings.Contains(stats.Err, restoreErr.Error()) ||
				!slices.Equal(p.disarms, []uint64{trial.change, current.change, current.change}) {
				t.Fatalf("withdrawal returned %v, restored error %q, disarms %v", reply, stats.Err, p.disarms)
			}
			switch {
			case tc.stand != nil:
				// The failed pass still takes the trial's rules away, so nothing differs from the old policy.
				want = ExitReport{Change: current.change, AskedKnown: true, Switch: ExitSwitchDeleted, OtherError: tc.stand.Error()}
				want.Left = want.OtherError
			case tc.retire != nil:
				want.OtherError, want.Left = tc.retire.Error(), tc.retire.Error()
			case tc.write != nil:
				report, _, _, _ := r.ExitReports()
				if !slices.Contains(sw.calls, "write") || !strings.Contains(report.SwitchError, tc.write.Error()) || !strings.Contains(report.Left, tc.write.Error()) {
					t.Fatalf("restored switch calls %v, report %+v, want failed write", sw.calls, report)
				}
				want.Switch, want.SwitchError, want.Left = ExitSwitchNotHolding, report.SwitchError, report.Left
				want.RoutesJudged = false
				want.RouteError = "kernel: leave routes unchanged until exit refusal is installed"
			}
		}
		if tc.asked {
			state := FallbackHolding
			if tc.write != nil {
				state = FallbackNotHolding
			}
			if !slices.Contains(sw.calls, "read") || stats.Exit == nil || stats.Exit.Fallback == nil || stats.Exit.Fallback.State != state {
				t.Fatalf("restored switch calls %v, exit %+v", sw.calls, stats.Exit)
			}
		} else if slices.Contains(sw.calls, "write") || slices.Contains(sw.calls, "read") {
			t.Fatalf("unrequested restoration touched the switch, calls %v", sw.calls)
		}
		settled(want, restoreErr == nil && tc.clear == nil)
	}

	sw.calls = nil
	quiet(tc.delay - time.Nanosecond)
	<-time.After(time.Nanosecond)
	synctest.Wait()
	// At a shared deadline a retry can precede the sweep, or the sweep can disarm it.
	untilSweep := tc.sweep - tc.delay
	if untilSweep == 0 {
		untilSweep = tc.sweep
		if !slices.Equal(ordinary, []string{"sweep"}) && !slices.Equal(ordinary, []string{"retry", "sweep"}) &&
			!slices.Equal(ordinary, []string{"retry"}) {
			t.Fatalf("at the restored sweep got passes %v", ordinary)
		}
	} else if !slices.Equal(ordinary, []string{"retry"}) {
		t.Fatalf("after %v got passes %v, want one retry", tc.delay, ordinary)
	}
	passes += int64(len(ordinary))
	settled(healthy, true)
	if tc.asked {
		if fake.fallback == nil || !slices.Contains(sw.calls, "read") || slices.Contains(sw.calls, "delete") {
			t.Fatalf("ordinary pass lost the requested switch, calls %v", sw.calls)
		}
	} else {
		if tc.clear != nil {
			deletes++
		}
		if fake.fallback != nil || slices.Contains(sw.calls, "delete") != (tc.clear != nil) {
			t.Fatalf("ordinary pass left the switch %t after calls %v", fake.fallback != nil, sw.calls)
		}
	}
	if fake.fallbackDeletes != deletes || r.fallbackClear == tc.asked || r.Stats().Err != "" {
		t.Fatalf("recovery left %d deletes, clear %t and error %q", fake.fallbackDeletes, r.fallbackClear, r.Stats().Err)
	}
	quiet(untilSweep - time.Nanosecond)
}

// The switch of a refused table leaves with the pass that restores a table that never asks for one, also while a sourced
// step ahead of the judgment keeps failing.
func TestExitOrderRestoreUplinkBehindFailingStand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, fake, _, stop := sourcedTransactionHarness(t)
		t.Cleanup(stop)
		synctest.Wait()
		p := &orderRestorePlatform{sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform), switcher: fake}
		r.use(p)
		r.rt.Sessions = func() int { return 1 }
		r.rt.Network = (&hostNetwork{state: exitPassHost()}).read
		uplink := r.Table().WithMode(&ExitMode{Fallback: FallbackUplink})
		uplink.change = 1
		if err := owedReply(t, r, "initial table", owedTable(t, r, uplink)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		counts := func() (stands bool, writes, deletes int) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			return fake.fallback != nil, fake.fallbackWrites, fake.fallbackDeletes
		}

		_, _, before := counts()
		failure := errors.New("stand keeps failing")
		stand := func() error { return failure }
		p.failStand.Store(&stand)
		refusing := uplink.WithMode(&ExitMode{Fallback: FallbackNone})
		refusing.change = 2
		reply := owedReply(t, r, "refused trial", owedTable(t, r, refusing))
		synctest.Wait()
		got, _, _, _ := r.ExitReports()
		stands, writes, deletes := counts()
		if !errors.Is(reply, ErrUnrestored) || !errors.Is(reply, failure) || writes != 1 || stands || deletes != before+1 {
			t.Fatalf("the trial returned %v and left the switch %t after %d writes and %d deletes, want one of each", reply, stands, writes, deletes-before)
		}
		if r.Table().change != uplink.change || !got.AskedKnown || got.Asked || got.Switch != ExitSwitchDeleted {
			t.Fatalf("the restoring pass reported %+v", got)
		}

		<-time.After(minRetryInterval)
		synctest.Wait()
		got, _, _, _ = r.ExitReports()
		if !strings.Contains(got.OtherError, failure.Error()) || got.Switch != ExitSwitchDeleted || got.Applied(uplink.change) {
			t.Fatalf("the next pass reported %+v, want a failed stand and the switch deleted", got)
		}
		if left, wrote, deleted := counts(); left || deleted != deletes || wrote != 1 {
			t.Fatalf("the next pass left the switch %t after %d deletes and %d writes", left, deleted-deletes, wrote)
		}
	})
}
