// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type orderRepairPlatform struct {
	*sourcedTransactionPlatform
	*clearCallerSwitch
	r          *Reconciler
	later      *Reconciler
	observeErr error
	deleteErr  error
	trigger    string
	asked      bool
	recorded   string
	atDelete   <-chan struct{}
}

func (p *orderRepairPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	p.trigger = r.trigger
	status, err := p.sourcedTransactionPlatform.sourcedObserved(r, routes)
	if err != nil {
		return status, err
	}
	p.calls = append(p.calls, "observe")
	p.asked = r.switchAsked
	if p.observeErr != nil {
		// Only the loop's inputs change. The confirmed table still asks for no switch.
		r.src = p.later.src
		r.table = r.table.WithMode(p.later.table.Mode()).WithExitChange(r.table.change)
		return SourcedStatus{}, p.observeErr
	}
	return status, nil
}

func (p *orderRepairPlatform) disarmSourcedPeers(r *Reconciler) error {
	err := p.sourcedTransactionPlatform.disarmSourcedPeers(r)
	p.calls = append(p.calls, "disarm")
	return err
}

func (p *orderRepairPlatform) deleteFallback() error {
	p.recorded = p.r.Stats().Err
	_, _, p.atDelete, _ = p.r.ExitReports()
	p.ordinary.failFallback = p.deleteErr
	err := p.clearCallerSwitch.deleteFallback()
	p.ordinary.failFallback = nil
	return err
}

func TestExitOrderRepair(t *testing.T) {
	synctest.Test(t, orderRepairRun)
}

func orderRepairRun(t *testing.T) {
	r, fake, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()

	src := r.src
	later, _ := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
	if reflect.DeepEqual(src.Snapshot(), later.src.Snapshot()) {
		empty, _, _ := harness(t, Table{})
		later.src = empty.src
	}
	p := &orderRepairPlatform{
		sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform),
		clearCallerSwitch:          &clearCallerSwitch{switcher: fake},
		r:                          r,
		later:                      later,
	}
	r.use(p)
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read
	table := r.Table().WithMode(&ExitMode{Fallback: FallbackUplink})
	table.change = 1
	r.table = table
	r.inForce.Store(&table)
	r.fallbackClear = false
	held := &fallbackSets{tun: r.rt.Interface}
	fake.fallback = held
	writes, deletes := fake.fallbackWrites, fake.fallbackDeletes
	passes := p.passes.Load()
	_, _, changed, finished := r.ExitReports()
	t.Cleanup(func() {
		synctest.Wait()
		r.src, r.table = src, table
		p.observeErr, p.deleteErr = nil, nil
	})

	quiet := func(d time.Duration) {
		t.Helper()
		// Publish the fixture to Run's enabled.Load before each retry without changing the flag.
		r.enabled.Store(r.enabled.Load())
		<-time.After(d)
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("the loop stopped before the sweep")
		case <-changed:
			t.Fatalf("unexpected publication within %s", d)
		default:
		}
		if p.passes.Load() != passes {
			t.Fatalf("a pass started early within %s", d)
		}
	}
	turn := func(delay time.Duration, observeErr, deleteErr error) {
		t.Helper()
		p.calls, p.trigger, p.recorded, p.atDelete = nil, "", "", nil
		p.observeErr, p.deleteErr = observeErr, deleteErr
		trigger := "network"
		if delay == 0 {
			networkWake(t, r)
		} else {
			trigger = "retry"
			quiet(delay - time.Nanosecond)
			<-time.After(time.Nanosecond)
		}
		synctest.Wait()
		passes++
		got, last, next, _ := r.ExitReports()
		select {
		case <-changed:
		default:
			t.Fatalf("missing %s publication, latest report %+v", trigger, got)
		}
		if p.trigger != trigger || p.passes.Load() != passes || r.activeReload != nil || next == changed {
			t.Fatalf("want one ordinary %s pass, got %s at pass %d", trigger, p.trigger, p.passes.Load())
		}

		want := ExitReport{
			Change: table.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: ExitSwitchDeleted,
		}
		calls := []string{"observe"}
		if observeErr != nil {
			calls = append(calls, "disarm", "delete")
			if !strings.HasSuffix(p.recorded, observeErr.Error()) || strings.Contains(p.recorded, "\n") || p.atDelete != changed {
				t.Fatalf("deletion saw pass error %q, want %v recorded before publication", p.recorded, observeErr)
			}
			want.OtherError = p.recorded
			if deleteErr != nil {
				want.Switch, want.SwitchError = ExitSwitchDeletionFailed, deleteErr.Error()
			} else {
				deletes++
				held = nil
			}
		}
		if p.asked || !slices.Equal(p.calls, calls) {
			t.Fatalf("%s asked %t at observation with calls %v, want false and %v", trigger, p.asked, p.calls, calls)
		}
		if fake.fallbackWrites != writes || fake.fallbackDeletes != deletes || fake.fallback != held {
			t.Fatalf("%s wrote %d and deleted %d, held %t, want %d, %d and %t", trigger,
				fake.fallbackWrites, fake.fallbackDeletes, fake.fallback != nil, writes, deletes, held != nil)
		}
		if got != want || last != table.change || r.Table().change != table.change || !got.Applied(table.change) ||
			got.Verified(table.change, false) != (observeErr == nil) || got.Verified(table.change, true) {
			t.Fatalf("%s published %+v, last applied %d, want %+v", trigger, got, last, want)
		}
		stats := r.Stats()
		if stats.Err != want.OtherError || stats.Exit == nil || stats.Exit.Fallback != nil || r.switchAsked ||
			r.fallbackClear != (deleteErr == nil) || r.fallbackState != "" || r.fallbackFault != "" {
			t.Fatalf("%s recorded %q with exit %+v, asked %t and clear %t", trigger, stats.Err, stats.Exit, r.switchAsked, r.fallbackClear)
		}
		if observeErr != nil {
			snapshot := r.src.Snapshot()
			exit, _ := r.exitPass(r.tun, snapshot, r.readNetwork())
			if _, asked := r.fallbackFor(exit, nil); !asked || reflect.DeepEqual(src.Snapshot(), snapshot) {
				t.Fatal("the later snapshot would not request a switch during repair")
			}
			r.src, r.table = src, table
		}
		changed = next
	}

	turn(0, errors.New("first observation failed"), errors.New("deletion refused"))
	turn(minRetryInterval, errors.New("second observation failed"), nil)
	turn(2*minRetryInterval, nil, nil)
	quiet(table.Reconcile.Duration() - 3*minRetryInterval - time.Nanosecond)
}
