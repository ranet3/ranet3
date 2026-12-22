// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type turnStopKernel struct {
	*fakeKernel
	list <-chan error
}

func (k *turnStopKernel) Routes() ([]Route, error) {
	if k.list != nil {
		if err := <-k.list; err != nil {
			return nil, err
		}
	}
	return k.fakeKernel.Routes()
}

func TestExitTurnStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const first, second, third = 7, 9, 4
		r, _, fake := harness(t, Table{change: first})
		k := &turnStopKernel{fakeKernel: fake}
		r.use(k)
		r.now = time.Now
		_, _, changed, _ := r.ExitReports()
		list := make(chan error)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			close(list)
			synctest.Wait()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run returned %v", err)
				}
			default:
				t.Error("Run did not return after cancellation")
			}
		}()

		turnStopReport := func(wantLast uint64) ExitReport {
			t.Helper()
			synctest.Wait()
			got, last, next, _ := r.ExitReports()
			select {
			case <-changed:
			default:
				t.Fatalf("no report published, latest %+v", got)
			}
			if last != wantLast {
				t.Fatalf("last applied %d, want %d after %+v", last, wantLast, got)
			}
			changed = next
			return got
		}
		turnStopRunning := func(change uint64, outdated bool) {
			t.Helper()
			want := ExitReport{
				Change: change, Outdated: outdated, Judged: true, RoutesJudged: true, RulesJudged: true,
				AskedKnown: true, Switch: ExitSwitchDeleted,
			}
			got := turnStopReport(change)
			if got != want {
				t.Fatalf("running report %+v, want %+v", got, want)
			}
			if !got.Applied(change) || !got.Verified(change, false) || got.Verified(change, true) {
				t.Fatalf("want application and verification without a switch request for %+v", got)
			}
		}
		turnStopList := func(err error) {
			t.Helper()
			synctest.Wait()
			select {
			case <-changed:
				t.Fatal("published before the route listing finished")
			default:
			}
			select {
			case list <- err:
			default:
				t.Fatal("no route listing in progress")
			}
		}
		turnStopTable := func(change uint64) {
			t.Helper()
			if reply, err := r.SetTable(Table{change: change}, nil, nil); err != nil || reply != nil {
				t.Fatalf("SetTable(%d) returned reply %t and error %v", change, reply != nil, err)
			}
		}
		turnStopEnable := func(failure error) {
			t.Helper()
			// Unsourced SetEnabled queues a wake without a reply channel.
			request := &enabling{done: make(chan error, 1)}
			select {
			case r.wake <- request:
			default:
				t.Fatal("enable wake already pending")
			}
			turnStopList(failure)
			synctest.Wait()
			select {
			case reply, ok := <-request.done:
				if !ok || !errors.Is(reply, failure) {
					t.Fatalf("enable replied %v, want %v", reply, failure)
				}
			default:
				t.Fatal("missing enable reply")
			}
			if r.Enabled() != (failure == nil) {
				t.Fatalf("enabled %t after enable with error %v", r.Enabled(), failure)
			}
		}

		turnStopRunning(first, false)
		k.list = list
		turnStopTable(second)
		synctest.Wait()
		if err := r.SetEnabled(ctx, false); err != nil {
			t.Fatal(err)
		}
		turnStopList(nil)
		turnStopRunning(second, true)

		withdrawErr := errors.New("withdrawal listing failed")
		turnStopList(withdrawErr)
		failed := turnStopReport(second)
		want := ExitReport{Change: second, Stopped: true, Switch: ExitSwitchNotAttempted, OtherError: failed.OtherError}
		if failed != want || !strings.Contains(failed.OtherError, "list routes: "+withdrawErr.Error()) {
			t.Fatalf("failed withdrawal report %+v", failed)
		}

		turnStopTable(third)
		turnStopList(nil)
		want = ExitReport{Change: third, Stopped: true, Switch: ExitSwitchNotAttempted}
		if got := turnStopReport(second); got != want {
			t.Fatalf("clean withdrawal report %+v, want %+v", got, want)
		}

		enableErr := errors.New("enable listing failed")
		turnStopEnable(enableErr)
		got := turnStopReport(second)
		if got.Change != third || !got.Outdated || got.Stopped || got.OtherError != "" || !strings.Contains(got.RouteError, enableErr.Error()) ||
			!got.Judged || !got.AskedKnown || got.Asked || got.Switch != ExitSwitchDeleted || got.SwitchError != "" ||
			got.Applied(third) || got.Verified(third, false) || got.Verified(third, true) {
			t.Fatalf("failed enable report %+v", got)
		}
		turnStopEnable(nil)
		turnStopRunning(third, false)

		if err := r.SetEnabled(ctx, false); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := r.SetEnabled(ctx, true); err != nil {
			t.Fatal(err)
		}
		turnStopList(nil)
		want.Outdated = true
		if got := turnStopReport(third); got != want {
			t.Fatalf("re-enabled during withdrawal, got %+v, want %+v", got, want)
		}
		turnStopList(nil)
		turnStopRunning(third, false)
	})
}
