// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestExitTurnRollback(t *testing.T) {
	routeErr := errors.New("restored route listing failed")
	readErr := errors.New("restored snapshot read failed")
	for _, tc := range []struct {
		name  string
		route error
		read  error
	}{
		{"clean", nil, nil},
		{"route", routeErr, nil},
		{"readback", nil, readErr},
		{"route and readback", routeErr, readErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turnRollbackRun(t, tc.route, tc.read)
			})
		})
	}
}

func turnRollbackSet(t *testing.T, r *Reconciler, table Table) error {
	t.Helper()
	answer := owedTable(t, r, table)
	select {
	case err := <-answer:
		synctest.Wait()
		return err
	case <-time.After(harnessBudget):
		t.Fatalf("no reply for change %d", table.change)
		return nil
	}
}

func turnRollbackRun(t *testing.T, routeErr, readErr error) {
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	defer stop()
	synctest.Wait()
	p := r.plat.(*sourcedTransactionPlatform)
	a := r.Table()
	a.change = 1
	b := a
	b.change = 2
	want := ExitReport{
		Change: a.change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Switch: ExitSwitchNotAttempted,
	}
	clean := want
	canClear := r.sw != nil
	if canClear {
		clean.Switch = ExitSwitchDeleted
	}
	clearListError := func() {
		ordinary.failList = nil
		p.listing.Store(nil)
	}
	if routeErr != nil {
		// Restoration must retain the same step evidence as an ordinary failed pass.
		_, _, changed, _ := r.ExitReports()
		failList := func() { ordinary.failList = routeErr }
		p.listing.Store(&failList)
		networkWake(t, r)
		select {
		case <-changed:
			synctest.Wait()
		case <-time.After(harnessBudget):
			t.Fatal("ordinary route failure did not wake the reader")
		}
		p.listing.Store(&clearListError)
		pass, _, _, _ := r.ExitReports()
		if !strings.Contains(pass.RouteError, routeErr.Error()) || pass.OtherError != "" ||
			!pass.AskedKnown || pass.Asked || pass.Switch != clean.Switch || pass.SwitchError != "" {
			t.Fatalf("ordinary route failure gave %+v", pass)
		}
		want.RoutesJudged, want.RulesJudged = pass.RoutesJudged, pass.RulesJudged
		want.RouteError, want.RoutePending = pass.RouteError, pass.RoutePending
	}
	if err := turnRollbackSet(t, r, a); err != nil {
		t.Fatalf("confirming A failed with %v", err)
	}
	first, last, before, _ := r.ExitReports()
	if first != clean || last != a.change || r.Table().change != a.change || first.Verified(a.change, false) != canClear {
		t.Fatalf("before B got %+v and history %d, want %+v, history %d and verification %t", first, last, clean, a.change, canClear)
	}

	trialErr := errors.New("trial retirement failed")
	retire := func() error {
		if r.table.change == b.change {
			return trialErr
		}
		return nil
	}
	p.failRetire.Store(&retire)
	reads := 0
	listing := func() {
		if r.activeReload == nil || r.table.change != a.change {
			return
		}
		select {
		case <-before:
			t.Error("exit report published before restoration finished")
		default:
		}
		reads++
		if reads == 1 {
			ordinary.failList = routeErr
		} else {
			ordinary.failList = readErr
		}
	}
	p.listing.Store(&listing)
	passes := p.passes.Load()
	reply := turnRollbackSet(t, r, b)
	p.listing.Store(&clearListError)
	p.failRetire.Store(nil)
	if n := p.passes.Load() - passes; n != 2 || reads != 2 {
		t.Fatalf("got %d passes and %d route listings during restoration, want two passes and two listings", n, reads)
	}
	for _, cause := range []error{trialErr, routeErr, readErr} {
		if cause != nil && !errors.Is(reply, cause) {
			t.Errorf("reply %v lost cause %v", reply, cause)
		}
	}
	wantReply := trialErr.Error()
	if routeErr != nil {
		wantReply += "\n" + want.RouteError
	}
	if readErr != nil {
		want.OtherError = "read ordinary routes before sourced reload: " + readErr.Error()
		wantReply += "\n" + want.OtherError
	}
	if routeErr != nil || readErr != nil {
		want.Left = strings.TrimPrefix(wantReply, trialErr.Error()+"\n")
		wantReply = "kernel: sourced reload failed and owned kernel state could not be restored: " + wantReply
	}
	if reply == nil || reply.Error() != wantReply {
		t.Errorf("B reply %v, want %q", reply, wantReply)
	}
	select {
	case <-before:
	default:
		t.Fatal("restoration did not wake the reader")
	}
	got, last, changed, _ := r.ExitReports()
	if got != want || last != a.change || r.Table().change != a.change {
		t.Fatalf("restored table %d gave %+v and history %d, want %+v and history %d", r.Table().change, got, last, want, a.change)
	}
	if got.Applied(b.change) || got.Applied(a.change) != (routeErr == nil) || got.Verified(a.change, false) {
		t.Fatalf("wrong application or verification for %+v after rollback", got)
	}

	const turnRollbackRetryBudget = 3 * minRetryInterval / 2
	select {
	case <-changed:
		synctest.Wait()
	case <-time.After(turnRollbackRetryBudget):
		t.Fatal("missing first retry after B failed")
	}
	got, last, _, _ = r.ExitReports()
	if n := p.passes.Load() - passes; n != 3 || got != clean || last != a.change || got.Verified(a.change, false) != canClear {
		t.Errorf("after %d passes got %+v and history %d, want B, A and one clean retry of A with verification %t", n, got, last, canClear)
	}
}
