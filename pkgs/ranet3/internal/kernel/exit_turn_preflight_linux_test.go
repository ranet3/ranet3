// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
)

func TestExitTurnPreflight(t *testing.T) {
	t.Run("restored", func(t *testing.T) {
		turnPreflightRemoval(t, nil)
	})
	t.Run("degraded", func(t *testing.T) {
		turnPreflightRemoval(t, errors.New("retirement failed during restoration"))
	})
}

func turnPreflightRemoval(t *testing.T, restoreErr error) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _, stop := sourcedTransactionHarness(t)
		defer stop()
		synctest.Wait()

		p := r.plat.(*sourcedTransactionPlatform)
		passes := p.passes.Load()
		before, applied, changed, finished := r.ExitReports()
		current := r.Table()
		if r.sw != nil {
			t.Fatal("sourced table has a switch backend")
		}
		want := ExitReport{
			Change: current.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: ExitSwitchNotAttempted,
		}
		if before != want || applied != current.change || before.Verified(current.change, false) {
			t.Fatalf("initial turn got %+v and last applied %d, want %+v and %d without verification", before, applied, want, current.change)
		}
		next := current
		next.Sourced = nil
		next.change = 1

		// Run is parked on reload. Withhold the wake until adopt has returned.
		reload := r.reload
		r.reload = nil
		answer := owedTable(t, r, next)
		r.reload = reload

		removeErr := errors.New("removal failed after clearing the key")
		p.failRemoved.Store(&removeErr)
		retire := func() error { return restoreErr }
		p.failRetire.Store(&retire)
		adopted := r.adopt()
		p.failRetire.Store(nil)
		p.failRemoved.Store(nil)

		if adopted || r.activeReload != nil || r.next.Load() != nil {
			t.Fatal("failed removal was adopted or left pending")
		}
		if r.owed.Load() != nil || len(answer) != 1 {
			t.Fatal("adopt did not retire the removal and leave one reply")
		}
		if got := p.passes.Load() - passes; got != 1 {
			t.Fatalf("removal ran %d sourced passes, want one restoration", got)
		}
		if err := r.Stats().Err; restoreErr != nil && !strings.Contains(err, restoreErr.Error()) {
			t.Fatalf("nested pass error %q, want %v", err, restoreErr)
		}
		if got, last, wake, _ := r.ExitReports(); got != before || last != applied || wake != changed {
			t.Fatalf("restoration published a turn with report %+v and last applied %d", got, last)
		}
		select {
		case <-changed:
			t.Fatal("restoration woke an exit reader")
		case <-finished:
			t.Fatal("loop ended during restoration")
		default:
		}

		select {
		case reload <- struct{}{}:
		default:
			t.Fatal("reload wake already pending")
		}
		synctest.Wait()
		select {
		case <-changed:
		default:
			t.Fatal("turn after refusal did not wake the exit reader")
		}
		if got := p.passes.Load() - passes; got != 2 {
			t.Fatalf("got %d sourced passes, want the restoration and one loop pass", got)
		}
		if got := r.Table(); got.Sourced == nil || got.change != current.change {
			t.Fatalf("after refusal got sourced key %t and change %d, want the original table", got.Sourced != nil, got.change)
		}
		got, last, wake, _ := r.ExitReports()
		if got != want || last != current.change || wake == changed || wake == nil || got.Verified(current.change, false) {
			t.Fatalf("turn after refusal got %+v and last applied %d, want %+v and %d with a fresh wake", got, last, want, current.change)
		}
		select {
		case <-wake:
			t.Fatal("new exit wake already closed")
		case <-finished:
			t.Fatal("loop ended after refusal")
		default:
		}
		if err := r.Stats().Err; err != "" {
			t.Fatalf("pass after refusal failed with %q", err)
		}

		err := <-answer
		if restoreErr == nil {
			if err != removeErr {
				t.Fatalf("removal reply %v, want the original error %v", err, removeErr)
			}
		} else if !errors.Is(err, removeErr) || !errors.Is(err, restoreErr) || !strings.Contains(err.Error(), "could not be restored") {
			t.Fatalf("degraded reply %v, want a restoration failure wrapping %v and %v", err, removeErr, restoreErr)
		}
	})
}
