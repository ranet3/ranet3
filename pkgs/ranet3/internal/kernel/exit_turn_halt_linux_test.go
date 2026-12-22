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

func TestExitTurnHalt(t *testing.T) {
	t.Run("clean hold", func(t *testing.T) {
		turnHalt(t, nil)
	})
	t.Run("failed withdrawal", func(t *testing.T) {
		turnHalt(t, errors.New("stopped route listing failed"))
	})
}

func turnHaltReached(t *testing.T, hold *heldPass, step string) {
	t.Helper()
	synctest.Wait()
	select {
	case <-hold.entered:
	default:
		t.Fatalf("the loop did not reach %s", step)
	}
}

func turnHalt(t *testing.T, withdrawal error) {
	synctest.Test(t, func(t *testing.T) {
		r, ordinary, _, stop := sourcedTransactionHarness(t)
		t.Cleanup(stop)
		synctest.Wait()

		confirmed := r.Table()
		confirmed.change = 1
		select {
		case err := <-owedTable(t, r, confirmed):
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(harnessBudget):
			t.Fatal("the first stamped table got no answer")
		}
		synctest.Wait()
		before, applied, changed, _ := r.ExitReports()
		if !before.Applied(confirmed.change) || applied != confirmed.change {
			t.Fatalf("before the trial got %+v and last applied %d", before, applied)
		}

		trial := confirmed
		trial.change = 2
		running := judging(t, r)
		answer := owedTable(t, r, trial)
		turnHaltReached(t, running, "the running trial")
		refusal := errors.New("trial retirement failed")
		fail := func() error {
			if r.table.change == trial.change {
				return refusal
			}
			return nil
		}
		r.plat.(*sourcedTransactionPlatform).failRetire.Store(&fail)
		if err := r.SetEnabled(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		restoring := holdPass(t, r, func() bool {
			return r.activeReload != nil && r.table.change == confirmed.change
		})
		close(running.release)
		turnHaltReached(t, restoring, "withdrawal during restoration")
		select {
		case <-changed:
			t.Fatal("the trial published before restoration finished")
		default:
		}

		// The queued disable can replace the restoration report before the caller reads the reply.
		following := holdPass(t, r, func() bool {
			return r.activeReload == nil && r.trigger == "disable"
		})
		setListError := func(err error) {
			ordinary.mu.Lock()
			ordinary.failList = err
			ordinary.mu.Unlock()
		}
		setListError(withdrawal)
		defer setListError(nil)
		close(restoring.release)
		turnHaltReached(t, following, "the queued disable")

		select {
		case <-changed:
		default:
			t.Fatal("the stopped restoration did not wake the reader")
		}
		got, last, next, _ := r.ExitReports()
		if next == nil {
			t.Fatal("the restoration left no signal for the next turn")
		}
		select {
		case <-next:
			t.Error("the next signal was already closed during withdrawal")
		default:
		}
		var reply error
		select {
		case reply = <-answer:
		default:
			t.Fatal("the trial got no answer before the next withdrawal")
		}
		if !errors.Is(reply, refusal) || errors.Is(reply, ErrTableLeft) {
			t.Fatalf("the running trial returned %v, want %v", reply, refusal)
		}
		if withdrawal != nil {
			if !errors.Is(reply, withdrawal) {
				t.Errorf("the refusal %v lost %v", reply, withdrawal)
			}
			if strings.Count(got.OtherError, withdrawal.Error()) != 1 ||
				strings.Contains(got.OtherError, refusal.Error()) || strings.Contains(got.OtherError, "\n") {
				t.Errorf("the stopped report has %q, want only the withdrawal failure", got.OtherError)
			}
			if got.Left != got.OtherError {
				t.Errorf("the stopped report says the trial left %q, want the withdrawal failure", got.Left)
			}
			got.OtherError, got.Left = "", ""
		} else if reply.Error() != refusal.Error() {
			t.Errorf("a clean hold returned %v, want only %v", reply, refusal)
		}
		want := ExitReport{Change: confirmed.change, Outdated: true, Stopped: true, Switch: ExitSwitchNotAttempted}
		if got != want || last != applied || r.Table().change != confirmed.change {
			t.Errorf("after restoration got %+v, last applied %d and table %d, want %+v and last applied %d", got, last, r.Table().change, want, applied)
		}
	})
}
