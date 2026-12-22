// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestExitTurnHaltread(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, ordinary, _, stop := sourcedTransactionHarness(t)
		t.Cleanup(stop)
		synctest.Wait()
		r.now = time.Now

		a := r.Table()
		a.change = 1
		if err := owedReply(t, r, "table A", owedTable(t, r, a)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		before, applied, changed, _ := r.ExitReports()
		if !before.Applied(a.change) || applied != a.change {
			t.Fatalf("table A report %+v, last applied %d", before, applied)
		}

		b := a
		b.change = 2
		trial := judging(t, r)
		answer := owedTable(t, r, b)
		trial.reached(t)
		if r.table.change != b.change || r.Table().change != a.change {
			t.Fatalf("trial change %d, confirmed change %d", r.table.change, r.Table().change)
		}
		if err := r.SetEnabled(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		p := r.plat.(*sourcedTransactionPlatform)
		p.failStatusOnce = true
		p.restorePrefix = a.Sourced.To[0].Prefix
		extra := prefix("2001:db8:dd::1/128")
		p.unexpectedAddress = extra

		// The queued disable can report the same address again on its own turn.
		disable := holdPass(t, r, func() bool { return r.trigger == "disable" })
		select {
		case <-changed:
			t.Fatal("the trial published before restoration")
		default:
		}
		close(trial.release)
		disable.reached(t)
		select {
		case <-changed:
		default:
			t.Fatal("the restoration did not wake the exit reader")
		}

		reply := owedReply(t, r, "table B", answer)
		var stranded *strandedError
		if !errors.Is(reply, unix.EIO) || !errors.As(reply, &stranded) || stranded.address != extra {
			t.Fatalf("trial reply %v, want the observation failure and stranded %s", reply, extra)
		}
		wantReply := "kernel: sourced reload failed and owned kernel state could not be restored: " +
			unix.EIO.Error() + "\n" + stranded.Error()
		if reply.Error() != wantReply {
			t.Errorf("trial reply %q, want %q", reply, wantReply)
		}
		if held := ordinary.heldAddresses(); len(held) != 1 || held[0] != extra {
			t.Errorf("addresses after the hold %v, want only %s", held, extra)
		}
		if r.sourcedUnverified == nil {
			t.Error("the failed readback lost the previous address snapshot")
		}

		got, last, _, _ := r.ExitReports()
		want := ExitReport{Change: a.change, Outdated: true, Stopped: true, Switch: ExitSwitchNotAttempted, OtherError: stranded.Error(), Left: stranded.Error()}
		if got != want {
			t.Errorf("stopped restoration report %+v, want %+v", got, want)
		}
		if r.Table().change != a.change || last != applied {
			t.Errorf("confirmed change %d, last applied %d, want table A for both", r.Table().change, last)
		}
		for _, change := range []uint64{a.change, b.change} {
			if got.Applied(change) || got.Verified(change, false) || got.Verified(change, true) {
				t.Errorf("stopped restoration credited change %d", change)
			}
		}
		close(disable.release)
	})
}
