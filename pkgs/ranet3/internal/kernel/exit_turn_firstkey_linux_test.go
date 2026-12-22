// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

type turnFirstkeyPlatform struct {
	*sourcedTransactionPlatform
	attempts []uint64
}

func (p *turnFirstkeyPlatform) removeSourcedKey(r *Reconciler) error {
	p.attempts = append(p.attempts, r.table.change)
	err := p.sourcedTransactionPlatform.removeSourcedKey(r)
	p.failRemoval.Store(nil)
	return err
}

func TestExitTurnFirstkey(t *testing.T) {
	t.Run("transient removal failure", func(t *testing.T) { turnFirstkey(t, true) })
	t.Run("successful removal", func(t *testing.T) { turnFirstkey(t, false) })
}

func turnFirstkey(t *testing.T, fail bool) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _, stop := sourcedTransactionHarness(t)
		t.Cleanup(stop)
		synctest.Wait()
		r.now = time.Now

		b := r.Table()
		a := b
		a.Sourced = nil
		a.change, b.change = 17, 9
		_, _, changed, _ := r.ExitReports()
		checkA := func(other string, deleted bool) {
			t.Helper()
			synctest.Wait()
			select {
			case <-changed:
			default:
				t.Fatal("no publication for the keyless table")
			}
			got, last, next, _ := r.ExitReports()
			want := ExitReport{
				Change: a.change, Judged: true, RoutesJudged: true, RulesJudged: true,
				AskedKnown: true, Switch: ExitSwitchNotAttempted, OtherError: other, Left: other,
			}
			if deleted {
				want.Switch = ExitSwitchDeleted
			}
			if got != want || last != a.change || next == changed {
				t.Fatalf("report %+v, last applied %d, want %+v and a fresh wake for A", got, last, want)
			}
			if !got.Applied(a.change) || got.Verified(a.change, false) != deleted || got.Verified(a.change, true) {
				t.Fatalf("keyless report %+v, want applied and verification %t for no switch request", got, deleted)
			}
			if table := r.Table(); table.change != a.change || table.Sourced != nil {
				t.Fatalf("confirmed change %d, keyed %t, want keyless A", table.change, table.Sourced != nil)
			}
			if err := r.Stats().Err; err != "" {
				t.Fatalf("keyless pass failed: %s", err)
			}
			changed = next
		}

		confirmBackend := r.sw != nil
		if err := owedReply(t, r, "keyless A", owedTable(t, r, a)); err != nil {
			t.Fatal(err)
		}
		checkA("", confirmBackend)
		if _, present := r.SourcedStatus(); present {
			t.Fatal("confirmed keyless A retained sourced status")
		}

		hold := holdPass(t, r, func() bool {
			return r.activeReload != nil && r.table.Sourced == nil
		})
		p := &turnFirstkeyPlatform{sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform)}
		r.use(p)
		retryBackend := r.sw != nil
		p.failStatusOnce = true
		removal := errors.New("first key removal failed")
		attempts := []uint64{b.change}
		other := ""
		reply := unix.EIO.Error()
		if fail {
			p.failRemoval.Store(&removal)
			attempts = append(attempts, a.change)
			other = removal.Error()
			reply = "kernel: sourced reload failed and owned kernel state could not be restored: " + errors.Join(unix.EIO, removal).Error()
		}

		answer := owedTable(t, r, b)
		hold.reached(t)
		if p.failStatusOnce || !slices.Equal(p.attempts, attempts) || p.filtered.Load() != nil {
			t.Fatalf("status fault pending %t, removals %v, filter present %t, want late failure and removals %v",
				p.failStatusOnce, p.attempts, p.filtered.Load() != nil, attempts)
		}
		select {
		case <-changed:
			t.Fatal("published before A finished restoration")
		case err := <-answer:
			t.Fatalf("answered B before A finished restoration: %v", err)
		default:
		}
		close(hold.release)
		err := owedReply(t, r, "first key B", answer)
		checkA(other, false)
		if !errors.Is(err, unix.EIO) || errors.Is(err, removal) != fail || err.Error() != reply {
			t.Fatalf("B reply %v, want %q with the original causes", err, reply)
		}
		status, present := r.SourcedStatus()
		if present != fail || present && (status.State != "failing" || status.Error != reply) {
			t.Fatalf("sourced status %+v, present %t, want degradation only on failed removal", status, present)
		}
		if fail {
			select {
			case <-changed:
			case <-time.After(2 * minRetryInterval):
				t.Fatal("no retry after the failed removal")
			}
			checkA("", retryBackend)
			if r.trigger != "retry" {
				t.Fatalf("keyless recovery triggered by %q, want retry", r.trigger)
			}
			if _, present := r.SourcedStatus(); present || !slices.Equal(p.attempts, attempts) {
				t.Fatalf("after retry sourced status present %t, removals %v, want no status and removals %v", present, p.attempts, attempts)
			}
		}
	})
}
