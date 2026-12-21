// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"testing"
)

func finalTerminalQueue(t *testing.T, r *Reconciler) *accepted {
	t.Helper()
	final := r.Table().WithMode(nil)
	final.change = 2
	submit, err := r.PrepareFinalTable(final, r.rt.Overlay, r.rt.Announced)
	if err != nil || submit == nil {
		t.Fatalf("PrepareFinalTable returned handoff %t, error %v", submit != nil, err)
	}

	// The intermediate table's key makes both the final and return offers owe a reply.
	first := parkReturnTakeKey(t, r)
	parkReturnConfirm(t, r)
	parkReturnReceive(t, first)
	answer, err := submit()
	if err != nil {
		t.Fatal(err)
	}
	change := r.next.Load()
	if change == nil || change != r.owed.Load() || change.done != answer || cap(answer) != 1 {
		t.Fatal("the final offer does not own the queued reply")
	}
	if r.parked != change || r.tableReserved || r.retryClear || len(answer) != 0 {
		t.Fatal("the writer did not park on the unanswered final offer")
	}
	return change
}

func finalTerminalTake(t *testing.T, r *Reconciler, change *accepted) func(error) {
	t.Helper()
	table, addresses := r.table, r.addresses
	parkReturnTake(t, r, change)
	return func(err error) {
		// The loop retires a failed pass after restoring the previous table.
		r.table, r.addresses = table, addresses
		r.plat.retable(table)
		r.judged()
		r.answerTable(change, err)
		r.activeReload, r.judgedReload = nil, nil
	}
}

func finalTerminalRetired(t *testing.T, r *Reconciler, before *Table, change, newer *accepted) {
	t.Helper()
	if r.inForce.Load() != before || r.next.Load() != newer || r.owed.Load() != newer {
		t.Fatal("retirement changed the published table or lost the next withdrawal target")
	}
	if len(change.done) != 1 || r.LeaveTable(change.done) {
		t.Fatal("expected one buffered reply and no further withdrawal")
	}
	parkReturnWakes(t, r, 0)
}

func finalTerminalReply(t *testing.T, r *Reconciler, change *accepted, want error, causes ...error) {
	t.Helper()
	if len(change.done) != 1 {
		t.Fatal("missing buffered refusal")
	}
	got := <-change.done
	if got != want {
		t.Fatalf("refusal changed from %v to %v", want, got)
	}
	for _, cause := range causes {
		if !errors.Is(got, cause) {
			t.Fatalf("refusal %v lost cause %v", got, cause)
		}
	}
	parkReleaseQuiet(t, r, change.done)
}

func finalTerminalWithdrawQueued(t *testing.T, r *Reconciler, queued *accepted) {
	t.Helper()
	if !r.LeaveTable(queued.done) || r.adopt() {
		t.Fatal("the queued offer could not be withdrawn")
	}
	parkReleaseReply(t, r, queued.done, ErrTableLeft)
}

// With only the loop running, a failed TryLock means it still holds ending.
type finalTerminalCause struct {
	error
	r *Reconciler
	t *testing.T
}

func (e *finalTerminalCause) Unwrap() error {
	if e.r.ending.TryLock() {
		e.r.ending.Unlock()
	} else {
		e.t.Error("answerTable inspected a cause while holding ending")
	}
	return e.error
}

func finalTerminalLeave(t *testing.T, r *Reconciler) (*accepted, func(error)) {
	t.Helper()
	change := finalTerminalQueue(t, r)
	before := r.inForce.Load()
	fail := finalTerminalTake(t, r, change)
	if !r.LeaveTable(change.done) || change.outcome.Load() != tableLeft {
		t.Fatal("withdrawal lost on the taken final offer")
	}
	return change, func(err error) {
		t.Helper()
		fail(err)
		finalTerminalRetired(t, r, before, change, nil)
		if change.outcome.Load() != tableLeft {
			t.Fatal("the failure undid withdrawal")
		}
	}
}

func finalTerminalDeferred(t *testing.T, r *Reconciler, fake *fakeKernel) {
	t.Helper()
	if !r.tableReserved || r.parked != nil || r.retryClear {
		t.Fatal("the ordinary failure did not return the reservation before receipt")
	}
	parkReleaseHeld(t, r)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
}

func TestFinalTerminalWithdrawal(t *testing.T) {
	r, fake := parkReturnHarness(t)
	original := r.Table()
	release := parkReturnReserve(t, r)
	change, fail := finalTerminalLeave(t, r)
	refusal := errors.New("pass failed")
	fail(refusal)
	finalTerminalDeferred(t, r, fake)
	finalTerminalReply(t, r, change, refusal)

	back := parkReturnOffer(t, r, original)
	if r.parked != back {
		t.Fatal("restoration did not park the returned reservation")
	}
	parkReturnWakes(t, r, 1)
	finalTerminalWithdrawQueued(t, r, back)
	parkReturnRelease(t, r, release, 0, change, back)
}

func TestFinalTerminalAbandon(t *testing.T) {
	r, fake := parkReturnHarness(t)
	release := parkReturnReserve(t, r)
	change, fail := finalTerminalLeave(t, r)
	pass := errors.New("pass failed")
	rollback := errors.New("rollback failed")
	refusal := &finalTerminalCause{errors.Join(pass, rollback), r, t}
	fail(refusal)
	finalTerminalDeferred(t, r, fake)

	release()
	parkReturnWakes(t, r, 1)
	if r.tableReserved || r.parked != nil || r.retryClear {
		t.Fatal("abandonment left the writer or its retry active")
	}
	parkReturnClear(t, r, fake, ExitSwitchDeleted)
	finalTerminalReply(t, r, change, refusal, pass, rollback)
}

func TestFinalTerminalReleaseFirst(t *testing.T) {
	r, fake := parkReturnHarness(t)
	original := r.Table()
	release := parkReturnReserve(t, r)
	change, fail := finalTerminalLeave(t, r)
	release()
	parkReleaseQuiet(t, r, change.done)
	if r.parked != nil || r.tableReserved || r.retryClear || r.owed.Load() != change {
		t.Fatal("early release kept the writer or retired its answer")
	}

	cause := errors.New("pass failed")
	refusal := fmt.Errorf("reload failed: %w", cause)
	fail(refusal)
	if r.tableReserved || r.parked != nil || r.retryClear {
		t.Fatal("late failure revived the released reservation")
	}
	parkReturnClear(t, r, fake, ExitSwitchDeleted)
	finalTerminalReply(t, r, change, refusal, cause)

	fresh := parkReturnReserve(t, r)
	release()
	if !r.tableReserved {
		t.Fatal("stale release cleared the new reservation")
	}
	queued := parkReturnOffer(t, r, original)
	parkReturnWakes(t, r, 1)
	release()
	parkReleaseHeld(t, r)
	if r.parked != queued {
		t.Fatal("stale release displaced the new writer")
	}
	finalTerminalWithdrawQueued(t, r, queued)
	parkReturnRelease(t, r, fresh, 0, queued)
}

func TestFinalTerminalErrors(t *testing.T) {
	failure := errors.New("pass failed")
	left := fmt.Errorf("reload failed: %w", ErrTableLeft)
	stop := fmt.Errorf("reload failed: %w", ErrStopping)
	for _, tc := range []struct {
		name   string
		answer error
		cause  error
		ended  bool
	}{
		{"left", ErrTableLeft, ErrTableLeft, false},
		{"wrapped left", left, ErrTableLeft, false},
		{"joined left", errors.Join(failure, left), ErrTableLeft, false},
		{"stopping", ErrStopping, ErrStopping, false},
		{"wrapped stopping", stop, ErrStopping, false},
		{"joined stopping", errors.Join(failure, stop), ErrStopping, false},
		{"shutdown", ErrStopping, ErrStopping, true},
		// Run answers ErrStopping at shutdown. Isolate ended from the error check.
		{"ended with failure", failure, failure, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := parkReturnHarness(t)
			release := parkReturnReserve(t, r)
			change := finalTerminalQueue(t, r)
			before := r.inForce.Load()
			fail := finalTerminalTake(t, r, change)
			if tc.cause == ErrTableLeft && !r.LeaveTable(change.done) {
				t.Fatal("withdrawal lost on the taken final offer")
			}
			if tc.ended {
				r.ending.Lock()
				r.ended = true
				r.ending.Unlock()
			}

			fail(tc.answer)
			finalTerminalRetired(t, r, before, change, nil)
			if r.tableReserved || r.retryClear || r.parked != change {
				t.Fatal("terminal answer changed the parked reservation")
			}
			if !tc.ended {
				parkReleaseHeld(t, r)
				parkReturnClear(t, r, fake, ExitSwitchDeleted)
			}
			finalTerminalReply(t, r, change, tc.answer, tc.cause)
			release()
			if r.tableReserved || r.retryClear || r.parked != nil {
				t.Fatal("release retained a terminal reservation")
			}
			parkReleaseQuiet(t, r, change.done)
		})
	}
}

func TestFinalTerminalDisplaced(t *testing.T) {
	for _, state := range []string{"queued", "taken"} {
		t.Run(state, func(t *testing.T) {
			r, _ := parkReturnHarness(t)
			original := r.Table()
			release := parkReturnReserve(t, r)
			change := finalTerminalQueue(t, r)
			before := r.inForce.Load()
			var fail func(error)
			if state == "taken" {
				fail = finalTerminalTake(t, r, change)
			} else {
				parkReturnWakes(t, r, 1)
			}

			// Only the kernel admits this overlap. The client serializes offers.
			newer := parkReturnOffer(t, r, original)
			parkReturnWakes(t, r, 1)
			cause := errors.New("pass failed")
			refusal := fmt.Errorf("reload failed: %w", cause)
			if fail != nil {
				parkReleaseQuiet(t, r, change.done)
				fail(refusal)
			}
			finalTerminalRetired(t, r, before, change, newer)
			if r.tableReserved || r.retryClear || r.parked != change {
				t.Fatal("displacement returned or transferred the old reservation")
			}
			parkReleaseHeld(t, r)
			if fail != nil {
				finalTerminalReply(t, r, change, refusal, cause)
			} else {
				err := <-change.done
				if err == nil || errors.Is(err, ErrTableLeft) || errors.Is(err, ErrStopping) {
					t.Fatalf("unexpected supersession reply %v", err)
				}
				parkReleaseQuiet(t, r, change.done)
			}
			parkReleaseQuiet(t, r, newer.done)
			finalTerminalWithdrawQueued(t, r, newer)
			parkReturnRelease(t, r, release, 0, change, newer)
		})
	}
}
