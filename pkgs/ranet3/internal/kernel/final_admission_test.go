// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"reflect"
	"testing"
)

const (
	finalAdmissionStarting = "kernel: sourced reconciler has not finished starting"
	finalAdmissionDeleting = "kernel: cannot accept cap.table during kill switch deletion"
)

func finalAdmissionUnchanged(t *testing.T, r *Reconciler) func() {
	t.Helper()
	r.ending.Lock()
	active, parked, retry := r.tableReserved, r.parked, r.retryClear
	ended, judging, clearing := r.ended, r.judging, r.clearDone
	r.ending.Unlock()

	next, owed := r.next.Load(), r.owed.Load()
	judged, reply := r.judgedReload, r.activeReload
	published, current, working := r.inForce.Load(), r.Table(), r.table
	changed := r.sourcedChanged.Load()
	var answer chan error
	var outcome int32
	var prior Table
	if owed != nil {
		answer, outcome, prior = owed.done, owed.outcome.Load(), owed.table
	}
	return func() {
		t.Helper()
		r.ending.Lock()
		sameOwner := r.tableReserved == active && r.parked == parked && r.retryClear == retry
		samePass := r.ended == ended && r.judging == judging && r.clearDone == clearing
		r.ending.Unlock()
		if !sameOwner || !samePass {
			t.Fatal("final offer changed the reservation, retry or pass state")
		}
		if r.next.Load() != next || r.owed.Load() != owed || r.judgedReload != judged || r.activeReload != reply {
			t.Fatal("final offer changed the queue, withdrawal target or taken offer")
		}
		if owed != nil && (owed.done != answer || owed.outcome.Load() != outcome || !reflect.DeepEqual(owed.table, prior)) {
			t.Fatal("final offer changed the outstanding table, answer or outcome")
		}
		if r.inForce.Load() != published || r.sourcedChanged.Load() != changed ||
			!reflect.DeepEqual(r.Table(), current) || !reflect.DeepEqual(r.table, working) {
			t.Fatal("final offer changed the published or working state")
		}
		parkReleaseQuiet(t, r, answer)
	}
}

func finalAdmissionPrepare(t *testing.T, r *Reconciler) func() (<-chan error, error) {
	t.Helper()
	check := finalAdmissionUnchanged(t, r)
	next := fallbackTestTable()
	next.change = 2
	submit, err := r.PrepareFinalTable(next, r.rt.Overlay, r.rt.Announced)
	if err != nil || submit == nil {
		t.Fatalf("PrepareFinalTable returned a function %t and error %v", submit != nil, err)
	}
	check()
	return submit
}

func finalAdmissionRefusal(t *testing.T, r *Reconciler, submit func() (<-chan error, error)) error {
	t.Helper()
	check := finalAdmissionUnchanged(t, r)
	answer, err := submit()
	if answer != nil || err == nil || err.Error() == "" {
		t.Fatalf("final submission returned an answer %t and error %v", answer != nil, err)
	}
	check()
	if errors.Is(err, ErrTableLeft) {
		t.Fatalf("immediate refusal reported withdrawal with %v", err)
	}
	return err
}

func finalAdmissionMissingReservation(t *testing.T, r *Reconciler, submit func() (<-chan error, error)) {
	t.Helper()
	err := finalAdmissionRefusal(t, r, submit)
	if errors.Is(err, ErrStopping) || err.Error() == ErrStopping.Error() ||
		err.Error() == finalAdmissionStarting || err.Error() == finalAdmissionDeleting {
		t.Fatalf("missing reservation returned an unrelated refusal %v", err)
	}
}

func TestFinalAdmissionWithoutReservation(t *testing.T) {
	t.Run("answerless", func(t *testing.T) {
		r, _ := parkReturnHarness(t)
		finalAdmissionMissingReservation(t, r, finalAdmissionPrepare(t, r))
		release := parkReturnReserve(t, r)
		parkReturnRelease(t, r, release, 0)
	})
	t.Run("reply required", func(t *testing.T) {
		r, _ := finalAdmissionHarness(t, true)
		submit := finalAdmissionPrepare(t, r)
		close(r.firstPass)
		finalAdmissionMissingReservation(t, r, submit)
	})
}

func TestFinalAdmissionParked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		taken bool
	}{
		{"queued", false},
		{"taken", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := parkReturnHarness(t)
			release := parkReturnReserve(t, r)
			defer release()
			submit := finalAdmissionPrepare(t, r)
			var answer <-chan error
			if tc.taken {
				answer = parkReturnTakeKey(t, r).done
			} else {
				answer = parkReleaseOffer(t, r, r.Table())
			}
			r.ending.Lock()
			parked, active := r.parked, r.tableReserved
			r.ending.Unlock()
			if active || parked == nil || parked != r.owed.Load() || parked.done != answer {
				t.Fatal("the first offer did not park the reservation on its answer")
			}
			finalAdmissionMissingReservation(t, r, submit)
			parkReleaseHeld(t, r)
			if !r.LeaveTable(answer) {
				t.Fatal("the first offer lost its withdrawal right")
			}
		})
	}
}

func finalAdmissionHarness(t *testing.T, starting bool) (*Reconciler, *fakeKernel) {
	t.Helper()
	if !starting {
		return parkReturnHarness(t)
	}
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	fake.fallback = &fallbackSets{tun: r.rt.Interface}
	current := r.Table()
	parkReturnKey(&current.Sourced)
	r.table = current
	r.inForce.Store(&current)
	return r, fake
}

func TestFinalAdmissionPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		starting bool
		reserved bool
		ended    bool
	}{
		{"first pass", true, false, false},
		{"first pass with reservation", true, true, false},
		{"ended", false, false, true},
		{"ended with reservation", false, true, true},
		{"ended before first pass", true, false, true},
		{"ended before first pass with reservation", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := finalAdmissionHarness(t, tc.starting)
			var release func()
			if tc.reserved {
				release = parkReturnReserve(t, r)
				parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
			}
			submit := finalAdmissionPrepare(t, r)
			if tc.ended {
				r.ending.Lock()
				r.ended = true
				r.ending.Unlock()
				err := finalAdmissionRefusal(t, r, submit)
				if err != ErrStopping || !errors.Is(err, ErrStopping) {
					t.Fatalf("final submission returned %v, want ErrStopping", err)
				}
				if release != nil {
					release()
					parkReturnWakes(t, r, 0)
				}
				return
			}
			err := finalAdmissionRefusal(t, r, submit)
			if err.Error() != finalAdmissionStarting || errors.Is(err, ErrStopping) {
				t.Fatalf("final submission returned %v, want %q", err, finalAdmissionStarting)
			}
			if release != nil {
				parkReleaseHeld(t, r)
				parkReturnRelease(t, r, release, 1)
			}
		})
	}
}

func TestFinalAdmissionDuringDeletion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		starting bool
		want     string
	}{
		{"deletion", false, finalAdmissionDeleting},
		{"first pass before deletion", true, finalAdmissionStarting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := finalAdmissionHarness(t, tc.starting)
			r.enabled.Store(true)
			submit := finalAdmissionPrepare(t, r)

			// At the handoff from guardedClear to clearFallback, writers can only wait.
			done := make(chan struct{})
			r.ending.Lock()
			if r.ended || r.next.Load() != nil || r.tableReserved || r.clearDone != nil {
				r.ending.Unlock()
				t.Fatal("the loop cannot start deletion")
			}
			r.clearDone = done
			r.ending.Unlock()
			release, wait, err := r.ReserveTable()
			if release != nil || wait != done || err != nil {
				t.Fatal("the writer did not have to wait for deletion")
			}
			err = finalAdmissionRefusal(t, r, submit)
			if err.Error() != tc.want || errors.Is(err, ErrStopping) {
				t.Fatalf("final submission returned %v, want %q", err, tc.want)
			}
			select {
			case <-wait:
				t.Fatal("refusal ended the deletion wait")
			default:
			}

			step, fault := r.clearFallback()
			r.ending.Lock()
			r.clearDone = nil
			close(done)
			r.ending.Unlock()
			if step != ExitSwitchDeleted || fault != "" || fake.fallback != nil || fake.fallbackDeletes != 1 {
				t.Fatalf("clear returned %q, %q with %d deletes", step, fault, fake.fallbackDeletes)
			}
			parkReturnWakes(t, r, 0)
		})
	}
}
