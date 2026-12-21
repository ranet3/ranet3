// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"testing"
)

func finalRestoreHarness(t *testing.T) (*Reconciler, *fakeKernel) {
	t.Helper()
	r, fake := parkReturnHarness(t)
	original := r.Table()
	original.change = 1
	r.table = original
	r.inForce.Store(&original)
	return r, fake
}

func finalRestoreReservation(t *testing.T, r *Reconciler, want *accepted) {
	t.Helper()
	r.ending.Lock()
	active, parked, retry := r.tableReserved, r.parked, r.retryClear
	r.ending.Unlock()
	if active != (want == nil) || parked != want || retry {
		t.Fatalf("reservation active %t, want %t, parked match %t, retry %t", active, want == nil, parked == want, retry)
	}
	parkReleaseHeld(t, r)
}

func finalRestoreConfirm(t *testing.T, r *Reconciler, change *accepted) {
	t.Helper()
	parkReturnTake(t, r, change)
	parkReturnConfirm(t, r)
	parkReturnBuffered(t, r, change)
	finalRestoreReservation(t, r, nil)
}

func finalRestoreOffer(t *testing.T, r *Reconciler, ordinary bool) *accepted {
	t.Helper()
	final := r.Table().WithMode(nil)
	final.Sourced = &Sourced{To: prefixes(prefix("3fff:1::/64"))}
	final.change = 2
	offer := func() (<-chan error, error) {
		return r.SetTable(final, r.rt.Overlay, r.rt.Announced)
	}
	if !ordinary {
		var err error
		offer, err = r.PrepareFinalTable(final, r.rt.Overlay, r.rt.Announced)
		if err != nil || offer == nil {
			t.Fatalf("PrepareFinalTable returned offer %t, error %v", offer != nil, err)
		}
	}

	first, delayed := final.FirstForReload(r.Table(), true)
	if !delayed || first.change != 0 {
		t.Fatal("removal needs an unstamped first table")
	}
	initial := parkReturnOffer(t, r, first.Normalized())
	finalRestoreReservation(t, r, initial)
	finalRestoreConfirm(t, r, initial)
	parkReturnReceive(t, initial)
	parkReleaseQuiet(t, r, initial.done)

	published := r.inForce.Load()
	answer, err := offer()
	if err != nil {
		t.Fatal(err)
	}
	if r.inForce.Load() != published || published.change != first.change {
		t.Fatal("second offer did not leave the first table in force")
	}
	change := r.next.Load()
	if change == nil || change.table.change != final.change || change != r.owed.Load() ||
		change.done != answer || answer == initial.done || cap(answer) != 1 || len(answer) != 0 {
		t.Fatal("second offer did not queue its own empty reply slot")
	}
	finalRestoreReservation(t, r, change)
	return change
}

func finalRestoreRefuse(t *testing.T, r *Reconciler, change *accepted, preflight bool, err error) {
	t.Helper()
	first := r.inForce.Load()
	if preflight {
		parkReturnWakes(t, r, 1)
		r.ending.Lock()
		next := r.next.Swap(nil)
		r.judging = next != nil && next.table.Sourced != nil
		r.ending.Unlock()
		if next != change || !change.outcome.CompareAndSwap(tableHanded, tableTaken) {
			t.Fatal("could not take the change for preflight")
		}
		if !r.notTaken(change, err) {
			t.Fatal("preflight refusal had no reply")
		}
	} else {
		addresses := r.addresses
		parkReturnTake(t, r, change)
		// A failed pass restores the previous table before retiring the answer.
		r.table, r.addresses = *first, addresses
		r.plat.retable(r.table)
		r.judged()
		r.answerTable(r.judgedReload, err)
		r.activeReload, r.judgedReload = nil, nil
	}
	if r.inForce.Load() != first || r.table.change != first.change || r.judging {
		t.Fatal("refusal did not leave the first table in force with judgment complete")
	}
	if r.next.Load() != nil || r.owed.Load() != nil || len(change.done) != 1 || r.LeaveTable(change.done) {
		t.Fatal("refusal did not retire the change with one buffered reply")
	}
	parkReturnWakes(t, r, 0)
}

func TestFinalRestoreRefusal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		preflight bool
		abort     bool
		ordinary  bool
	}{
		{name: "preflight", preflight: true},
		{name: "judgment"},
		{name: "abort", abort: true},
		{name: "ordinary", ordinary: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := finalRestoreHarness(t)
			release := parkReturnReserve(t, r)
			original := r.Table()
			change := finalRestoreOffer(t, r, tc.ordinary)
			cause := errors.New("route refused")
			want := fmt.Errorf("reload failed with %w", cause)
			finalRestoreRefuse(t, r, change, tc.preflight, want)
			receive := func() {
				t.Helper()
				select {
				case got, ok := <-change.done:
					if !ok || got != want || !errors.Is(got, cause) {
						t.Fatalf("got %v, open %t, want the original refusal and cause", got, ok)
					}
				default:
					t.Fatal("missing refusal")
				}
				parkReleaseQuiet(t, r, change.done)
			}

			if tc.ordinary {
				finalRestoreReservation(t, r, change)
				parkReturnClear(t, r, fake, ExitSwitchDeleted)
				receive()
				parkReturnRelease(t, r, release, 0, change)
				return
			}
			finalRestoreReservation(t, r, nil)
			parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
			if tc.abort {
				parkReturnRelease(t, r, release, 1)
				receive()
				parkReturnClear(t, r, fake, ExitSwitchDeleted)
				return
			}

			receive()
			back := parkReturnOffer(t, r, original)
			if back.table.change != original.change || back.done == change.done {
				t.Fatal("return offer lost the original request or reused the refusal channel")
			}
			finalRestoreReservation(t, r, back)
			finalRestoreConfirm(t, r, back)
			parkReturnReceive(t, back)
			parkReturnRelease(t, r, release, 0, change, back)
			parkReturnClear(t, r, fake, ExitSwitchDeleted)
		})
	}
}

func TestFinalRestoreConfirmed(t *testing.T) {
	r, fake := finalRestoreHarness(t)
	release := parkReturnReserve(t, r)
	change := finalRestoreOffer(t, r, false)
	finalRestoreConfirm(t, r, change)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	parkReturnReceive(t, change)
	parkReturnRelease(t, r, release, 1, change)
	parkReturnClear(t, r, fake, ExitSwitchDeleted)
}
