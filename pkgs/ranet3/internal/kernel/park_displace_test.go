// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"testing"
	"time"
)

const parkDisplaceTimeout = 5 * time.Second

func TestParkDisplaceSlot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply bool
	}{
		{"before judgment", true},
		{"after judgment", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			close(r.firstPass)
			// A first key under judgment can require replies even if it fails.
			r.judging = true
			release := parkDisplaceReserve(t, r)
			old := parkDisplaceAccept(t, r, fallbackTestTable(), true)
			if !tc.reply {
				r.judged()
			}
			next := parkDisplaceAccept(t, r, fallbackTestTable(), tc.reply)
			if tc.reply {
				r.judged()
			}
			if old.outcome.Load() != tableHanded || r.LeaveTable(old.answer) {
				t.Fatal("supersession changed the old outcome or allowed withdrawal")
			}
			parkDisplaceReply(t, old, false)
			parkDisplaceFinish(t, r, fake, old, next, release, false)
		})
	}
}

func TestParkDisplaceTaken(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reply    bool
		newOwner bool
	}{
		{"before publication", true, false},
		{"after publication", false, false},
		{"new owner", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := fallbackHarness(t, nil)
			close(r.firstPass)
			// The published key requires replies until its removal is confirmed.
			current := r.Table()
			parkDisplaceKey(&current.Sourced)
			r.inForce.Store(&current)
			r.table = current
			release := parkDisplaceReserve(t, r)
			old := parkDisplaceRemoval(t, r)
			prior := release
			if tc.newOwner {
				prior()
				if r.owed.Load() != old.accepted || r.inForce.Load() != &current || len(r.reload) != 0 {
					t.Fatal("early release disturbed the pending removal")
				}
				release = parkDisplaceReserve(t, r)
			}
			var next parkDisplaceOffer
			if tc.reply {
				next = parkDisplaceAccept(t, r, fallbackTestTable(), true)
				if tc.newOwner {
					prior()
				}
				if r.LeaveTable(old.answer) {
					t.Fatal("the displaced removal was still a withdrawal target")
				}
			}
			if !old.outcome.CompareAndSwap(tableTaken, tableConfirmed) {
				t.Fatal("could not confirm the removal")
			}
			confirmed := r.table
			r.inForce.Store(&confirmed)
			r.judged()
			if !tc.reply {
				next = parkDisplaceAccept(t, r, fallbackTestTable(), false)
			}
			parkDisplaceEmpty(t, old)
			parkDisplacePending(t, r, next)
			parkDisplaceStep(t, func() { r.answerTable(old.accepted, nil) })
			r.activeReload, r.judgedReload = nil, nil
			if r.inForce.Load() != &confirmed {
				t.Fatal("the old answer changed the published table")
			}
			parkDisplaceReply(t, old, true)
			parkDisplaceFinish(t, r, fake, old, next, release, tc.newOwner)
		})
	}
}

// Only the presence of the published key enters acceptance of a removal.
func parkDisplaceKey[T any](key **T) {
	*key = new(T)
}

func parkDisplaceRemoval(t *testing.T, r *Reconciler) parkDisplaceOffer {
	t.Helper()
	removal := fallbackTestTable().WithMode(&ExitMode{Fallback: FallbackNone})
	old := parkDisplaceAccept(t, r, removal, true)
	parkDisplaceWake(t, r)
	r.ending.Lock()
	taken := r.next.Swap(nil)
	r.ending.Unlock()
	if taken != old.accepted || !old.outcome.CompareAndSwap(tableHanded, tableTaken) {
		t.Fatal("could not take the removal")
	}
	// Platform key removal precedes the tentative pass.
	r.table, r.addresses = old.table, old.addresses
	r.rt.Overlay, r.rt.Announced = old.overlay, old.announced
	r.plat.retable(old.table)
	r.reloaded = true
	r.activeReload, r.judgedReload = old.done, old.accepted
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	return old
}

func parkDisplaceReserve(t *testing.T, r *Reconciler) func() {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if err != nil || release == nil || wait != nil {
		t.Fatalf("reservation returned release %t, wait %t, error %v", release != nil, wait != nil, err)
	}
	return release
}

func parkDisplaceParked(t *testing.T, r *Reconciler) {
	t.Helper()
	if r.tableReserved {
		t.Fatal("a parked reservation became active")
	}
	if release, wait, err := r.ReserveTable(); err == nil || release != nil || wait != nil || errors.Is(err, ErrStopping) {
		t.Fatal("a parked reservation did not exclude a second writer")
	}
}

type parkDisplaceOffer struct {
	*accepted
	answer <-chan error
}

func parkDisplaceAccept(t *testing.T, r *Reconciler, table Table, reply bool) parkDisplaceOffer {
	t.Helper()
	change, err := r.prepareTable(table, exitPassOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}
	var answer <-chan error
	parkDisplaceStep(t, func() { answer, err = r.acceptTable(change) })
	if err != nil || answer != change.done || (answer != nil) != reply || reply && cap(answer) != 1 {
		t.Fatalf("acceptance returned reply %t, want %t, error %v", answer != nil, reply, err)
	}
	offer := parkDisplaceOffer{change, answer}
	parkDisplacePending(t, r, offer)
	return offer
}

func parkDisplacePending(t *testing.T, r *Reconciler, change parkDisplaceOffer) {
	t.Helper()
	var owed *accepted
	if change.answer != nil {
		owed = change.accepted
	}
	if r.next.Load() != change.accepted || r.owed.Load() != owed || change.outcome.Load() != tableHanded {
		t.Fatal("the slot or withdrawal target changed")
	}
	parkDisplaceEmpty(t, change)
	parkDisplaceParked(t, r)
}

func parkDisplaceFinish(t *testing.T, r *Reconciler, fake *fakeKernel, old, next parkDisplaceOffer, release func(), rearm bool) {
	t.Helper()
	parkDisplacePending(t, r, next)
	parkDisplaceWake(t, r)
	var adopted bool
	parkDisplaceStep(t, func() { adopted = r.adopt() })
	if !adopted || r.inForce.Load() != &next.table || r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatal("the successor was not published and retired")
	}
	if next.answer != nil && (next.outcome.Load() != tableConfirmed || len(next.answer) != 1) {
		t.Fatal("the successor lacks a buffered confirmation")
	}
	if len(r.reload) != 0 || r.tableReserved != rearm {
		t.Fatalf("after adoption got %d wakes, active %t, want 0 and %t", len(r.reload), r.tableReserved, rearm)
	}
	if fake.fallback == nil || fake.fallbackDeletes != 0 {
		t.Fatal("the switch did not survive adoption")
	}
	if rearm {
		state, fault := r.guardedClear()
		if state != ExitSwitchNotAttempted || fault != "" || fake.fallback == nil || len(r.reload) != 0 {
			t.Fatalf("the new owner's clear returned %v, %q with %d wakes", state, fault, len(r.reload))
		}
	} else {
		parkDisplaceParked(t, r)
		parkDisplaceClear(t, r, fake)
	}
	if next.answer != nil {
		parkDisplaceReply(t, next, true)
	}
	release()
	if rearm {
		parkDisplaceWake(t, r)
		parkDisplaceClear(t, r, fake)
	}
	if len(r.reload) != 0 || r.inForce.Load() != &next.table || r.owed.Load() != nil || r.next.Load() != nil {
		t.Fatal("release changed the successor or left an extra wake")
	}
	parkDisplaceEmpty(t, old)
	parkDisplaceEmpty(t, next)
	parkDisplaceReserve(t, r)()
}

func parkDisplaceClear(t *testing.T, r *Reconciler, fake *fakeKernel) {
	t.Helper()
	state, fault := r.guardedClear()
	if state != ExitSwitchDeleted || fault != "" || fake.fallback != nil || fake.fallbackDeletes != 1 {
		t.Fatalf("clear returned %v, %q after %d deletes", state, fault, fake.fallbackDeletes)
	}
}

func parkDisplaceReply(t *testing.T, change parkDisplaceOffer, success bool) {
	t.Helper()
	select {
	case err, ok := <-change.answer:
		if !ok || (err == nil) != success || errors.Is(err, ErrTableLeft) || errors.Is(err, ErrStopping) {
			t.Fatalf("reply returned %v, open %t, want success %t", err, ok, success)
		}
	default:
		t.Fatal("missing buffered reply")
	}
	parkDisplaceEmpty(t, change)
}

func parkDisplaceEmpty(t *testing.T, change parkDisplaceOffer) {
	t.Helper()
	if change.done != change.answer {
		t.Fatal("the reply channel changed")
	}
	select {
	case err := <-change.answer:
		t.Fatalf("unexpected reply %v", err)
	default:
	}
}

func parkDisplaceWake(t *testing.T, r *Reconciler) {
	t.Helper()
	select {
	case <-r.reload:
	default:
		t.Fatal("missing reload wake")
	}
}

func parkDisplaceStep(t *testing.T, step func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		step()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(parkDisplaceTimeout):
		t.Fatal("table handoff stalled")
	}
}
