// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import "testing"

func parkReturnHarness(t *testing.T) (*Reconciler, *fakeKernel) {
	t.Helper()
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	close(r.firstPass)
	fake.fallback = &fallbackSets{tun: r.rt.Interface}
	return r, fake
}

func parkReturnReserve(t *testing.T, r *Reconciler) func() {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if err != nil || wait != nil || release == nil {
		t.Fatalf("ReserveTable returned release %t, wait %t, error %v", release != nil, wait != nil, err)
	}
	return release
}

func parkReturnWakes(t *testing.T, r *Reconciler, want int) {
	t.Helper()
	if want == 1 {
		select {
		case <-r.reload:
		default:
			t.Fatal("missing reload wake")
		}
	}
	if len(r.reload) != 0 {
		t.Fatal("unexpected reload wake")
	}
}

func parkReturnClear(t *testing.T, r *Reconciler, fake *fakeKernel, want ExitSwitch) {
	t.Helper()
	state, fault := r.guardedClear()
	if state != want || fault != "" {
		t.Fatalf("guardedClear returned %q with fault %q, want %q", state, fault, want)
	}
	if want == ExitSwitchDeleted {
		if fake.fallback != nil || fake.fallbackDeletes != 1 {
			t.Fatalf("switch present %t after %d deletes", fake.fallback != nil, fake.fallbackDeletes)
		}
	} else if fake.fallback == nil || fake.fallbackDeletes != 0 || !r.retryClear {
		t.Fatalf("switch present %t, deletes %d, retry %t", fake.fallback != nil, fake.fallbackDeletes, r.retryClear)
	}
	parkReturnWakes(t, r, 0)
}

// At acceptance only the presence of the sourced key matters.
func parkReturnKey[T any](key **T) {
	*key = new(T)
}

func parkReturnOffer(t *testing.T, r *Reconciler, table Table) *accepted {
	t.Helper()
	var answer <-chan error
	var err error
	if table.Sourced == nil {
		answer, err = r.SetTable(table, r.rt.Overlay, r.rt.Announced)
	} else {
		answer, err = r.acceptTable(&accepted{
			table:     table,
			overlay:   r.rt.Overlay,
			announced: r.rt.Announced,
			addresses: r.addresses,
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	change := r.next.Load()
	if change == nil || change != r.owed.Load() || change.done != answer || cap(answer) != 1 || len(answer) != 0 {
		t.Fatal("acceptance did not queue the withdrawal target with one empty reply slot")
	}
	if r.tableReserved || r.retryClear {
		t.Fatalf("after acceptance active %t, retry %t", r.tableReserved, r.retryClear)
	}
	return change
}

// Only the loop takes and confirms a sourced change. A second offer can
// arrive between these steps, while the old table is still published.
func parkReturnTake(t *testing.T, r *Reconciler, change *accepted) {
	t.Helper()
	parkReturnWakes(t, r, 1)
	r.ending.Lock()
	next := r.next.Swap(nil)
	r.judging = next != nil && next.table.Sourced != nil
	r.ending.Unlock()
	if next != change || !change.outcome.CompareAndSwap(tableHanded, tableTaken) {
		t.Fatal("the loop could not take the accepted change")
	}
	if r.table.Sourced == nil && next.table.Sourced == nil {
		t.Fatal("neither table has a key to judge")
	}
	r.table, r.addresses = next.table, next.addresses
	r.plat.retable(r.table)
	r.activeReload, r.judgedReload = next.done, next
}

func parkReturnTakeKey(t *testing.T, r *Reconciler) *accepted {
	t.Helper()
	keyed := r.Table()
	keyed.change = 1
	parkReturnKey(&keyed.Sourced)
	change := parkReturnOffer(t, r, keyed)
	parkReturnTake(t, r, change)
	return change
}

func parkReturnConfirm(t *testing.T, r *Reconciler) {
	t.Helper()
	change := r.judgedReload
	if !change.outcome.CompareAndSwap(tableTaken, tableConfirmed) {
		t.Fatal("the loop lost confirmation")
	}
	confirmed := r.table
	r.inForce.Store(&confirmed)
	r.judged()
	r.answerTable(change, nil)
	r.activeReload, r.judgedReload = nil, nil
}

func parkReturnBuffered(t *testing.T, r *Reconciler, change *accepted) {
	t.Helper()
	if len(change.done) != 1 || change.outcome.Load() != tableConfirmed || r.Table().change != change.table.change {
		t.Fatalf("change %d lacks a buffered reply or confirmation", change.table.change)
	}
	if r.next.Load() != nil || r.owed.Load() != nil || r.LeaveTable(change.done) {
		t.Fatal("the confirmed change still occupies the queue or withdrawal slot")
	}
	if !r.tableReserved || r.retryClear {
		t.Fatalf("before receipt active %t, retry %t", r.tableReserved, r.retryClear)
	}
	parkReturnWakes(t, r, 0)
}

func parkReturnReceive(t *testing.T, change *accepted) {
	t.Helper()
	select {
	case err, ok := <-change.done:
		if !ok || err != nil {
			t.Fatalf("change %d replied with %v, open %t", change.table.change, err, ok)
		}
	default:
		t.Fatalf("change %d has no reply", change.table.change)
	}
}

func parkReturnRelease(t *testing.T, r *Reconciler, release func(), wakes int, changes ...*accepted) {
	t.Helper()
	published := r.inForce.Load()
	release()
	parkReturnWakes(t, r, wakes)
	if r.tableReserved || r.retryClear {
		t.Fatalf("after release active %t, retry %t", r.tableReserved, r.retryClear)
	}
	if r.inForce.Load() != published || r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatal("release changed the published table, queue or withdrawal target")
	}
	for _, change := range changes {
		select {
		case <-change.done:
			t.Fatalf("release left another reply for change %d", change.table.change)
		default:
		}
	}
	fresh := parkReturnReserve(t, r)
	fresh()
	parkReturnWakes(t, r, 0)
}

func TestParkReturnRestoration(t *testing.T) {
	r, fake := parkReturnHarness(t)
	release := parkReturnReserve(t, r)
	original := r.Table()

	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	first := parkReturnTakeKey(t, r)
	parkReturnConfirm(t, r)
	parkReturnBuffered(t, r, first)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	parkReturnReceive(t, first)

	original.change = 2
	restore := parkReturnOffer(t, r, original)
	parkReturnTake(t, r, restore)
	parkReturnConfirm(t, r)
	parkReturnBuffered(t, r, restore)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	parkReturnReceive(t, restore)
	parkReturnRelease(t, r, release, 1, first, restore)

	parkReturnClear(t, r, fake, ExitSwitchDeleted)
}

func TestParkReturnAcceptanceCoversRetry(t *testing.T) {
	r, fake := parkReturnHarness(t)
	release := parkReturnReserve(t, r)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	change := parkReturnTakeKey(t, r)
	parkReturnClear(t, r, fake, ExitSwitchDeleted)
	if r.owed.Load() != change || len(change.done) != 0 {
		t.Fatal("deletion retired the pending change or sent a reply")
	}
	parkReturnConfirm(t, r)
	parkReturnBuffered(t, r, change)
	parkReturnReceive(t, change)
	parkReturnRelease(t, r, release, 0, change)
}

func TestParkReturnAdoptionOnly(t *testing.T) {
	r, fake := parkReturnHarness(t)
	plain := r.Table()
	add := parkReturnTakeKey(t, r)
	parkReturnConfirm(t, r)
	parkReturnReceive(t, add)

	plain.change = 2
	remove := parkReturnOffer(t, r, plain)
	parkReturnTake(t, r, remove)

	// The key is still published at acceptance but gone at adoption.
	release := parkReturnReserve(t, r)
	plain.change = 3
	next := parkReturnOffer(t, r, plain)
	parkReturnConfirm(t, r)
	parkReturnReceive(t, remove)
	if r.owed.Load() != next || len(next.done) != 0 || r.Table().Sourced != nil || r.tableReserved {
		t.Fatal("removal did not leave the keyless successor awaiting adoption")
	}
	parkReturnWakes(t, r, 1)
	if !r.adopt() {
		t.Fatal("the loop refused the keyless successor")
	}
	parkReturnBuffered(t, r, next)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	parkReturnReceive(t, next)
	parkReturnRelease(t, r, release, 1, next)
}
