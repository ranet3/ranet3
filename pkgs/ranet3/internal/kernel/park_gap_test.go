// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import "testing"

func parkGapReserve(t *testing.T) (*Reconciler, *fakeKernel) {
	t.Helper()
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	fake.fallback = &fallbackSets{tun: r.rt.Interface}
	release, wait, err := r.ReserveTable()
	if err != nil || release == nil || wait != nil {
		t.Fatalf("ReserveTable returned release %t, wait %t and error %v", release != nil, wait != nil, err)
	}
	t.Cleanup(release)
	return r, fake
}

func parkGapRefuseNesting(t *testing.T, r *Reconciler) {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if err == nil || err == ErrStopping || release != nil || wait != nil {
		t.Fatalf("nested reservation returned release %t, wait %t and error %v", release != nil, wait != nil, err)
	}
}

func parkGapClear(t *testing.T, r *Reconciler, fake *fakeKernel, want ExitSwitch) {
	t.Helper()
	held := fake.fallback
	if held == nil || fake.fallbackDeletes != 0 {
		t.Fatal("expected an intact switch before guardedClear")
	}
	if got, fault := r.guardedClear(); got != want || fault != "" {
		t.Fatalf("guardedClear returned %q with fault %q, want %q without a fault", got, fault, want)
	}
	if want == ExitSwitchDeleted {
		if fake.fallback != nil || fake.fallbackDeletes != 1 {
			t.Fatalf("switch present %t after %d deletes, want absent after one", fake.fallback != nil, fake.fallbackDeletes)
		}
	} else if fake.fallback != held || fake.fallbackDeletes != 0 {
		t.Fatalf("guardedClear changed the switch or deleted it %d times", fake.fallbackDeletes)
	}
}

func parkGapCheckReservation(t *testing.T, r *Reconciler, wantActive, wantRetry bool) {
	t.Helper()
	r.ending.Lock()
	active, retry := r.tableReserved, r.retryClear
	r.ending.Unlock()
	if active != wantActive || retry != wantRetry {
		t.Fatalf("active reservation %t and deferred clear %t, want %t and %t", active, retry, wantActive, wantRetry)
	}
}

// A key under judgment makes a keyless offer require a reply. The startup
// case uses this condition only to test admission in isolation.
func parkGapOffer(t *testing.T, r *Reconciler, fake *fakeKernel) (<-chan error, error) {
	t.Helper()
	parkGapClear(t, r, fake, ExitSwitchNotAttempted)
	change, err := r.prepareTable(fallbackTestTable(), exitPassOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}
	parkGapCheckReservation(t, r, true, true)
	r.ending.Lock()
	r.judging = true
	r.ending.Unlock()
	defer r.judged()
	answer, err := r.acceptTable(change)
	if err != nil {
		parkGapCheckReservation(t, r, true, true)
	} else {
		parkGapCheckReservation(t, r, false, false)
	}
	return answer, err
}

func TestParkGapStartupRefusalKeepsReservation(t *testing.T) {
	r, fake := parkGapReserve(t)
	answer, err := parkGapOffer(t, r, fake)
	if err == nil || answer != nil || r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatalf("expected refusal before the first pass, got answer %t and error %v", answer != nil, err)
	}
	select {
	case <-r.reload:
		t.Fatal("refusal woke the loop")
	default:
	}
	parkGapRefuseNesting(t, r)
	parkGapClear(t, r, fake, ExitSwitchNotAttempted)
}

func TestParkGapAnswerlessAdoptionKeepsReservation(t *testing.T) {
	r, fake := parkGapReserve(t)
	close(r.firstPass)
	next := fallbackTestTable()
	next.change = r.Table().change + 1
	answer, err := r.SetTable(next, exitPassOverlay, nil)
	if err != nil || answer != nil || r.owed.Load() != nil {
		t.Fatalf("expected answerless acceptance, got answer %t and error %v", answer != nil, err)
	}
	parkGapClear(t, r, fake, ExitSwitchKeptForNewerTable)
	parkGapCheckReservation(t, r, true, false)
	if !r.adopt() || r.next.Load() != nil || r.Table().change != next.change {
		t.Fatal("the loop did not take and publish the answerless change")
	}
	parkGapRefuseNesting(t, r)
	parkGapClear(t, r, fake, ExitSwitchNotAttempted)
}

func parkGapPending(t *testing.T) (*Reconciler, *fakeKernel, <-chan error) {
	t.Helper()
	r, fake := parkGapReserve(t)
	close(r.firstPass)
	answer, err := parkGapOffer(t, r, fake)
	if err != nil || cap(answer) != 1 || len(answer) != 0 {
		t.Fatalf("expected one empty reply slot, got length %d, capacity %d and error %v", len(answer), cap(answer), err)
	}
	if change := r.next.Load(); change == nil || change != r.owed.Load() || change.done != answer {
		t.Fatal("the queued change does not own the answer")
	}
	select {
	case <-r.reload:
	default:
		t.Fatal("acceptance did not wake the loop")
	}
	parkGapRefuseNesting(t, r)
	parkGapClear(t, r, fake, ExitSwitchKeptForNewerTable)
	return r, fake, answer
}

func TestParkGapTakenOfferAllowsClear(t *testing.T) {
	r, fake, answer := parkGapPending(t)

	// This probes exclusion alone. Run would finish this keyless adoption
	// before clearing. No tentative pass or reply runs during the delete.
	r.ending.Lock()
	change := r.next.Swap(nil)
	r.ending.Unlock()
	if change == nil || change.done != answer || !change.outcome.CompareAndSwap(tableHanded, tableTaken) {
		t.Fatal("the loop could not take the queued offer")
	}
	parkGapRefuseNesting(t, r)
	parkGapDelete(t, r, fake)
	if len(answer) != 0 || !r.LeaveTable(answer) {
		t.Fatal("the taken change did not remain open to withdrawal")
	}
	r.notTaken(change, ErrTableLeft)
	parkGapCheckWithdrawal(t, answer)
}

func TestParkGapDeletionWhileWithdrawalReplyWaits(t *testing.T) {
	r, fake, answer := parkGapPending(t)
	if !r.LeaveTable(answer) || r.adopt() {
		t.Fatal("the queued withdrawal did not prevent adoption")
	}
	if r.next.Load() != nil || r.owed.Load() != nil || len(answer) != 1 {
		t.Fatal("expected an empty slot and a buffered withdrawal reply")
	}
	parkGapRefuseNesting(t, r)

	// Adoption has already sent the refusal. The writer has yet to read it.
	parkGapDelete(t, r, fake)
	parkGapCheckWithdrawal(t, answer)
}

type parkGapSwitch struct {
	switcher
	duringDelete func()
}

func (s parkGapSwitch) deleteFallback() error {
	s.duringDelete()
	return s.switcher.deleteFallback()
}

// Only writer calls overlap deletion. The loop cannot reply from here.
func parkGapDelete(t *testing.T, r *Reconciler, fake *fakeKernel) {
	t.Helper()
	var done <-chan struct{}
	r.sw = parkGapSwitch{r.sw, func() {
		release, wait, err := r.ReserveTable()
		if err != nil || release != nil || wait == nil {
			t.Fatalf("reservation during deletion returned release %t, wait %t and error %v", release != nil, wait != nil, err)
		}
		done = wait
		select {
		case <-done:
			t.Fatal("the deletion wait ended before the backend deleted the switch")
		default:
		}
		if reply, err := r.SetTable(fallbackTestTable(), exitPassOverlay, nil); err == nil || reply != nil {
			t.Fatal("the reconciler accepted a table during deletion")
		}
	}}
	parkGapClear(t, r, fake, ExitSwitchDeleted)
	parkGapCheckReservation(t, r, false, false)
	select {
	case <-done:
	default:
		t.Fatal("the deletion wait did not end with guardedClear")
	}
	parkGapRefuseNesting(t, r)
}

func parkGapCheckWithdrawal(t *testing.T, answer <-chan error) {
	t.Helper()
	select {
	case err := <-answer:
		if err != ErrTableLeft {
			t.Fatalf("withdrawal returned %v, want %v", err, ErrTableLeft)
		}
	default:
		t.Fatal("missing withdrawal reply")
	}
}
