// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

const guardBlockTimeout = 5 * time.Second

type guardBlockSwitch struct {
	*fakeKernel
	entered chan struct{}
	resume  chan (<-chan struct{})
}

func (s *guardBlockSwitch) deleteFallback() error {
	close(s.entered)
	var wait <-chan struct{}
	select {
	case wait = <-s.resume:
	case <-time.After(guardBlockTimeout):
		s.t.Error("table admission stalled behind switch deletion")
	}
	err := s.fakeKernel.deleteFallback()
	select {
	case <-wait:
		s.t.Error("deletion signaled completion before the backend returned")
	default:
	}
	return err
}

func guardBlockState(t *testing.T, r *Reconciler, want <-chan struct{}) {
	t.Helper()
	r.ending.Lock()
	done, reserved, retry := r.clearDone, r.tableReserved, r.retryClear
	ended, judging := r.ended, r.judging
	r.ending.Unlock()
	if done != want {
		t.Fatal("clearDone does not match the expected deletion channel")
	}
	if reserved || retry || ended || !judging {
		t.Fatalf("table admission changed with reserved %t, retry %t, ended %t and judging %t", reserved, retry, ended, judging)
	}
}

func guardBlockWait(t *testing.T, r *Reconciler) <-chan struct{} {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if release != nil {
		release()
		t.Fatal("reserved a table during deletion")
	}
	if err != nil {
		t.Fatal(err)
	}
	if wait == nil {
		t.Fatal("ReserveTable returned no wait channel during deletion")
	}
	guardBlockState(t, r, wait)
	select {
	case <-wait:
		t.Fatal("ReserveTable returned a ready channel during deletion")
	default:
	}
	return wait
}

func guardBlockStall(t *testing.T, r *Reconciler, fake *fakeKernel, want ExitSwitch, diagnostic string) (wait <-chan struct{}, offer *accepted) {
	t.Helper()
	// A change under judgment is still owed a reply even with next empty.
	answer := make(chan error, 1)
	prior := &accepted{done: answer}
	prior.outcome.Store(tableTaken)
	r.owed.Store(prior)
	r.judging = true
	offer, err := r.prepareTable(r.Table(), exitPassOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}

	s := &guardBlockSwitch{fake, make(chan struct{}), make(chan (<-chan struct{}), 1)}
	r.sw = s
	done := make(chan struct{})
	go func() {
		defer close(done)
		got, why := r.guardedClear()
		if got != want || why != diagnostic {
			t.Errorf("guardedClear returned %q, %q, want %q, %q", got, why, want, diagnostic)
		}
	}()
	defer func() {
		s.resume <- wait
		select {
		case <-done:
			r.sw = fake
		case <-time.After(guardBlockTimeout):
			t.Fatal("guardedClear did not return after deletion")
		}
	}()

	select {
	case <-s.entered:
	case <-done:
		t.Fatal("guardedClear returned without calling deleteFallback")
	case <-time.After(guardBlockTimeout):
		t.Fatal("guardedClear did not reach deleteFallback")
	}
	if !r.ending.TryLock() {
		t.Fatal("deleteFallback holds ending")
	}
	installed := r.clearDone
	r.ending.Unlock()

	wait = guardBlockWait(t, r)
	if wait != installed {
		t.Fatal("ReserveTable did not return the channel installed by guardedClear")
	}
	reply, err := r.acceptTable(offer)
	if err == nil || errors.Is(err, ErrStopping) || reply != nil ||
		err.Error() != "kernel: cannot accept cap.table during kill switch deletion" {
		t.Fatalf("acceptTable during deletion returned reply %v and error %v", reply, err)
	}
	guardBlockState(t, r, wait)
	if offer.done != nil || offer.outcome.Load() != tableHanded || r.next.Load() != nil {
		t.Fatal("refusal changed or queued the prepared table")
	}
	if r.owed.Load() != prior || prior.done != answer || prior.outcome.Load() != tableTaken {
		t.Fatal("refusal changed the prior withdrawal target")
	}
	select {
	case <-answer:
		t.Fatal("refusal answered the prior change")
	case <-r.reload:
		t.Fatal("refusal signaled a reload")
	default:
	}
	if guardBlockWait(t, r) != wait {
		t.Fatal("two admission attempts saw different deletions")
	}
	if !r.LeaveTable(answer) {
		t.Fatal("the prior change could no longer be withdrawn")
	}
	return wait, offer
}

func guardBlockDelete(t *testing.T, r *Reconciler, fake *fakeKernel, want ExitSwitch, diagnostic string) <-chan struct{} {
	t.Helper()
	wait, refused := guardBlockStall(t, r, fake, want, diagnostic)
	select {
	case _, ok := <-wait:
		if ok {
			t.Fatal("deletion sent a value instead of closing the channel")
		}
	default:
		t.Fatal("guardedClear returned with the deletion channel open")
	}

	guardBlockState(t, r, nil)
	release, pending, err := r.ReserveTable()
	if release != nil {
		release()
	}
	if release == nil || pending != nil || err != nil {
		t.Fatalf("ReserveTable after deletion returned release %t, wait %v and error %v", release != nil, pending, err)
	}
	guardBlockState(t, r, nil)

	fresh, err := r.prepareTable(r.Table(), exitPassOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(refused, fresh) {
		t.Fatal("the refused preparation changed during deletion")
	}
	reply, err := r.acceptTable(fresh)
	if err != nil {
		t.Fatalf("acceptTable after deletion failed with %v", err)
	}
	if reply == nil || reply != fresh.done || r.next.Load() != fresh || r.owed.Load() != fresh {
		t.Fatal("fresh acceptance did not publish the prepared table and its reply")
	}
	select {
	case <-r.reload:
	default:
		t.Fatal("fresh acceptance did not signal a reload")
	}
	return wait
}

func TestGuardBlock(t *testing.T) {
	for _, c := range []struct {
		name string
		form fallbackForm
	}{
		{"chains", fakeTableForm},
		{"rejects", fakeRejectsForm},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
			close(r.firstPass)
			fake.switchForm = c.form
			fake.fallback = &fallbackSets{tun: "ranet3"}
			fake.failFallback = errors.New("switch deletion refused")
			first := guardBlockDelete(t, r, fake, ExitSwitchDeletionFailed, fake.failFallback.Error())

			fake.failFallback = nil
			if !r.adopt() {
				t.Fatal("could not take the fresh table before retrying deletion")
			}
			if guardBlockDelete(t, r, fake, ExitSwitchDeleted, "") == first {
				t.Fatal("the retry reused the first deletion channel")
			}
		})
	}
}
