// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"testing"
	"testing/synctest"

	"ranet3.com/pkgs/ranet3/schema"
)

func guardReserveWriter(t *testing.T, r *Reconciler) func() {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if release == nil || wait != nil || err != nil {
		t.Fatalf("reserve returned release %t, wait %v, error %v", release != nil, wait, err)
	}
	released := false
	t.Cleanup(func() {
		if !released {
			release()
		}
	})
	return func() {
		released = true
		release()
	}
}

func guardReserveNested(t *testing.T, r *Reconciler) {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if release != nil || wait != nil || err == nil || err == ErrStopping {
		t.Fatalf("nested reservation returned release %t, wait %v, error %v", release != nil, wait, err)
	}
}

func guardReserveWake(t *testing.T, r *Reconciler, want bool) {
	t.Helper()
	if want {
		select {
		case <-r.reload:
		default:
			t.Fatal("missing reload")
		}
	}
	select {
	case <-r.reload:
		t.Fatal("unexpected reload")
	default:
	}
}

type guardReserveSwitch struct {
	*fakeKernel
	reads int
}

func (s *guardReserveSwitch) form() fallbackForm {
	s.reads++
	return s.fakeKernel.form()
}

func (s *guardReserveSwitch) readFallback(sets fallbackSets) (fallbackRead, error) {
	s.reads++
	return s.fakeKernel.readFallback(sets)
}

func (s *guardReserveSwitch) holdsFallback() (bool, error) {
	s.reads++
	return s.fakeKernel.holdsFallback()
}

func guardReserveSkip(t *testing.T, r *Reconciler, fake *fakeKernel, want ExitSwitch) {
	t.Helper()
	sw := &guardReserveSwitch{fakeKernel: fake}
	r.sw = sw
	held := &fallbackSets{tun: "ranet3"}
	fake.fallback = held
	status := &ExitStatus{}
	r.exitStatus = status
	r.fallbackState, r.fallbackFault = "holding", "last fault"
	r.switchAsked, r.fallbackDropsRead = true, true
	r.fallbackDropped, r.fallbackBytes = 7, 420
	next, owed, current := r.next.Load(), r.owed.Load(), r.inForce.Load()
	cached := r.fallbackClear
	got, diagnostic := r.guardedClear()
	if got != want || diagnostic != "" {
		t.Fatalf("cached %t returned %q, %q, want %q and no diagnostic", cached, got, diagnostic, want)
	}
	if sw.reads != 0 || fake.fallback != held || fake.fallbackWrites != 0 || fake.fallbackDeletes != 0 {
		t.Fatalf("cached %t touched the switch backend", cached)
	}
	if r.fallbackClear != cached || r.fallbackState != "holding" || r.fallbackFault != "last fault" ||
		!r.switchAsked || !r.fallbackDropsRead || r.fallbackDropped != 7 || r.fallbackBytes != 420 || r.exitStatus != status {
		t.Fatalf("cached %t changed switch state", cached)
	}
	if r.next.Load() != next || r.owed.Load() != owed || r.inForce.Load() != current {
		t.Fatal("skipped deletion changed a table pointer")
	}
	guardReserveWake(t, r, false)
}

func TestGuardReserveRelease(t *testing.T) {
	for _, form := range []fallbackForm{fakeTableForm, fakeRejectsForm} {
		t.Run(form.where, func(t *testing.T) {
			r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
			fake.switchForm = form
			first := guardReserveWriter(t, r)
			guardReserveNested(t, r)
			r.fallbackClear = true
			guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
			first()
			guardReserveWake(t, r, true)
			if r.adopt() || r.next.Load() != nil || r.owed.Load() != nil {
				t.Fatal("aborted writer left an offer")
			}

			second := guardReserveWriter(t, r)
			r.fallbackClear = false
			guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
			first()
			guardReserveWake(t, r, false)
			guardReserveNested(t, r)
			second()
			guardReserveWake(t, r, true)
			second()
			guardReserveWake(t, r, false)

			abort := guardReserveWriter(t, r)
			for range 2 {
				guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
			}
			abort()
			guardReserveWake(t, r, true)
			if r.next.Load() != nil || r.owed.Load() != nil {
				t.Fatal("aborted writer left an offer after two skips")
			}

			unused := guardReserveWriter(t, r)
			unused()
			guardReserveWake(t, r, false)
			got, diagnostic := r.guardedClear()
			if got != ExitSwitchDeleted || diagnostic != "" || fake.fallback != nil || fake.fallbackDeletes != 1 {
				t.Fatalf("after release got %q, %q and %d deletes", got, diagnostic, fake.fallbackDeletes)
			}
		})
	}
}

func TestGuardReserveOffer(t *testing.T) {
	for _, wake := range []string{"pending", "consumed"} {
		t.Run(wake, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
				current := r.inForce.Load()
				release := guardReserveWriter(t, r)
				for range 2 {
					guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
				}
				overlay := []schema.Prefix{schema.MustPrefix("192.0.2.0/24")}
				handed, err := r.prepareTable(r.Table(), overlay, nil)
				if err != nil {
					t.Fatal(err)
				}
				answer, err := r.acceptTable(handed)
				if err != nil || answer != nil || handed.done != nil || r.next.Load() != handed || r.owed.Load() != nil {
					t.Fatalf("answerless offer returned %v, %v or lost its slot", answer, err)
				}
				if len(r.reload) != 1 {
					t.Fatal("acceptance did not queue one reload")
				}
				if wake == "consumed" {
					guardReserveWake(t, r, true)
					guardReserveSkip(t, r, fake, ExitSwitchKeptForNewerTable)
				}
				release()
				guardReserveWake(t, r, true)
				if r.inForce.Load() != current || r.next.Load() != handed {
					t.Fatal("release changed the accepted or published table")
				}
				if !r.adopt() || r.inForce.Load() != &handed.table || len(r.rt.Overlay) != 1 || &r.rt.Overlay[0] != &overlay[0] {
					t.Fatal("adoption lost the accepted table or its overlay")
				}
			})
		})
	}
}

func guardReserveStopped(t *testing.T, r *Reconciler) {
	t.Helper()
	r.ending.Lock()
	reserved, retry := r.tableReserved, r.retryClear
	r.ending.Unlock()
	if reserved || retry {
		t.Fatalf("after stop and release got tableReserved %t, retryClear %t", reserved, retry)
	}
}

func TestGuardReserveRefusal(t *testing.T) {
	for _, source := range []string{"offered", "current", "judging"} {
		t.Run(source, func(t *testing.T) {
			r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
			offered := r.Table()
			switch source {
			case "offered":
				offered.Sourced = new(Sourced)
			case "current":
				current := r.Table()
				current.Sourced = new(Sourced)
				r.inForce.Store(&current)
			case "judging":
				r.judging = true
			}
			current := r.inForce.Load()
			for _, ended := range []bool{false, true} {
				release := guardReserveWriter(t, r)
				guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
				if ended {
					r.ending.Lock()
					r.ended = true
					r.ending.Unlock()
					if again, wait, err := r.ReserveTable(); again != nil || wait != nil || err != ErrStopping {
						t.Fatalf("ended reservation returned release %t, wait %v, error %v", again != nil, wait, err)
					}
				}
				handed := &accepted{table: offered}
				answer, err := r.acceptTable(handed)
				if ended {
					if err != ErrStopping {
						t.Fatalf("stopping lost to startup refusal, got %v", err)
					}
				} else if err == nil || err.Error() != "kernel: sourced reconciler has not finished starting" {
					t.Fatalf("want startup refusal, got %v", err)
				}
				if answer != nil || handed.done != nil || handed.table.Sourced != offered.Sourced ||
					handed.outcome.Load() != tableHanded || r.next.Load() != nil ||
					r.owed.Load() != nil || r.inForce.Load() != current {
					t.Fatal("refusal attached an answer or changed table state")
				}
				guardReserveWake(t, r, false)
				release()
				guardReserveWake(t, r, !ended)
			}
			guardReserveStopped(t, r)
			guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
		})
	}
}

func TestGuardReserveEndedWithOffer(t *testing.T) {
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	close(r.firstPass)
	release := guardReserveWriter(t, r)
	pending := &accepted{table: r.Table()}
	pending.table.Sourced = new(Sourced)
	reply, err := r.acceptTable(pending)
	if err != nil || reply == nil || reply != pending.done || r.next.Load() != pending || r.owed.Load() != pending {
		t.Fatalf("sourced offer lost its slot or reply, got %v, %v", reply, err)
	}
	guardReserveWake(t, r, true)
	handed, err := r.prepareTable(r.Table(), exitPassOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.ending.Lock()
	r.ended = true
	r.ending.Unlock()
	answer, err := r.acceptTable(handed)
	if err != ErrStopping || answer != nil || handed.done != nil || r.next.Load() != pending || r.owed.Load() != pending {
		t.Fatalf("stopping displaced the pending offer or returned %v, %v", answer, err)
	}
	release()
	guardReserveStopped(t, r)
	guardReserveSkip(t, r, fake, ExitSwitchNotAttempted)
	if again, wait, err := r.ReserveTable(); again != nil || wait != nil || err != ErrStopping {
		t.Fatalf("after stop got release %t, wait %v, error %v", again != nil, wait, err)
	}
	select {
	case <-reply:
		t.Fatal("refusal answered the pending offer")
	default:
	}
	if !r.LeaveTable(reply) {
		t.Fatal("refusal lost the withdrawal target")
	}
}

func TestGuardReserveWithdrawal(t *testing.T) {
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	close(r.firstPass)
	r.judging = true
	current := r.inForce.Load()
	release := guardReserveWriter(t, r)
	first, err := r.SetTable(r.Table(), exitPassOverlay, nil)
	if err != nil || first == nil {
		t.Fatalf("first offer returned %v, %v", first, err)
	}
	guardReserveWake(t, r, true)
	handed, err := r.prepareTable(r.Table(), exitPassOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := r.acceptTable(handed)
	if err != nil || answer == nil || answer != handed.done || answer == first ||
		r.next.Load() != handed || r.owed.Load() != handed || r.inForce.Load() != current {
		t.Fatalf("replacement lost its slot or reply, got %v, %v", answer, err)
	}
	guardReserveWake(t, r, true)
	select {
	case err := <-first:
		if err == nil {
			t.Fatal("superseded offer succeeded")
		}
	default:
		t.Fatal("missing supersession reply")
	}
	guardReserveSkip(t, r, fake, ExitSwitchKeptForNewerTable)
	if r.LeaveTable(first) || !r.LeaveTable(answer) || r.LeaveTable(answer) {
		t.Fatal("only the current offer can be withdrawn once")
	}
	r.fallbackClear = true
	guardReserveSkip(t, r, fake, ExitSwitchKeptForNewerTable)
	release()
	guardReserveWake(t, r, false)
	select {
	case <-answer:
		t.Fatal("withdrawal replied before adoption")
	default:
	}
	r.judged()
	if r.adopt() || r.owed.Load() != nil || r.next.Load() != nil || r.inForce.Load() != current {
		t.Fatal("withdrawn offer was published or retained")
	}
	select {
	case err := <-answer:
		if err != ErrTableLeft {
			t.Fatalf("withdrawal returned %v", err)
		}
	default:
		t.Fatal("missing withdrawal reply")
	}
}
