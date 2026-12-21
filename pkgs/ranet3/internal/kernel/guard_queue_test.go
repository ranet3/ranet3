// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"slices"
	"testing"
)

type guardQueueSwitch struct {
	*fakeKernel
	calls []string
}

func (s *guardQueueSwitch) form() fallbackForm {
	s.calls = append(s.calls, "form")
	return s.fakeKernel.form()
}

func (s *guardQueueSwitch) holdsFallback() (bool, error) {
	s.calls = append(s.calls, "list")
	return s.fakeKernel.holdsFallback()
}

func (s *guardQueueSwitch) readFallback(sets fallbackSets) (fallbackRead, error) {
	s.calls = append(s.calls, "read")
	return s.fakeKernel.readFallback(sets)
}

func (s *guardQueueSwitch) writeFallback(sets fallbackSets, remake bool) error {
	s.calls = append(s.calls, "write")
	return s.fakeKernel.writeFallback(sets, remake)
}

func (s *guardQueueSwitch) deleteFallback() error {
	s.calls = append(s.calls, "delete")
	return s.fakeKernel.deleteFallback()
}

func guardQueueOffer(t *testing.T, form fallbackForm, sourced bool) (*Reconciler, *fakeKernel, *accepted) {
	t.Helper()
	current := fallbackTestTable().WithMode(&ExitMode{Fallback: FallbackUplink})
	if sourced {
		// Removing the key in force owes a reply even before adoption.
		current.Sourced = new(Sourced)
	}
	r, fake := fallbackTableHarness(t, current, &hostNetwork{state: exitPassHost("docker0")})
	fake.switchForm = form
	close(r.firstPass)

	offer := fallbackTestTable().WithMode(&ExitMode{Fallback: FallbackNone})
	offer.change = 7
	answer, err := r.SetTable(offer, slices.Clone(exitPassOverlay), nil)
	if err != nil {
		t.Fatal(err)
	}
	next := r.next.Load()
	if next == nil || next.table.change != offer.change || next.done != answer || next.outcome.Load() != tableHanded {
		t.Fatal("SetTable did not queue the offered change with its original reply")
	}
	var owed *accepted
	if sourced {
		owed = next
	}
	if (answer != nil) != sourced || r.owed.Load() != owed {
		t.Fatal("SetTable left the wrong withdrawal target")
	}
	select {
	case <-r.reload:
	default:
		t.Fatal("SetTable did not signal a reload")
	}
	return r, fake, next
}

func guardQueueQuiet(t *testing.T, r *Reconciler, answer <-chan error) {
	t.Helper()
	select {
	case <-r.reload:
		t.Fatal("unexpected reload")
	case err := <-answer:
		t.Fatalf("unexpected reply %v", err)
	default:
	}
}

func guardQueueRetired(t *testing.T, r *Reconciler, answer <-chan error) {
	t.Helper()
	if r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatal("withdrawn change was not retired")
	}
	select {
	case err := <-answer:
		if err != ErrTableLeft {
			t.Fatalf("withdrawal returned %v, want ErrTableLeft", err)
		}
	default:
		t.Fatal("missing withdrawal reply")
	}
	guardQueueQuiet(t, r, answer)
}

func guardQueueSkips(t *testing.T, r *Reconciler, fake *fakeKernel, next *accepted) {
	t.Helper()
	sw := &guardQueueSwitch{fakeKernel: fake}
	r.use(sw)
	defer r.use(fake)
	held := &fallbackSets{tun: "ranet3"}
	fake.fallback = held
	owed, answer, outcome := r.owed.Load(), next.done, next.outcome.Load()
	change, addresses := next.table.change, slices.Clone(next.addresses)
	inForce, unstood, blocked := r.inForce.Load(), r.unstood, r.unstoodChange
	counted := !fake.switchForm.uncounted
	status := &ExitStatus{}
	r.exitStatus = status
	r.fallbackState, r.fallbackFault = FallbackNotHolding, "previous fault"
	r.fallbackDropped, r.fallbackBytes = 13, 977

	check := func(reserved bool) {
		t.Helper()
		for _, cached := range []bool{false, true} {
			asked := !cached
			r.fallbackClear, r.switchAsked, r.fallbackDropsRead = cached, asked, counted
			got, diagnostic := r.guardedClear()
			if got != ExitSwitchKeptForNewerTable || diagnostic != "" {
				t.Fatalf("reserved %t cached %t returned %q, %q", reserved, cached, got, diagnostic)
			}
			if len(sw.calls) != 0 || fake.fallback != held || r.sw != sw {
				t.Fatalf("skip touched the switch with calls %v", sw.calls)
			}
			if r.fallbackClear != cached || r.switchAsked != asked || r.fallbackDropsRead != counted ||
				r.fallbackDropped != 13 || r.fallbackBytes != 977 {
				t.Fatalf("skip changed clearance or accounting with cached clearance %t", cached)
			}
			if r.fallbackState != FallbackNotHolding || r.fallbackFault != "previous fault" || r.exitStatus != status {
				t.Fatal("skip changed the reported switch state")
			}
			if r.next.Load() != next || r.owed.Load() != owed || next.done != answer || next.outcome.Load() != outcome ||
				next.table.change != change || !slices.Equal(next.addresses, addresses) || !slices.Equal(next.overlay, exitPassOverlay) {
				t.Fatal("skip changed the queued offer or its withdrawal target")
			}
			if r.inForce.Load() != inForce || r.unstood != unstood || r.unstoodChange != blocked || r.ended || r.judging {
				t.Fatal("skip changed publication, judgment or retry state")
			}
			guardQueueQuiet(t, r, answer)
		}
	}
	check(false)
	release, wait, err := r.ReserveTable()
	if release != nil {
		defer release()
	}
	if release == nil || wait != nil || err != nil {
		t.Fatalf("could not reserve with a queued change, wait %v, error %v", wait != nil, err)
	}
	check(true)
}

func TestGuardQueue(t *testing.T) {
	for _, f := range []struct {
		name string
		form fallbackForm
	}{
		{"chains", fakeTableForm},
		{"rejects", fakeRejectsForm},
	} {
		for _, c := range []struct {
			name                 string
			sourced, left, retry bool
		}{
			{name: "answerless"},
			{name: "sourced", sourced: true},
			{name: "left", sourced: true, left: true},
			{name: "retry", retry: true},
		} {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				r, fake, next := guardQueueOffer(t, f.form, c.sourced)
				answer := next.done
				if c.left && (!r.LeaveTable(answer) || next.outcome.Load() != tableLeft) {
					t.Fatal("LeaveTable did not withdraw the queued change")
				}
				if c.retry {
					// only a staged switch can fail at adoption
					refused := errors.New("switch write refused")
					r.use(&parkReleaseSwitch{fake, func() error { return refused }})
					if r.adopt() || r.next.Load() != next || !errors.Is(r.unstood, refused) || r.unstoodChange != next.table.change {
						t.Fatalf("failed switch installation did not requeue the same change, got %v", r.unstood)
					}
				}
				guardQueueSkips(t, r, fake, next)
				guardQueueQuiet(t, r, answer)
				if !c.sourced {
					return
				}
				if r.LeaveTable(answer) == c.left {
					t.Fatal("skip changed whether withdrawal could win")
				}
				if r.adopt() {
					t.Fatal("adopted a withdrawn change")
				}
				guardQueueRetired(t, r, answer)
			})
		}
		t.Run(f.name+"/owed", func(t *testing.T) {
			r, fake, next := guardQueueOffer(t, f.form, true)
			answer := next.done
			// Stop at the point in adopt where the slot is free but the reply is still owed.
			r.ending.Lock()
			taken := r.next.Swap(nil)
			r.ending.Unlock()
			if taken != next || !next.outcome.CompareAndSwap(tableHanded, tableTaken) || r.owed.Load() != next {
				t.Fatal("taking the change did not leave its reply outstanding")
			}
			fake.fallback = &fallbackSets{tun: "ranet3"}
			r.fallbackDropped, r.fallbackBytes = 13, 977
			got, diagnostic := r.guardedClear()
			if got != ExitSwitchDeleted || diagnostic != "" || fake.fallback != nil || fake.fallbackDeletes != 1 ||
				!r.fallbackClear || r.fallbackDropped != 0 || r.fallbackBytes != 0 {
				t.Fatalf("clear with only a reply owed returned %q, %q after %d deletes", got, diagnostic, fake.fallbackDeletes)
			}
			guardQueueQuiet(t, r, answer)
			if r.next.Load() != nil || r.owed.Load() != next || next.done != answer || next.outcome.Load() != tableTaken {
				t.Fatal("clear disturbed the outstanding reply")
			}
			if !r.LeaveTable(answer) || !r.notTaken(next, ErrTableLeft) {
				t.Fatal("could not withdraw the taken change after clearing")
			}
			guardQueueRetired(t, r, answer)
		})
	}
}
