// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"testing"
)

func parkReleaseReserve(t *testing.T, r *Reconciler) func() {
	t.Helper()
	release, wait, err := r.ReserveTable()
	if err != nil || wait != nil || release == nil {
		t.Fatalf("ReserveTable returned release %t, wait %t, error %v", release != nil, wait != nil, err)
	}
	return release
}

func parkReleaseHeld(t *testing.T, r *Reconciler) {
	t.Helper()
	if other, wait, err := r.ReserveTable(); err == nil || other != nil || wait != nil {
		t.Fatal("the current reservation did not exclude a second writer")
	}
}

func parkReleaseDeferred(t *testing.T, r *Reconciler, fake *fakeKernel) {
	t.Helper()
	step, fault := r.guardedClear()
	if step != ExitSwitchNotAttempted || fault != "" || fake.fallback == nil || fake.fallbackDeletes != 0 {
		t.Fatalf("reserved clear returned %q, %q with %d deletes", step, fault, fake.fallbackDeletes)
	}
}

func parkReleaseDelete(t *testing.T, r *Reconciler, fake *fakeKernel) {
	t.Helper()
	step, fault := r.guardedClear()
	if step != ExitSwitchDeleted || fault != "" || fake.fallback != nil || fake.fallbackDeletes != 1 {
		t.Fatalf("clear returned %q, %q with %d deletes", step, fault, fake.fallbackDeletes)
	}
}

func parkReleaseQuiet(t *testing.T, r *Reconciler, answer <-chan error) {
	t.Helper()
	select {
	case err := <-answer:
		t.Fatalf("unexpected table answer %v", err)
	case <-r.reload:
		t.Fatal("unexpected reload wake")
	default:
	}
}

func parkReleasePending(t *testing.T, next Table) (*Reconciler, *fakeKernel, func(), <-chan error) {
	t.Helper()
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	r.enabled.Store(true)
	close(r.firstPass)
	fake.fallback = &fallbackSets{tun: r.rt.Interface}
	release := parkReleaseReserve(t, r)
	parkReleaseDeferred(t, r, fake)
	return r, fake, release, parkReleaseOffer(t, r, next)
}

func parkReleaseOffer(t *testing.T, r *Reconciler, next Table) <-chan error {
	t.Helper()
	// A first key under judgment requires a reply even if the key later fails.
	r.ending.Lock()
	r.judging = true
	r.ending.Unlock()
	answer, err := r.SetTable(next, exitPassOverlay, nil)
	r.judged()
	if err != nil || cap(answer) != 1 {
		t.Fatalf("SetTable returned answer capacity %d and error %v", cap(answer), err)
	}
	if change := r.next.Load(); change == nil || change.done != answer || r.owed.Load() != change {
		t.Fatal("the queued table does not own the answer")
	}
	select {
	case <-r.reload:
	default:
		t.Fatal("acceptance did not wake the loop")
	}
	parkReleaseQuiet(t, r, answer)
	parkReleaseHeld(t, r)
	return answer
}

func parkReleaseReply(t *testing.T, r *Reconciler, answer <-chan error, want error) {
	t.Helper()
	if r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatal("the answered table is still queued or open to withdrawal")
	}
	select {
	case err, ok := <-answer:
		if !ok || !errors.Is(err, want) {
			t.Fatalf("table answer %v, open %t, want %v", err, ok, want)
		}
	default:
		t.Fatal("missing table answer")
	}
	parkReleaseQuiet(t, r, answer)
}

type parkReleaseSwitch struct {
	*fakeKernel
	stage func() error
}

func (s parkReleaseSwitch) stageFallback() error {
	return s.stage()
}

func (parkReleaseSwitch) unrejected() []netip.Prefix {
	return nil
}

func TestParkReleaseRefusal(t *testing.T) {
	writeErr := errors.New("switch write refused")
	for _, tc := range []struct {
		name      string
		failWrite error
		want      error
	}{
		{"write", writeErr, writeErr},
		{"withdrawal", nil, ErrTableLeft},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := fallbackTestTable().WithMode(&ExitMode{Fallback: FallbackNone})
			r, fake, release, answer := parkReleasePending(t, next)
			before := r.inForce.Load()
			fake.failWrite = tc.failWrite
			r.use(&parkReleaseSwitch{fake, func() error {
				if r.next.Load() != nil {
					t.Fatal("the offer is still queued at staging")
				}
				if tc.want == ErrTableLeft && !r.LeaveTable(answer) {
					t.Fatal("withdrawal lost before confirmation")
				}
				return fake.writeFallback(fallbackSets{tun: r.rt.Interface}, false)
			}})
			if r.adopt() {
				t.Fatal("the refused table took effect")
			}
			parkReleaseReply(t, r, answer, tc.want)
			parkReleaseHeld(t, r)
			parkReleaseDelete(t, r, fake)
			release()
			parkReleaseQuiet(t, r, answer)
			if r.inForce.Load() != before {
				t.Fatal("refusal or release changed the published table")
			}

			fresh := parkReleaseReserve(t, r)
			queued := parkReleaseOffer(t, r, fallbackTestTable())
			release()
			parkReleaseQuiet(t, r, answer)
			parkReleaseQuiet(t, r, queued)
			parkReleaseHeld(t, r)
			if !r.LeaveTable(queued) || r.adopt() {
				t.Fatal("the new writer could not withdraw its queued offer")
			}
			parkReleaseReply(t, r, queued, ErrTableLeft)
			fresh()
			parkReleaseQuiet(t, r, queued)
		})
	}
}

func TestParkReleaseShutdown(t *testing.T) {
	r, _, release, answer := parkReleasePending(t, fallbackTestTable())
	before := r.inForce.Load()
	r.ending.Lock()
	r.ended = true
	r.ending.Unlock()
	close(r.finished)
	pending := r.next.Load()
	r.next.Store(nil)
	r.answerTable(pending, ErrStopping)
	parkReleaseReply(t, r, answer, ErrStopping)
	if r.tableReserved {
		t.Fatal("shutdown rearmed the reservation")
	}
	release()
	parkReleaseQuiet(t, r, answer)
	if other, wait, err := r.ReserveTable(); !errors.Is(err, ErrStopping) || other != nil || wait != nil {
		t.Fatalf("ReserveTable after shutdown returned %v", err)
	}
	if r.inForce.Load() != before {
		t.Fatal("shutdown or release published the pending table")
	}
}

func TestParkReleaseBeforeSuccess(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reserve bool
	}{
		{"alone", false},
		{"next writer", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake, release, answer := parkReleasePending(t, fallbackTestTable())
			before, change := r.inForce.Load(), r.next.Load()
			release()
			parkReleaseQuiet(t, r, answer)
			if r.inForce.Load() != before || r.next.Load() != change || r.owed.Load() != change {
				t.Fatal("release changed the published table, queued offer or withdrawal target")
			}
			var fresh func()
			if tc.reserve {
				fresh = parkReleaseReserve(t, r)
			}
			if !r.adopt() || r.inForce.Load() == before {
				t.Fatal("the released offer did not take effect")
			}
			parkReleaseReply(t, r, answer, nil)
			if fresh != nil {
				parkReleaseDeferred(t, r, fake)
				release()
				parkReleaseQuiet(t, r, answer)
				parkReleaseHeld(t, r)
				fresh()
				select {
				case <-r.reload:
				default:
					t.Fatal("the new writer lost its deferred clear")
				}
			}
			parkReleaseDelete(t, r, fake)
			parkReleaseReserve(t, r)()
			parkReleaseQuiet(t, r, answer)
		})
	}
}
