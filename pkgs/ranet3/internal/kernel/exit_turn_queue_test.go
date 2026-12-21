// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

const turnQueueWindow = 3 * minRetryInterval / 2

type turnQueueKernel struct {
	*rejectingKernel
	stand  chan error
	pass   chan struct{}
	failed bool
}

func (k *turnQueueKernel) stageFallback() error {
	if err := <-k.stand; err != nil {
		k.failed = true
		return err
	}
	return k.rejectingKernel.stageFallback()
}

// The first listing after a failed stand belongs to the table still in force.
func (k *turnQueueKernel) Routes() ([]Route, error) {
	if k.failed {
		k.failed = false
		<-k.pass
	}
	return k.rejectingKernel.Routes()
}

func TestExitTurnQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, base := rejectingHarness(t, nil, coverAddresses...)
		k := &turnQueueKernel{rejectingKernel: base, stand: make(chan error), pass: make(chan struct{})}
		// the rejecting platform has no policy rules, unlike its embedded fake
		r.plat = struct {
			platform
			coverer
			scoper
			lengthKeyer
		}{k, k, k, k}
		r.sw = k
		_, _, changed, _ := r.ExitReports()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			close(k.stand)
			close(k.pass)
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run returned %v", err)
				}
			case <-time.After(turnQueueWindow):
				t.Error("Run did not return after cancellation")
			}
		}()

		turnQueueOffer := func(change uint64, mode *ExitMode, answer bool) <-chan error {
			t.Helper()
			if answer {
				// A key under judgment at handoff can leave a waiter even when both tables are unsourced.
				r.ending.Lock()
				r.judging = true
				r.ending.Unlock()
			}
			reply, err := r.SetTable(Table{change: change, mode: mode}, coverOverlay, nil)
			if err != nil || (reply != nil) != answer {
				t.Fatalf("offer %d got reply channel %t and error %v", change, reply != nil, err)
			}
			synctest.Wait()
			return reply
		}
		turnQueueAnswer := func(reply <-chan error, cause error) {
			t.Helper()
			select {
			case err, ok := <-reply:
				if !ok || !errors.Is(err, cause) || r.owed.Load() != nil {
					t.Fatalf("answer %v, want %v and no outstanding offer", err, cause)
				}
			default:
				t.Fatal("missing table answer")
			}
		}
		turnQueuePending := func(change uint64, cause error, queued *accepted) {
			t.Helper()
			// Wait orders the completed turn before this read. The next
			// adoption takes ending before it clears the failed stand.
			r.ending.Lock()
			defer r.ending.Unlock()
			if r.unstoodChange != change || !errors.Is(r.unstood, cause) {
				t.Fatalf("pending stand %d with %v, want %d with %v", r.unstoodChange, r.unstood, change, cause)
			}
			if r.next.Load() != queued {
				t.Fatalf("wrong offer queued with pending stand %d", change)
			}
		}
		type switchStep struct {
			asked   bool
			state   ExitSwitch
			deletes int
		}
		deleted := switchStep{state: ExitSwitchDeleted, deletes: 1}
		cached := switchStep{state: ExitSwitchDeleted}
		kept := switchStep{state: ExitSwitchKeptForNewerTable}
		holding := switchStep{asked: true, state: ExitSwitchHolding}
		wantDeletes := 0
		turnQueueReport := func(change, applied uint64, step switchStep, blocked uint64, diagnostic string) {
			t.Helper()
			synctest.Wait()
			select {
			case <-changed:
			default:
				t.Fatalf("missing turn for %d with %d blocked", change, blocked)
			}
			got, last, next, _ := r.ExitReports()
			changed = next
			asked := step.asked
			want := ExitReport{
				Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
				AskedKnown: true, Asked: asked, Switch: step.state, Blocked: blocked, AdoptionError: diagnostic,
			}
			if got != want || last != applied {
				t.Fatalf("report %+v, last applied %d, want %+v and %d", got, last, want, applied)
			}
			if table := r.Table(); table.change != change || table.writesFallback() != asked {
				t.Fatalf("table %d in force with switch request %t, want %d and %t", table.change, table.writesFallback(), change, asked)
			}
			wantApplied := change != 0 && change != blocked
			if got.Applied(change) != wantApplied {
				t.Fatalf("wrong application for %+v", got)
			}
			wantVerified := wantApplied && (step.state == ExitSwitchHolding || step.state == ExitSwitchDeleted)
			if got.Verified(change, asked) != wantVerified {
				t.Fatalf("wrong verification for %+v, want %t", got, wantVerified)
			}
			if got.Verified(change, !asked) {
				t.Fatalf("verified the opposite switch request for %+v", got)
			}
			for _, other := range []uint64{blocked, applied} {
				if other != change && (got.Applied(other) || got.Verified(other, false) || got.Verified(other, true)) {
					t.Fatalf("report %+v credited change %d", got, other)
				}
			}
			wantDeletes += step.deletes
			_, ops := k.held()
			deletes := 0
			for _, op := range ops {
				if op == "delete" {
					deletes++
				}
			}
			if deletes != wantDeletes {
				t.Fatalf("after change %d with %d blocked, got %d switch deletions, want %d", change, blocked, deletes, wantDeletes)
			}
		}
		turnQueueStand := func(cause error) {
			t.Helper()
			select {
			case k.stand <- cause:
			default:
				t.Fatal("no switch waiting to stand")
			}
			synctest.Wait()
		}
		turnQueueFail := func(active uint64, cause error) {
			t.Helper()
			turnQueueStand(cause)
			select {
			case <-changed:
				t.Fatal("published before the table in force ran")
			default:
			}
			if r.table.change != active || r.table.writesFallback() {
				t.Fatalf("refused stand left table %d running, want %d without a switch", r.table.change, active)
			}
		}
		turnQueueResume := func() {
			t.Helper()
			select {
			case k.pass <- struct{}{}:
			default:
				t.Fatal("missing pass after refused stand")
			}
		}
		turnQueueQuiet := func(window time.Duration) {
			t.Helper()
			select {
			case <-changed:
				t.Fatal("unexpected turn")
			case k.stand <- nil:
				t.Fatal("unexpected switch retry")
			case <-time.After(window):
			}
		}

		mode := &ExitMode{Fallback: FallbackNone}
		turnQueueCompete := func(a, b, c, applied uint64, initial switchStep, diagnostic string) {
			t.Helper()
			turnQueueOffer(a, nil, false)
			turnQueueReport(a, a, initial, 0, "")

			turnQueueOffer(b, mode, false)
			turnQueuePending(0, nil, nil)
			turnQueueOffer(c, mode, false)
			successor := r.next.Load()
			if successor == nil || successor.table.change != c || successor.done != nil {
				t.Fatal("C did not take the queue during B's stand")
			}
			first := errors.New("first stand failed")
			turnQueueFail(a, first)
			turnQueuePending(b, first, successor)
			turnQueueResume()

			// C is held in its own stand before it can replace B's report.
			turnQueueReport(a, a, kept, b, "write the kill switch: first stand failed")
			turnQueuePending(0, nil, nil)
			second := errors.New("")
			turnQueueFail(a, second)
			turnQueuePending(c, second, successor)
			turnQueueResume()
			// Requeuing C protects the switch even when C has no change number.
			turnQueueReport(a, a, kept, c, diagnostic)
			turnQueuePending(c, second, successor)

			// B's failure does not count against C, whose first retry comes after the first delay and no sooner.
			turnQueueQuiet(minRetryInterval - time.Nanosecond)
			select {
			case k.stand <- nil:
			case <-changed:
				t.Fatal("retry bypassed the queued stand")
			case <-time.After(2 * time.Nanosecond):
				t.Fatal("missing retry after the first delay")
			}
			// after the stand, the pass stages the switch again before writing routes
			synctest.Wait()
			turnQueueStand(nil)
			turnQueueReport(c, applied, holding, 0, "")
			turnQueuePending(0, nil, nil)
			if r.trigger != "retry" {
				t.Fatalf("C recovered on %q, want retry", r.trigger)
			}
			turnQueueQuiet(turnQueueWindow)
		}

		// The first A inherits startup's clearance. The second follows a holding switch.
		turnQueueReport(0, 0, deleted, 0, "")
		turnQueueCompete(41, 73, 12, 12, cached, "write the kill switch: ")
		// A blocked identity cannot count as applied. An unstamped successor still needs its retry.
		turnQueueCompete(28, 28, 0, 28, deleted, "")

		const active, refused, confirmed, off = 54, 39, 21, 62
		turnQueueOffer(active, nil, false)
		turnQueueReport(active, active, deleted, 0, "")

		reply := turnQueueOffer(refused, mode, true)
		refusal := errors.New("answered refusal")
		turnQueueFail(active, refusal)
		turnQueueAnswer(reply, refusal)
		turnQueuePending(0, nil, nil)
		turnQueueResume()
		// The failed stand invalidated the cache and the answered refusal left the slot empty.
		turnQueueReport(active, active, deleted, 0, "")
		turnQueueQuiet(turnQueueWindow)

		reply = turnQueueOffer(confirmed, mode, true)
		turnQueueStand(nil)
		turnQueueAnswer(reply, nil)
		turnQueueStand(nil)
		turnQueueReport(confirmed, confirmed, holding, 0, "")
		turnQueuePending(0, nil, nil)
		turnQueueQuiet(turnQueueWindow)

		// An answer at adoption leaves an ordinary pass to remove the switch.
		reply = turnQueueOffer(off, nil, true)
		turnQueueAnswer(reply, nil)
		turnQueueReport(off, off, deleted, 0, "")
		turnQueuePending(0, nil, nil)
		turnQueueQuiet(turnQueueWindow)
	})
}
