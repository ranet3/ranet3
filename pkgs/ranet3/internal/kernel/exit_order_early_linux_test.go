// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type orderEarlySwitch struct {
	switcher
	first  chan struct{}
	resume <-chan struct{}
	err    error
}

func (s *orderEarlySwitch) deleteFallback() error {
	if s.first == nil {
		return s.switcher.deleteFallback()
	}
	close(s.first)
	s.first = nil
	<-s.resume
	if err := s.switcher.deleteFallback(); err != nil {
		return err
	}
	return s.err
}

func orderEarlyFirst(t *testing.T, r *Reconciler, failure string, deleteSwitch bool, deleteErr error) (ExitReport, uint64) {
	t.Helper()
	first := make(chan struct{})
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	r.sw = &orderEarlySwitch{switcher: r.sw, first: first, resume: resume, err: deleteErr}
	r.now = time.Now
	before := r.stats.Load()
	initial, last, changed, _ := r.ExitReports()
	if initial != (ExitReport{}) || last != 0 {
		t.Fatalf("initial report %+v, last applied %d", initial, last)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		release()
		<-done
	})
	synctest.Wait()
	recorded := r.stats.Load()
	if recorded == nil || recorded == before || !strings.Contains(recorded.Err, failure) {
		t.Fatalf("pass recorded %+v, want a new record containing %q", recorded, failure)
	}
	select {
	case <-first:
		if !deleteSwitch {
			t.Fatal("unjudged mode reached deletion")
		}
		select {
		case <-r.FirstPass():
			t.Fatal("first pass signaled during deletion")
		case <-changed:
			t.Fatal("exit report published during deletion")
		default:
		}
		if got, applied, next, _ := r.ExitReports(); got != initial || applied != last || next != changed || r.FirstPassError() != nil {
			t.Fatalf("during deletion got %+v, last applied %d and first error %v", got, applied, r.FirstPassError())
		}
	default:
		if deleteSwitch {
			t.Fatal("pass requested no switch but did not reach deletion")
		}
	}
	want := *recorded
	clearStatus := deleteSwitch && recorded.Exit != nil && recorded.Exit.Fallback != nil
	if clearStatus {
		exit := *recorded.Exit
		exit.Fallback = nil
		want.Exit = &exit
	}
	release()
	synctest.Wait()
	select {
	case <-r.FirstPass():
	default:
		t.Fatal("first pass did not finish")
	}
	select {
	case <-changed:
	default:
		t.Fatal("first pass did not publish")
	}
	after := r.stats.Load()
	if clearStatus {
		if after == recorded || recorded.Exit.Fallback == nil || !reflect.DeepEqual(after, &want) {
			t.Fatalf("want only the stale fallback cleared on a copy, before %+v, after %+v", recorded, after)
		}
	} else if after != recorded {
		t.Fatal("first pass record changed after deletion")
	}
	got, applied, _, _ := r.ExitReports()
	return got, applied
}

func orderEarlyRetry(t *testing.T, r *Reconciler) (ExitReport, uint64) {
	t.Helper()
	_, _, changed, _ := r.ExitReports()
	start := time.Now()
	select {
	case <-changed:
	case <-time.After(turnQueueWindow):
		t.Fatal("failed pass missed the first retry interval")
	}
	synctest.Wait()
	if elapsed := time.Since(start); elapsed != minRetryInterval || r.trigger != "retry" {
		t.Fatalf("next turn ran on %q after %v, want retry after %v", r.trigger, elapsed, minRetryInterval)
	}
	got, applied, _, _ := r.ExitReports()
	return got, applied
}

func TestExitOrderEarlyPass(t *testing.T) {
	r, fake := fallbackHarness(t, nil)
	held := &fallbackSets{}
	fake.fallback = held
	failure := errors.New("address assignment failed")
	fake.failAssign[r.addresses[0]] = failure

	got, err := r.reconcilePass()
	if !errors.Is(err, failure) || !got.Judged || !got.AskedKnown || got.Asked || !strings.Contains(got.OtherError, failure.Error()) {
		t.Fatalf("failed assignment gave %+v and %v", got, err)
	}
	if fake.fallback != held || fake.fallbackDeletes != 0 || r.fallbackClear || got.Switch == ExitSwitchDeleted {
		t.Fatalf("intermediate pass removed the switch or reported clearance in %+v", got)
	}
	if _, err := r.reconcileTurn(); !errors.Is(err, failure) || fake.fallback != nil || fake.fallbackDeletes != 1 || !r.fallbackClear {
		t.Fatalf("ordinary caller returned %v with %d deletions and clearance %t", err, fake.fallbackDeletes, r.fallbackClear)
	}
}

func TestExitOrderEarlyAddresses(t *testing.T) {
	const change = 37
	refuse := &ExitMode{Fallback: FallbackNone}
	uplink := &ExitMode{Fallback: FallbackUplink}
	for _, tc := range []struct {
		name    string
		mode    *ExitMode
		listing bool
		known   bool
		retry   ExitSwitch
	}{
		{"assignment", uplink, false, true, ExitSwitchDeleted},
		{"listing without mode", nil, true, true, ExitSwitchDeleted},
		{"listing with uplink", uplink, true, true, ExitSwitchDeleted},
		{"listing with refusal", refuse, true, false, ExitSwitchHolding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				table := fallbackTestTable().WithMode(tc.mode)
				table.change = change
				network := &hostNetwork{state: exitPassHost("docker0")}
				r, _, fake := harness(t, table, Runtime{Overlay: exitPassOverlay, Network: network.read, Sessions: func() int { return 1 }})
				address := r.addresses[0]
				held := &fallbackSets{}
				fake.fallback = held
				failure := errors.New("address operation failed")
				if tc.listing {
					fake.failAddrs = failure
				} else {
					fake.failAssign[address] = failure
				}

				got, last := orderEarlyFirst(t, r, failure.Error(), tc.known, nil)
				if !strings.Contains(got.OtherError, failure.Error()) || got.Change != change || got.Stopped || r.FirstPassError() != nil {
					t.Fatalf("address failure gave %+v and first error %v", got, r.FirstPassError())
				}
				if got.Verified(change, false) || got.Verified(change, true) || (fake.fallbackWrites == 0) != tc.known {
					t.Fatalf("failed turn verified a request or wrote the switch %d times in %+v", fake.fallbackWrites, got)
				}
				if tc.known {
					// without the listing the pass cannot tell the families of an exit
					judged, applied := !tc.listing || tc.mode == nil, uint64(0)
					if judged {
						applied = change
					}
					want := ExitReport{
						Change: change, Judged: judged, RoutesJudged: true, RulesJudged: judged,
						AskedKnown: true, Switch: ExitSwitchDeleted, OtherError: r.Stats().Err, Doubt: true,
					}
					if got != want || got.Applied(change) != judged || last != applied || fake.fallback != nil || fake.fallbackDeletes != 1 || !r.fallbackClear {
						t.Fatalf("a pass that never asks for the switch gave %+v, last applied %d and clearance %t, want %+v", got, last, r.fallbackClear, want)
					}
				} else if got.Judged || got.AskedKnown || got.Asked || got.Switch != ExitSwitchNotAttempted ||
					!strings.Contains(got.SwitchError, refusalOf(FamilyIPv4, linuxLoopback).String()) ||
					got.Applied(change) || last != 0 || fake.fallback == nil || fake.fallback == held || fake.fallbackDeletes != 0 || r.fallbackClear {
					// Its chains are written, and with no rule of the pass standing yet its refusals wait for the next one.
					t.Fatalf("unjudged mode gave %+v, last applied %d and clearance %t", got, last, r.fallbackClear)
				}

				fake.mu.Lock()
				fake.failAddrs = nil
				delete(fake.failAssign, address)
				fake.mu.Unlock()
				got, last = orderEarlyRetry(t, r)
				asked := tc.retry == ExitSwitchHolding
				want := ExitReport{
					Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
					AskedKnown: true, Asked: asked, Switch: tc.retry,
				}
				deletes := 1
				if asked {
					deletes = 0
				}
				if got != want || last != change || !got.Verified(change, asked) || got.Verified(change, !asked) {
					t.Fatalf("retry gave %+v with last applied %d, want %+v", got, last, want)
				}
				if !fake.addrs[address] || fake.fallbackDeletes != deletes || (fake.fallback != nil) != asked || r.Stats().Err != "" {
					t.Fatalf("retry left %d deletions, switch present %t and error %q", fake.fallbackDeletes, fake.fallback != nil, r.Stats().Err)
				}
			})
		})
	}
}

func TestExitOrderEarlySourced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const change = 43
		r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
		if got, err := r.reconcilePass(); err != nil || got.Switch != ExitSwitchHolding {
			t.Fatalf("previous pass gave %+v and %v", got, err)
		}
		prior := r.Stats().Exit
		writes := fake.fallbackWrites
		if prior == nil || prior.Fallback == nil || prior.Fallback.State != FallbackHolding || fake.fallback == nil || !r.switchAsked {
			t.Fatal("previous pass did not leave a holding switch and its status")
		}
		// The initial snapshot already includes the setup route.
		select {
		case <-r.src.Changes():
		default:
		}

		stand := errors.New("sourced stand failed")
		disarm := errors.New("peer disarm failed")
		remove := errors.New("deletion failed after removal")
		p := &askedRepairPlatform{fakeKernel: fake, standErr: stand, disarmErr: disarm}
		r.use(p)
		table := r.table.WithMode(nil)
		table.change = change
		table.Sourced = &Sourced{ID: 201, To: handoverOverlay}
		r.table = table
		r.inForce.Store(&table)
		changed := make(chan struct{}, 1)
		r.sourcedChanged.Store(&changed)

		failure := stand.Error() + "\n" + disarm.Error()
		got, last := orderEarlyFirst(t, r, failure, true, remove)
		first := r.FirstPassError()
		if !errors.Is(first, stand) || !errors.Is(first, disarm) || errors.Is(first, remove) || first.Error() != failure {
			t.Fatalf("first error %v, want only %q", first, failure)
		}
		want := ExitReport{
			Change: change, AskedKnown: true, OtherError: failure,
			Switch: ExitSwitchDeletionFailed, SwitchError: remove.Error(),
		}
		check := func(deletes int) {
			t.Helper()
			if got != want || got.Applied(change) || got.Verified(change, false) || got.Verified(change, true) || last != 0 {
				t.Fatalf("early failure gave %+v and last applied %d, want %+v and zero", got, last, want)
			}
			stats := r.Stats()
			if stats.Err != failure || stats.Exit != nil && stats.Exit.Fallback != nil {
				t.Fatalf("after removal recorded %q with exit %+v, want %q and no switch", stats.Err, stats.Exit, failure)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.fallback != nil || fake.fallbackDeletes != deletes || fake.fallbackWrites != writes {
				t.Fatalf("switch present %t after %d deletions and %d new writes, want %d deletions only", fake.fallback != nil, fake.fallbackDeletes, fake.fallbackWrites-writes, deletes)
			}
		}
		check(1)

		got, last = orderEarlyRetry(t, r)
		want.Switch, want.SwitchError = ExitSwitchDeleted, ""
		check(2)
		if !r.fallbackClear || r.fallbackState != "" || r.exitStatus != nil && r.exitStatus.Fallback != nil {
			t.Fatalf("successful removal left clearance %t, state %q and exit %+v", r.fallbackClear, r.fallbackState, r.exitStatus)
		}
		if prior.Fallback == nil || prior.Fallback.State != FallbackHolding {
			t.Fatal("removal changed the previous pass's holding status")
		}
		if r.FirstPassError() != first {
			t.Fatalf("retry replaced the first error with %v", r.FirstPassError())
		}
	})
}
