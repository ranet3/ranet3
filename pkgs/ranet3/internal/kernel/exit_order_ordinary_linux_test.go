// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type orderOrdinarySwitch struct {
	switcher
	result <-chan error
}

func (s orderOrdinarySwitch) deleteFallback() error {
	if err := s.switcher.deleteFallback(); err != nil {
		return err
	}
	return <-s.result
}

func TestExitOrderOrdinaryPass(t *testing.T) {
	r, _, fake := harness(t, Table{})
	fake.fallback = &fallbackSets{}
	got, err := r.reconcilePass()
	if err != nil || !got.AskedKnown || got.Asked {
		t.Fatalf("pass returned %+v and %v, want a known negative request", got, err)
	}
	if fake.fallback == nil || fake.fallbackDeletes != 0 || r.fallbackClear {
		t.Fatalf("pass removed the switch before returning, deletes %d and cached clear %t", fake.fallbackDeletes, r.fallbackClear)
	}
}

func TestExitOrderOrdinaryRemoval(t *testing.T) {
	for _, trigger := range []string{"start", "enable"} {
		t.Run(trigger, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				orderOrdinaryRemoval(t, trigger)
			})
		})
	}
}

type orderOrdinaryContext struct {
	context.Context
	r       *Reconciler
	mu      sync.Mutex
	trigger string
}

func (c *orderOrdinaryContext) Err() error {
	// Run sets the trigger before Err. The lock orders the previous check's reads before this pass.
	c.mu.Lock()
	c.trigger = c.r.trigger
	c.mu.Unlock()
	return c.Context.Err()
}

func orderOrdinaryRemoval(t *testing.T, trigger string) {
	const change = 37
	r, _, fake := harness(t, Table{change: change})
	r.now = time.Now
	fake.fallback = &fallbackSets{}
	result := make(chan error)
	sw := orderOrdinarySwitch{fake, result}
	r.sw = sw
	if trigger == "enable" {
		r.sw = nil
	}

	current, last, changed, _ := r.ExitReports()
	if current != (ExitReport{}) || last != 0 {
		t.Fatalf("initial report %+v with last applied %d", current, last)
	}
	ctx, cancel := context.WithCancel(t.Context())
	interval := r.Table().Reconcile.Duration()
	nextSweep := time.Now().Add(interval)
	before := r.stats.Load()
	loop := &orderOrdinaryContext{Context: ctx, r: r}
	run := make(chan error, 1)
	go func() { run <- r.Run(loop) }()
	defer func() {
		cancel()
		close(result)
		if err := <-run; err != nil {
			t.Errorf("Run returned %v", err)
		}
	}()

	check := func(cause string, state ExitSwitch, diagnostic string, deletes int) {
		t.Helper()
		synctest.Wait()
		select {
		case <-changed:
		default:
			t.Fatalf("missing report for %q", state)
		}
		loop.mu.Lock()
		defer loop.mu.Unlock()
		if loop.trigger != cause {
			t.Fatalf("turn after %q ran on %q, want %q", current.Switch, loop.trigger, cause)
		}
		got, applied, next, _ := r.ExitReports()
		want := ExitReport{
			Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: state, SwitchError: diagnostic,
		}
		if got != want || applied != change || !got.Applied(change) {
			t.Fatalf("report %+v with last applied %d, want %+v and %d", got, applied, want, change)
		}
		clear := state == ExitSwitchDeleted
		if got.Verified(change, false) != clear || got.Verified(change, true) {
			t.Fatalf("wrong verification for %+v", got)
		}
		if r.fallbackClear != clear || fake.fallbackDeletes != deletes || fake.fallbackWrites != 0 {
			t.Fatalf("after %q, cached clear %t, %d deletes and %d writes, want %t, %d and 0",
				state, r.fallbackClear, fake.fallbackDeletes, fake.fallbackWrites, clear, deletes)
		}
		if stats := r.Stats(); stats.Err != "" || stats.Stopped || !r.enabled.Load() {
			t.Fatalf("switch result %q affected the running pass, stats %+v", state, stats)
		}
		current, last, changed = got, applied, next
	}
	sweep := func(state ExitSwitch, deletes int) {
		t.Helper()
		select {
		case <-changed:
		case result <- nil:
			t.Fatalf("extra deletion after %q", state)
		case <-time.After(2 * interval):
			t.Fatalf("missing sweep after %q", state)
		}
		check("sweep", state, "", deletes)
		if !time.Now().Equal(nextSweep) {
			t.Fatalf("turn after %q at %v, want sweep at %v", state, time.Now(), nextSweep)
		}
		nextSweep = nextSweep.Add(interval)
	}

	var request *enabling
	if trigger == "enable" {
		check("start", ExitSwitchNotAttempted, "", 0)
		sweep(ExitSwitchNotAttempted, 0)
		before = r.stats.Load()
		r.sw = sw
		r.DropHold()
		// Only a sourced caller sends a waiter, but Run answers it on the ordinary path.
		request = &enabling{done: make(chan error, 1)}
		select {
		case r.wake <- request:
		default:
			t.Fatal("enable could not reach the idle loop")
		}
	}
	synctest.Wait()
	loop.mu.Lock()
	present, deletes, observed := fake.fallback != nil, fake.fallbackDeletes, loop.trigger
	loop.mu.Unlock()
	if present || deletes != 1 || observed != trigger {
		t.Fatalf("wanted one removal on %q, got %d on %q, switch present %t",
			trigger, deletes, observed, present)
	}
	if stats := r.Stats(); r.stats.Load() == before || !stats.At.Equal(time.Now()) || stats.Err != "" || stats.Stopped {
		t.Fatalf("removal preceded recording the successful %s pass, stats %+v", trigger, stats)
	}
	if r.clearDone == nil {
		t.Fatal("removal ran outside the guard")
	}
	current.Outdated = trigger == "enable"
	if got, applied, next, _ := r.ExitReports(); got != current || applied != last || next != changed {
		t.Fatalf("published %+v with last applied %d during removal", got, applied)
	}
	select {
	case <-changed:
		t.Fatal("signaled a report during removal")
	default:
	}
	if request == nil {
		select {
		case <-r.FirstPass():
			t.Fatal("first pass ended during removal")
		default:
		}
	} else {
		if request.outcome.Load() != enableTaken || !r.dropHold.Load() {
			t.Fatal("enable did not stay pending through removal")
		}
		select {
		case <-request.done:
			t.Fatal("enable answered during removal")
		default:
		}
	}

	failure := errors.New("delete failed after removing the chains")
	start := time.Now()
	select {
	case result <- failure:
	default:
		t.Fatal("deletion was not waiting for its result")
	}
	check(trigger, ExitSwitchDeletionFailed, failure.Error(), 1)
	select {
	case <-r.FirstPass():
		if err := r.FirstPassError(); err != nil {
			t.Fatalf("first pass reported %v", err)
		}
	default:
		t.Fatal("first pass did not finish")
	}
	if request != nil {
		select {
		case err := <-request.done:
			if err != nil || request.outcome.Load() != enableAnswered || r.dropHold.Load() {
				t.Fatalf("enable returned %v with outcome %d and drop hold %t", err, request.outcome.Load(), r.dropHold.Load())
			}
		default:
			t.Fatal("missing enable answer after removal")
		}
	}

	select {
	case result <- nil:
		if delay := time.Since(start); delay != minRetryInterval {
			t.Fatalf("next removal after %v, want retry after %v", delay, minRetryInterval)
		}
	case <-changed:
		t.Fatal("published another report without retrying deletion")
	case <-time.After(turnQueueWindow):
		t.Fatal("deletion failure missed the first retry interval")
	}
	check("retry", ExitSwitchDeleted, "", 2)
	sweep(ExitSwitchDeleted, 2)
	sweep(ExitSwitchDeleted, 2)
}

func TestExitOrderOrdinaryStatus(t *testing.T) {
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	fake.fallbackDropped = 7
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	before := r.Stats()
	if before.Exit == nil || before.Exit.Fallback == nil || before.Exit.Fallback.State != FallbackHolding ||
		fake.fallback == nil || r.fallbackDropped != fake.fallbackDropped || r.fallbackBytes == 0 {
		t.Fatalf("missing initial switch or counters in %+v", before)
	}
	packets, bytes := r.fallbackDropped, r.fallbackBytes
	r.table = r.table.WithMode(&ExitMode{Fallback: FallbackUplink})
	result := make(chan error, 1)
	result <- errors.New("delete failed after removing the chains")
	close(result)
	r.sw = orderOrdinarySwitch{fake, result}
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatalf("pass returned the deletion error %v", err)
	}
	if stats := r.Stats(); stats.Err != "" || stats.Exit == nil || stats.Exit.Fallback != nil ||
		r.switchAsked || r.fallbackState != "" || r.fallbackFault != "" {
		t.Fatalf("unrequested switch left status %+v, asked %t, state %q and fault %q",
			stats, r.switchAsked, r.fallbackState, r.fallbackFault)
	}
	if before.Exit.Fallback == nil || before.Exit.Fallback.State != FallbackHolding {
		t.Fatal("removal changed the earlier switch status")
	}
	if fake.fallback != nil || fake.fallbackDeletes != 1 || r.fallbackClear ||
		r.fallbackDropped != packets || r.fallbackBytes != bytes {
		t.Fatalf("failed removal left switch present %t, deletes %d, clear %t and counters %d/%d",
			fake.fallback != nil, fake.fallbackDeletes, r.fallbackClear, r.fallbackDropped, r.fallbackBytes)
	}
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if fake.fallbackDeletes != 2 || !r.fallbackClear || r.fallbackDropped != 0 || r.fallbackBytes != 0 {
		t.Fatalf("retry left deletes %d, clear %t and counters %d/%d",
			fake.fallbackDeletes, r.fallbackClear, r.fallbackDropped, r.fallbackBytes)
	}
}
