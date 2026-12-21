// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestExitTurnDisable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   uint64
		failStop bool
	}{
		{"stamped", 5, false},
		{"unstamped", 0, false},
		{"failed withdrawal", 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turnDisableCase(t, tc.change, tc.failStop)
			})
		})
	}
}

func turnDisableCase(t *testing.T, change uint64, failStop bool) {
	const (
		turnDisableApart = minRetryInterval / 2
		turnDisableQuiet = 8 * minRetryInterval
		turnDisableStop  = minRetryInterval
	)
	r, _, k := rejectingHarness(t, nil, coverAddresses...)
	r.plat = struct {
		platform
		coverer
		scoper
		lengthKeyer
	}{k, k, k, k}
	initial := r.Table()
	initial.change = 9
	r.table = initial
	r.inForce.Store(&initial)
	offer := initial.WithExit(&ExitMode{Fallback: FallbackNone}, netip.Addr{}, nil, false, change)

	_, _, changed, _ := r.ExitReports()
	turnDisableCheck := func(want ExitReport, history uint64) {
		t.Helper()
		got, last, next, _ := r.ExitReports()
		select {
		case <-changed:
		default:
			t.Fatalf("no publication for %+v, latest %+v", want, got)
		}
		if got != want || last != history {
			t.Fatalf("report %+v, last applied %d, want %+v and %d", got, last, want, history)
		}
		wantApplied := !want.Stopped && want.Change != 0 && want.Change != want.Blocked
		wantVerified := wantApplied && (want.Switch == ExitSwitchDeleted || want.Switch == ExitSwitchHolding)
		if got.Applied(want.Change) != wantApplied || got.Verified(want.Change, want.Asked) != wantVerified ||
			got.Verified(want.Change, !want.Asked) {
			t.Fatalf("want applied %t and verified %t for %+v", wantApplied, wantVerified, got)
		}
		if r.Table().change != want.Change || r.Enabled() == want.Stopped || len(r.wake) != 0 || len(r.reload) != 0 {
			t.Fatalf("change %d, enabled %t, queued wakes %d, reloads %d", r.Table().change, r.Enabled(), len(r.wake), len(r.reload))
		}
		changed = next
	}
	turnDisableIdle := func() {
		t.Helper()
		synctest.Wait()
		select {
		case <-changed:
			got, _, _, _ := r.ExitReports()
			t.Fatalf("unexpected turn %+v", got)
		default:
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(turnDisableStop):
			t.Error("Run did not stop")
		}
	}()

	synctest.Wait()
	running := ExitReport{
		Change: initial.change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Switch: ExitSwitchDeleted,
	}
	turnDisableCheck(running, initial.change)

	fault := errors.New("reject refused")
	k.failReject = make(map[netip.Prefix]error)
	for _, key := range rejectKeys {
		k.failReject[key] = fault
	}
	if reply, err := r.SetTable(offer, coverOverlay, nil); err != nil || reply != nil {
		t.Fatalf("answerless offer returned %v, %v", reply, err)
	}
	synctest.Wait()
	pending := r.next.Load()
	if pending == nil || pending.done != nil || !reflect.DeepEqual(pending.table, offer.Normalized()) {
		t.Fatal("failed stand did not requeue the answerless offer")
	}
	if r.unstood == nil || !strings.Contains(r.unstood.Error(), fault.Error()) || r.unstoodChange != change {
		t.Fatalf("failed stand for %d recorded %d, %v", change, r.unstoodChange, r.unstood)
	}
	blocked := running
	blocked.Switch = ExitSwitchKeptForNewerTable
	blocked.Blocked = change
	if change != 0 {
		blocked.AdoptionError = r.unstood.Error()
	}
	turnDisableCheck(blocked, initial.change)
	_, ops := k.held()
	beforeStop := k.listed

	stopped := ExitReport{
		Change: initial.change, Stopped: true, Switch: ExitSwitchNotAttempted,
		Blocked: blocked.Blocked, AdoptionError: blocked.AdoptionError,
	}
	earliest := minRetryInterval
	if failStop {
		// The withdrawal's retry comes due behind the queued table's, not at the same instant.
		time.Sleep(turnDisableApart)
		earliest -= turnDisableApart
		k.failList = errors.New("withdrawal refused")
		stopped.OtherError = "list routes: withdrawal refused"
	}
	if err := r.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	k.mu.Lock()
	k.failList = nil
	listed := k.listed
	k.mu.Unlock()
	turnDisableCheck(stopped, initial.change)
	if r.next.Load() != pending || listed != beforeStop+1 {
		t.Fatalf("disable made %d listings, same offer pending %t", listed-beforeStop, r.next.Load() == pending)
	}

	// Neither a clean stop nor a failed withdrawal moves the queued table's first retry.
	early := time.After(earliest - time.Nanosecond)
	due := time.After(earliest + time.Nanosecond)
	idle := time.After(turnDisableQuiet)
	<-early
	turnDisableIdle()
	<-due
	synctest.Wait()
	if r.next.Load() != nil || !reflect.DeepEqual(r.Table(), pending.table) {
		t.Fatalf("disabled retry left change %d in force, pending %t, want change %d", r.Table().change, r.next.Load() != nil, change)
	}
	turnDisableCheck(ExitReport{Change: change, Stopped: true, Switch: ExitSwitchNotAttempted}, initial.change)
	<-idle
	turnDisableIdle()
	if r.trigger != "retry" || r.unstood != nil || r.unstoodChange != 0 {
		t.Fatalf("trigger %q, failed stand %d, %v", r.trigger, r.unstoodChange, r.unstood)
	}
	if k.listed != listed+1 || !reflect.DeepEqual(k.retabled, []Table{pending.table}) {
		t.Fatalf("stopped retry made %d listings and %d adoptions, change %d", k.listed-listed, len(k.retabled), r.Table().change)
	}
	held, after := k.held()
	after = after[len(ops):]
	if len(held) != 0 || slices.Contains(after, "stage") || slices.Contains(after, "write") {
		t.Fatalf("disabled switch activity %v, held %v", after, held)
	}

	k.failReject = nil
	if err := r.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	running.Change, running.Asked, running.Switch = change, true, ExitSwitchHolding
	history := change
	if history == 0 {
		history = initial.change
	}
	turnDisableCheck(running, history)
	if held, _ := k.held(); r.trigger != "enable" || len(k.retabled) != 1 || len(held) == 0 {
		t.Fatalf("trigger %q, adoptions %d, held %v", r.trigger, len(k.retabled), held)
	}
}
