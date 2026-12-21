// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

type orderKeysSwitch struct {
	*rejectingKernel
	fail error
}

func (s *orderKeysSwitch) deleteFallback() error {
	if err := s.fail; err != nil {
		s.fail = nil
		s.note("delete")
		return err
	}
	return s.rejectingKernel.deleteFallback()
}

func TestExitOrderKeys(t *testing.T) {
	for _, first := range []ExitSwitch{ExitSwitchNotAttempted, ExitSwitchDeletionFailed, ExitSwitchDeleted} {
		t.Run(string(first), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				orderKeysRun(t, first)
			})
		})
	}
}

func orderKeysRun(t *testing.T, first ExitSwitch) {
	const change = 41
	key := zeroFreeCover[true][0]
	parts := halves(key)
	left, right := Route{Destination: parts[0]}, Route{Destination: parts[1]}
	parent := Route{Destination: key}

	r, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	r.plat = struct {
		platform
		coverer
		scoper
		lengthKeyer
	}{k, k, k, k}
	sw := &orderKeysSwitch{rejectingKernel: k}
	r.sw = sw
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	held, ops := k.held()
	if !slices.Contains(held, key) || !r.switchAsked || r.fallbackClear {
		t.Fatalf("initial pass did not protect %s, ops %v", key, ops)
	}
	before := len(ops)

	// The first running turn must see both changes with no wake left to mask a retry.
	table.Set(netip.Prefix{}, key, nil)
	select {
	case <-r.src.Changes():
	default:
	}
	next := r.Table().WithMode(&ExitMode{Fallback: FallbackUplink})
	next.change = change
	if reply, err := r.SetTable(next, coverOverlay, nil); err != nil || reply != nil {
		t.Fatalf("ordinary change got reply channel %t and error %v", reply != nil, err)
	}
	select {
	case <-r.reload:
	default:
		t.Fatal("missing reload wake")
	}
	if !r.adopt() {
		t.Fatal("ordinary change was refused")
	}

	var release func()
	var diagnostic string
	switch first {
	case ExitSwitchNotAttempted:
		drop, wait, err := r.ReserveTable()
		if err != nil || wait != nil || drop == nil {
			t.Fatalf("reservation got wait channel %t and error %v", wait != nil, err)
		}
		release = drop
	case ExitSwitchDeletionFailed:
		sw.fail = errors.New("reject deletion failed")
		diagnostic = sw.fail.Error()
	}

	_, _, changed, _ := r.ExitReports()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() {
		cancel()
		if release != nil {
			release()
		}
		if err := <-done; err != nil {
			t.Errorf("Run returned %v", err)
		}
	}()

	check := func(trigger string, result ExitSwitch, fault string, adds, dels int, routes ...Route) {
		t.Helper()
		synctest.Wait()
		select {
		case <-changed:
		default:
			t.Fatalf("missing %s turn", trigger)
		}
		got, last, wake, _ := r.ExitReports()
		changed = wake
		want := ExitReport{
			Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: result, SwitchError: fault,
		}
		if got != want || last != change {
			t.Fatalf("%s reported %+v, last applied %d, want %+v and %d", trigger, got, last, want, change)
		}
		cleared := result == ExitSwitchDeleted
		if cleared && r.trigger != trigger {
			t.Fatalf("cleared on %q, want %q", r.trigger, trigger)
		}
		if !got.Applied(change) || got.Verified(change, false) != cleared || got.Verified(change, true) {
			t.Fatalf("wrong application or verification for %+v", got)
		}
		stats := r.Stats()
		if r.switchAsked || r.fallbackClear != cleared || stats.Err != "" || stats.Exit != nil && stats.Exit.Fallback != nil {
			t.Fatalf("%s left request %t, clearance %t, pass error %q and exit %+v", trigger, r.switchAsked, r.fallbackClear, stats.Err, stats.Exit)
		}

		for _, p := range coverOverlay {
			routes = append(routes, Route{Destination: p.Prefix, Metric: holdMetric, Unreachable: true})
		}
		keysStepState(t, r, k, adds+len(coverOverlay), dels, routes...)
		rejects, all := k.held()
		turn := opsFrom(all, before)
		before = len(all)
		if firstOp(turn, "refused ") >= 0 {
			t.Fatalf("%s tried to add a route at an occupied key, ops %v", trigger, turn)
		}
		if cleared && len(rejects) != 0 || !cleared && !slices.Equal(rejects, held) {
			t.Fatalf("%s left rejects %v after %v", trigger, rejects, turn)
		}
		del := slices.Index(turn, "delete")
		if result == ExitSwitchNotAttempted {
			if del >= 0 {
				t.Fatalf("reserved turn attempted deletion, ops %v", turn)
			}
		} else if del < 0 || del >= firstOp(turn, "add ") || slices.Contains(turn[del+1:], "delete") {
			t.Fatalf("%s needs one deletion before the first route add, ops %v", trigger, turn)
		}
	}
	quiet := func() {
		t.Helper()
		select {
		case <-changed:
			t.Fatal("unexpected turn before the next sweep")
		case <-time.After(2 * turnQueueWindow):
		}
	}

	if first == ExitSwitchDeleted {
		check("start", first, "", 1, 0, parent)
		quiet()
		return
	}
	check("start", first, diagnostic, 2, 0, left, right)
	trigger := "retry"
	if release != nil {
		quiet()
		release()
		release = nil
		trigger = "reload"
	} else {
		started := time.Now()
		select {
		case <-changed:
			if elapsed := time.Since(started); elapsed != minRetryInterval {
				t.Fatalf("retry after %s, want %s", elapsed, minRetryInterval)
			}
		case <-time.After(turnQueueWindow):
			t.Fatal("missing retry after reject deletion failed")
		}
	}
	check(trigger, ExitSwitchDeleted, "", 3, 2, parent)
	quiet()
}
