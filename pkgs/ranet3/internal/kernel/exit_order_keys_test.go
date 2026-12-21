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

// keysUplink has the reconciler take a table whose exit under fallback = "uplink" replaces the one that asked for the switch.
func keysUplink(t *testing.T, r *Reconciler) {
	t.Helper()
	if err := r.setTable(r.Table().WithMode(&ExitMode{Fallback: FallbackUplink}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !r.adopt() {
		t.Fatal("the table was refused")
	}
}

// A pass that cannot list the tun's addresses judges no mode. Under a table that never asks for the switch it writes no reject all the same,
// so none is left behind what follows, however many such passes came first.
func TestExitOrderKeysOfPassesWithoutAListing(t *testing.T) {
	failure := errors.New("the link will not list")
	for name, end := range map[string]func(*testing.T, *Reconciler) error{
		"a judged pass": func(_ *testing.T, r *Reconciler) error { _, err := r.reconcileTurn(); return err },
		"exit clear": func(t *testing.T, r *Reconciler) error {
			if err := r.setTable(r.Table().WithMode(nil), coverOverlay, nil); err != nil {
				return err
			}
			r.adopt()
			_, err := r.reconcileTurn()
			return err
		},
		"a stop of the reconciler": func(_ *testing.T, r *Reconciler) error { return r.withdraw(errStopped) },
		"the end of the daemon":    func(_ *testing.T, r *Reconciler) error { return r.withdraw(context.Canceled) },
	} {
		t.Run(name, func(t *testing.T) {
			r, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			held, ops := k.held()
			if !slices.Equal(held, rejectKeys) {
				t.Fatalf("the pass that asks for the switch holds rejects at %v, want %v", held, rejectKeys)
			}
			table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
			keysUplink(t, r)
			k.failAddrs = failure
			for pass := range 2 {
				before := len(ops)
				report, err := r.reconcileTurn()
				if !errors.Is(err, failure) || report.Judged || report.Asked || report.Switch != ExitSwitchDeleted {
					t.Fatalf("pass %d without a listing gave %+v and %v", pass+1, report, err)
				}
				if held, ops = k.held(); len(held) != 0 || firstOp(opsFrom(ops, before), "reject ") >= 0 || r.switchAsked || !r.fallbackClear {
					t.Errorf("pass %d without a listing left rejects at %v, asked %t and clear %t, ops %v", pass+1, held, r.switchAsked, r.fallbackClear, opsFrom(ops, before))
				}
			}
			k.failAddrs = nil
			if err := end(t, r); err != nil {
				t.Fatal(err)
			}
			if held, _ := k.held(); len(held) != 0 {
				t.Errorf("rejects are left at %v", held)
			}
			if v4, _ := coverMembers(k.fakeKernel); name == "a judged pass" && v4 != len(zeroFreeCover[true]) {
				t.Errorf("the exit went in with %d IPv4 members, want %d", v4, len(zeroFreeCover[true]))
			}
		})
	}
}

// The rejects such a pass deleted stand again before a table that asks for them takes effect.
func TestExitOrderKeysStandAgainBehindAPassWithoutAListing(t *testing.T) {
	r, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	keysUplink(t, r)
	k.failAddrs = errors.New("the link will not list")
	if _, err := r.reconcileTurn(); !errors.Is(err, k.failAddrs) {
		t.Fatalf("the pass without a listing ended with %v", err)
	}
	if err := r.setTable(r.Table().WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !r.adopt() {
		t.Fatal("the table was refused")
	}
	if held, ops := k.held(); !slices.Equal(held, rejectKeys) || r.fallbackClear {
		t.Errorf("as the table takes effect rejects stand at %v with clear %t, want %v, ops %v", held, r.fallbackClear, rejectKeys, ops)
	}
}

// A stop deletes the rejects and keeps what the table asks for, so the first pass of a start can write them without judging the mode. The next
// stop deletes those too.
func TestExitOrderKeysOfAStartWithoutAListing(t *testing.T) {
	for name, cause := range map[string]error{"a stop of the reconciler": errStopped, "the end of the daemon": context.Canceled} {
		t.Run(name, func(t *testing.T) {
			r, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			if err := r.withdraw(errStopped); err != nil {
				t.Fatal(err)
			}
			if held, _ := k.held(); len(held) != 0 || !r.fallbackClear {
				t.Fatalf("the first stop left rejects at %v with clear %t", held, r.fallbackClear)
			}
			k.failAddrs = errors.New("the link will not list")
			if _, err := r.reconcileTurn(); !errors.Is(err, k.failAddrs) {
				t.Fatalf("the pass without a listing ended with %v", err)
			}
			if held, _ := k.held(); !slices.Equal(held, rejectKeys) || r.fallbackClear {
				t.Errorf("the start holds rejects at %v with clear %t, want %v", held, r.fallbackClear, rejectKeys)
			}
			k.failAddrs = nil
			if err := r.withdraw(cause); err != nil {
				t.Fatal(err)
			}
			if held, _ := k.held(); len(held) != 0 {
				t.Errorf("rejects are left at %v", held)
			}
		})
	}
}

// Under fallback = "uplink" the members of an exit hold the switch's keys whole. The first pass of a reload into "none" leaves no address
// under a key to the host's routes, whether it can list the tun's addresses or not. The next one has a reject at each key, so an exit that
// goes then leaves none open either.
func TestExitOrderKeysOfAReloadFromUplinkWithoutAListing(t *testing.T) {
	failure := errors.New("the link will not list")
	for name, unlisted := range map[string]int{"behind a judged pass": 0, "behind two passes without a listing": 2} {
		t.Run(name, func(t *testing.T) {
			first := FallbackUplink
			if unlisted > 0 {
				first = FallbackNone
			}
			r, table, k := steppedHarness(t, &ExitMode{Fallback: first})
			turn := func(when string) {
				t.Helper()
				if report, err := r.reconcileTurn(); !errors.Is(err, failure) || report.Judged {
					t.Fatalf("%s gave %+v and %v", when, report, err)
				}
			}
			if unlisted > 0 {
				keysUplink(t, r)
			}
			k.failAddrs = failure
			for range unlisted {
				turn("a pass under uplink")
			}
			held, _ := k.held()
			if v4, v6 := coverMembers(k.fakeKernel); len(held) != 0 || v4 != len(zeroFreeCover[true]) || v6 != len(zeroFreeCover[false]) {
				t.Fatalf("under uplink the kernel holds %d and %d members and rejects at %v, want each member whole and no reject", v4, v6, held)
			}

			turned, err := toNone(t, r, k)
			if !errors.Is(err, failure) {
				t.Fatalf("the reload's pass ended with %v", err)
			}
			if len(k.bare) > 0 {
				t.Errorf("the reload's pass left an address to the host's routes at %d steps, the first %s\nops %v", len(k.bare), k.bare[0], turned)
			}
			turn("the pass after it")
			if held, ops := k.held(); !slices.Equal(held, rejectKeys) || r.fallbackClear {
				t.Errorf("the pass after it holds rejects at %v with clear %t, want one at each key, ops %v", held, r.fallbackClear, ops)
			}

			table.Remove(netip.Prefix{}, prefix("0.0.0.0/0"))
			table.Remove(netip.Prefix{}, prefix("::/0"))
			turn("the pass that takes the exit out")
			held, _ = k.held()
			if v4, v6 := coverMembers(k.fakeKernel); !slices.Equal(held, rejectKeys) || v4 != 0 || v6 != 0 {
				t.Errorf("without its exit the kernel holds %d and %d members and rejects at %v, want a reject at each key alone", v4, v6, held)
			}
			if len(k.bare) > 0 {
				t.Errorf("an address was left to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
			}
		})
	}
}
