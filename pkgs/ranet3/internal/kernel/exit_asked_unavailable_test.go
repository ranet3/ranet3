// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

type askedUnavailablePlatform struct {
	platform
	ruler
}

func TestExitAskedUnavailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			change = 1
			drops  = 7
			quiet  = 8 * minRetryInterval
		)
		table := fallbackTestTable().WithExit(&ExitMode{Fallback: FallbackNone}, netip.Addr{}, nil, false, change)
		table.Reconcile = schema.Duration(2 * quiet)
		r, fake := fallbackTableHarness(t, table, &hostNetwork{state: exitPassHost("docker0")})
		r.now = time.Now

		// The initial route change needs protection. Leave its refusal rules in place.
		if _, err := r.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		if r.installed == nil || fake.fallback == nil || fake.fallbackWrites != 1 || !uplinkSources(fake) {
			t.Fatal("the initial pass did not establish the routes, switch and uplink rules")
		}
		select {
		case <-r.src.Changes():
		default:
		}
		r.use(askedUnavailablePlatform{platform: fake, ruler: fake})
		if r.sw != nil || r.rules == nil {
			t.Fatal("the platform must keep policy rules and lack a switch backend")
		}

		_, _, changed, _ := r.ExitReports()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			synctest.Wait()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("withdrawal failed with %v", err)
				}
			default:
				t.Error("Run did not return after cancellation")
			}
		}()

		var listed int
		check := func(outcome ExitSwitch) {
			t.Helper()
			synctest.Wait()
			select {
			case <-changed:
			default:
				t.Fatalf("no new report for %q at %v", outcome, time.Now())
			}
			got, last, next, _ := r.ExitReports()
			changed = next
			want := ExitReport{
				Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
				AskedKnown: true, Asked: true, Switch: outcome,
			}
			if got != want || last != change || !got.Applied(change) {
				t.Fatalf("got %+v and last applied %d, want %+v applied", got, last, want)
			}
			holding := outcome == ExitSwitchHolding
			if got.Verified(change, true) != holding {
				t.Fatalf("verification for %+v should be %v", got, holding)
			}
			exit := r.Stats().Exit
			if exit == nil {
				t.Fatal("the pass lost the exit mode")
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if listed != 0 && fake.listed != listed+1 {
				t.Fatalf("got %d address listings for one wake, want 1", fake.listed-listed)
			}
			listed = fake.listed
			if fake.fallbackWrites != 1 || fake.fallbackDeletes != 0 {
				t.Fatalf("got %d switch writes and %d deletes, want 1 and 0", fake.fallbackWrites, fake.fallbackDeletes)
			}
			if got := uplinkSources(fake); got != holding {
				t.Fatalf("uplink rules present with %q = %v, want %v", outcome, got, holding)
			}
			status := exit.Fallback
			if !holding && status != nil {
				t.Fatalf("absent backend returned %+v", status)
			}
			if holding && (status == nil || status.State != FallbackHolding || status.Fault != "" || !status.DropsRead || status.Dropped != drops) {
				t.Fatalf("want a fresh holding read with %d drops, got %+v", drops, status)
			}
		}
		unchanged := func(d time.Duration) {
			t.Helper()
			<-time.After(d)
			synctest.Wait()
			select {
			case <-changed:
				t.Fatalf("unexpected report within %v", d)
			default:
			}
		}

		check(ExitSwitchNotAttempted)
		for _, delay := range []time.Duration{minRetryInterval, 2 * minRetryInterval} {
			unchanged(delay - time.Nanosecond)
			<-time.After(time.Nanosecond)
			check(ExitSwitchNotAttempted)
		}
		if r.trigger != "retry" {
			t.Fatalf("the last wake was %q, want retry", r.trigger)
		}

		// Publish the restored backend to the idle loop through its enable wake.
		fake.fallbackDropped = drops
		r.use(fake)
		if err := r.SetEnabled(ctx, true); err != nil {
			t.Fatal(err)
		}
		check(ExitSwitchHolding)
		unchanged(quiet)
	})
}
