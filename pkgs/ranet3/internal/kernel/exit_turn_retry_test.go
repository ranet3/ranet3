// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type turnRetryKernel struct {
	*listingStepKernel
	// Advancing virtual time does not order call checks before the next retry or sweep.
	routeMu sync.Mutex
	add     chan error
	done    <-chan struct{}
}

func (k *turnRetryKernel) table() hostTable {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	return k.listingStepKernel.table()
}

func (k *turnRetryKernel) Routes() ([]Route, error) {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	return k.listingStepKernel.Routes()
}

func (k *turnRetryKernel) AddRoute(route Route) error {
	select {
	case failure := <-k.add:
		k.mu.Lock()
		k.failAdd[route] = failure
		k.mu.Unlock()
	case <-k.done:
		return context.Canceled
	}
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	return k.listingStepKernel.AddRoute(route)
}

func (k *turnRetryKernel) DelRoute(route Route) error {
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	return k.listingStepKernel.DelRoute(route)
}

func (k *turnRetryKernel) listingStepCalls(t *testing.T, want ...listingStepCall) {
	t.Helper()
	k.routeMu.Lock()
	defer k.routeMu.Unlock()
	k.listingStepKernel.listingStepCalls(t, want...)
}

func TestExitTurnRetry(t *testing.T) {
	mesh, own := prefix("3fff:a::/36"), prefix("3000::/12")
	t.Run("empty", func(t *testing.T) { turnRetryRun(t, 0, netip.Prefix{}) })
	t.Run("unstamped route of the mesh", func(t *testing.T) { turnRetryRun(t, 0, mesh) })
	t.Run("stamped route of the mesh", func(t *testing.T) { turnRetryRun(t, 7, mesh) })
	t.Run("unstamped route of the exit", func(t *testing.T) { turnRetryRun(t, 0, own) })
	t.Run("stamped route of the exit", func(t *testing.T) { turnRetryRun(t, 7, own) })
}

// A skip at a key another writer holds is final for a route of the mesh, tried
// again at the next sweep, and is retried with backoff for one of the exit's.
func turnRetryRun(t *testing.T, change uint64, destination netip.Prefix) {
	synctest.Test(t, func(t *testing.T) {
		const tick = time.Nanosecond
		ctx, cancel := context.WithCancel(context.Background())
		tbl := Table{}.WithMode(&ExitMode{Fallback: FallbackUplink})
		tbl.change = change
		r, table, fake := harness(t, tbl)
		r.now = time.Now
		k := &turnRetryKernel{
			listingStepKernel: &listingStepKernel{fakeKernel: fake},
			add:               make(chan error),
			done:              ctx.Done(),
		}
		r.use(k)
		route := Route{Destination: destination, Metric: defaultIPv6Metric}
		if route.Destination.IsValid() {
			table.Set(netip.Prefix{}, route.Destination, nil)
			// The initial snapshot must not also trigger a mesh pass.
			select {
			case <-table.Changes():
			default:
			}
		}

		initial, history, changed, _ := r.ExitReports()
		if initial != (ExitReport{}) || history != 0 {
			t.Errorf("before Run got %+v and last applied %d, want an empty report and zero", initial, history)
		}
		setListError := func(err error) {
			fake.mu.Lock()
			fake.failList = err
			fake.mu.Unlock()
		}
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			setListError(nil)
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("shutdown failed: %v", err)
				}
			case <-time.After(minRetryInterval):
				t.Error("Run did not stop")
			}
		}()

		list := listingStepCall{method: "Routes"}
		add := listingStepCall{"AddRoute", route}
		clean := ExitReport{
			Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: ExitSwitchDeleted,
		}
		published := func(wantApplied bool) (ExitReport, uint64) {
			t.Helper()
			synctest.Wait()
			got, last, next, _ := r.ExitReports()
			select {
			case <-changed:
			default:
				t.Fatalf("no publication, got %+v", got)
			}
			select {
			case <-next:
				t.Fatal("new report already superseded")
			default:
			}
			if got.Applied(change) != wantApplied || got.Verified(change, false) != wantApplied || got.Verified(change, true) {
				t.Fatalf("report %+v, want applied %t, verified without a switch %t and with one false", got, wantApplied, wantApplied)
			}
			changed = next
			return got, last
		}
		quiet := func(d time.Duration) {
			t.Helper()
			<-time.After(d)
			synctest.Wait()
			if got, _, next, _ := r.ExitReports(); next != changed {
				t.Fatalf("unexpected turn within %v: %+v", d, got)
			}
			k.listingStepCalls(t)
		}
		due := func(delay time.Duration) {
			t.Helper()
			quiet(delay - tick)
			<-time.After(tick)
		}
		attempt := func(failure error) {
			t.Helper()
			synctest.Wait()
			if _, _, next, _ := r.ExitReports(); next != changed {
				t.Fatal("published before the route add finished")
			}
			select {
			case k.add <- failure:
			default:
				k.routeMu.Lock()
				defer k.routeMu.Unlock()
				t.Fatalf("no add for %v, calls %v", route, k.calls)
			}
			waits := failure != nil && r.captures(route)
			got, last := published(!waits && change != 0)
			k.listingStepCalls(t, list, add)
			want, applied := clean, change
			if failure == nil && r.captures(route) {
				want.Leads.IPv6 = ExitLeadNoAddress
			}
			if waits {
				want.RoutesJudged, applied = false, 0
				want.RoutePending = got.RoutePending
				if want.RoutePending == "" {
					t.Fatal("missing reason for skipped route")
				}
			}
			k.routeMu.Lock()
			defer k.routeMu.Unlock()
			if got != want || last != applied || k.has(route) != (failure == nil) {
				t.Fatalf("add returned %v, got %+v, last applied %d, routes %v", failure, got, last, k.routes)
			}
		}

		if !route.Destination.IsValid() {
			if got, last := published(false); got != clean || last != 0 {
				t.Fatalf("empty pass = %+v, last applied %d", got, last)
			}
			k.listingStepCalls(t, list)
			quiet(DefaultReconcileInterval - tick)
			return
		}

		if !r.captures(route) {
			attempt(errRouteSkipped)
			due(DefaultReconcileInterval)
			attempt(errRouteSkipped)
			due(DefaultReconcileInterval)
			attempt(nil)
			quiet(DefaultReconcileInterval - tick)
			return
		}

		attempt(errRouteSkipped)
		due(minRetryInterval)
		attempt(errRouteSkipped)
		due(2 * minRetryInterval)
		attempt(errRouteSkipped)
		fake.mu.Lock()
		deletes := fake.fallbackDeletes
		fake.mu.Unlock()
		if deletes != 1 {
			t.Fatalf("got %d switch deletions across skipped adds, want one", deletes)
		}

		if err := r.SetEnabled(ctx, false); err != nil {
			t.Fatal(err)
		}
		stopped := ExitReport{Change: change, Stopped: true, Switch: ExitSwitchNotAttempted}
		if got, last := published(false); got != stopped || last != 0 {
			t.Fatalf("withdrawal = %+v, last applied %d", got, last)
		}
		k.routeMu.Lock()
		k.calls = nil
		k.routeMu.Unlock()
		quiet(4 * minRetryInterval)
		if err := r.SetEnabled(ctx, true); err != nil {
			t.Fatal(err)
		}
		attempt(errRouteSkipped)
		due(minRetryInterval)
		attempt(nil)
		quiet(2 * minRetryInterval)

		failure := errors.New("route listing failed")
		failedListing := func() {
			t.Helper()
			got, last := published(false)
			k.listingStepCalls(t, list)
			if got.Change != change || got.Stopped || !got.Judged || last != change ||
				!got.AskedKnown || got.Asked || got.Switch != ExitSwitchDeleted || got.SwitchError != "" ||
				!strings.Contains(got.RouteError, failure.Error()) {
				t.Fatalf("failed listing = %+v, last applied %d", got, last)
			}
		}
		setListError(failure)
		r.wakeLoop()
		failedListing()
		due(minRetryInterval)
		failedListing()

		setListError(nil)
		r.wakeLoop()
		clean.Leads.IPv6 = ExitLeadNoAddress
		if got, last := published(change != 0); got != clean || last != change {
			t.Fatalf("recovery = %+v, last applied %d", got, last)
		}
		k.listingStepCalls(t, list)
		quiet(4 * minRetryInterval)
		k.routeMu.Lock()
		defer k.routeMu.Unlock()
		if adds, dels := k.counts(); adds != 1 || dels != 0 {
			t.Fatalf("route adds = %d, deletes = %d", adds, dels)
		}
	})
}
