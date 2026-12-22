// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

type turnStopreadPlatform struct {
	*sourcedTransactionPlatform
	reads   atomic.Int32
	readErr error
	resume  chan struct{}
}

func (p *turnStopreadPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	status, err := p.sourcedTransactionPlatform.sourcedObserved(r, routes)
	if !r.Enabled() {
		p.reads.Add(1)
		p.readErr = err
		<-p.resume
	}
	return status, err
}

func turnStopreadHarness(t *testing.T, change uint64, address netip.Prefix) (*Reconciler, *turnStopreadPlatform) {
	t.Helper()
	to := netip.PrefixFrom(handoverOverlay[0].Prefix.Addr(), 96)
	table := Table{
		ID:        200,
		Sourced:   &Sourced{To: prefixes(to), ID: 201},
		Addresses: prefixes(address),
		Reconcile: schema.Duration(10 * minRetryInterval),
		change:    change,
	}
	r, _, ordinary := harness(t, table, Runtime{Interface: "tun7", Overlay: handoverOverlay})
	r.now = time.Now
	source, raw := writePlatform(t)
	conn := &sourcedMirrorConn{fakeNetlink: raw}
	source.conn = conn
	source.retable(r.Table())
	conn.view = source.sourcedRouteView(table.Sourced.ID)
	p := &turnStopreadPlatform{
		sourcedTransactionPlatform: &sourcedTransactionPlatform{ordinary: ordinary, source: source},
		resume:                     make(chan struct{}),
	}
	source.sourcedFilterApply = func(_ string, to, _ []netip.Prefix) error {
		p.filtered.Store(&to)
		return nil
	}
	source.sourcedFilterClear = func() error {
		p.filtered.Store(nil)
		return nil
	}
	source.sourcedFilterRead = func() SourcedFilter { return SourcedFilter{State: "held"} }
	r.use(p)
	return r, p
}

func TestExitTurnStopread(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const change uint64 = 73
		const tick = time.Nanosecond
		address := prefix("2001:db8:aa::1/128")
		r, p := turnStopreadHarness(t, change, address)
		initial, last, changed, finished := r.ExitReports()
		if initial != (ExitReport{}) || last != 0 {
			t.Fatalf("before Run got report %+v and last applied %d", initial, last)
		}
		hasSwitchBackend := r.sw != nil
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			close(p.resume)
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run returned %v", err)
				}
			case <-time.After(harnessBudget):
				t.Error("Run did not return after cancellation")
			}
		}()

		check := func(want ExitReport, published bool, reads int) {
			t.Helper()
			synctest.Wait()
			if got := int(p.reads.Load()); got != reads || p.passes.Load() != 1 {
				t.Fatalf("got %d stopped observations and %d stands, want %d and 1", got, p.passes.Load(), reads)
			}
			got, last, next, end := r.ExitReports()
			if got != want {
				t.Fatalf("exit report is %+v, want %+v", got, want)
			}
			if last != change || r.Table().change != change {
				t.Fatalf("last applied is %d and current change is %d, want both %d", last, r.Table().change, change)
			}
			wantApplied := !want.Stopped
			wantVerified := wantApplied && hasSwitchBackend
			if got.Applied(change) != wantApplied || got.Verified(change, false) != wantVerified || got.Verified(change, true) {
				t.Fatalf("want applied %t and verified %t without a switch request for %+v", wantApplied, wantVerified, got)
			}
			if published {
				select {
				case <-changed:
				default:
					t.Fatalf("publication of %+v did not wake readers", want)
				}
			} else if next != changed {
				t.Fatalf("unexpected publication while holding %+v", want)
			}
			if next == nil || end == nil || end != finished {
				t.Fatal("missing change signal or replaced terminal signal")
			}
			select {
			case <-next:
				t.Fatal("new change signal was already closed")
			case <-end:
				t.Fatal("Run ended during the turn")
			default:
			}
			changed = next
		}
		finishRead := func(trigger string, want error) {
			t.Helper()
			if string(r.trigger) != trigger || p.readErr != want {
				t.Fatalf("stopped observation on %q returned %v, want %q and %v", r.trigger, p.readErr, trigger, want)
			}
			if held := p.ordinary.heldAddresses(); len(held) != 0 || !slices.Equal(p.ordinary.deleted, []netip.Prefix{address}) {
				t.Fatalf("observation on %q found %v held and %v deleted, want only %v deleted once", trigger, held, p.ordinary.deleted, address)
			}
			select {
			case p.resume <- struct{}{}:
			default:
				t.Fatalf("no stopped observation waiting on %q", trigger)
			}
		}

		running := ExitReport{
			Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Switch: ExitSwitchNotAttempted,
		}
		if hasSwitchBackend {
			running.Switch = ExitSwitchDeleted
		}
		check(running, true, 0)
		if err := r.FirstPassError(); err != nil {
			t.Fatal(err)
		}
		if held := p.ordinary.heldAddresses(); !slices.Equal(held, []netip.Prefix{address}) {
			t.Fatalf("clean pass held %v, want %v", held, address)
		}

		p.failStatusOnce = true
		if err := r.SetEnabled(ctx, false); err != nil {
			t.Fatal(err)
		}
		running.Outdated = true
		check(running, false, 1)
		finishRead("disable", unix.EIO)
		failed := ExitReport{Change: change, Stopped: true, Switch: ExitSwitchNotAttempted, OtherError: unix.EIO.Error()}
		check(failed, true, 1)

		<-time.After(minRetryInterval - tick)
		check(failed, false, 1)
		<-time.After(tick)
		check(failed, false, 2)
		finishRead("retry", nil)
		stopped := ExitReport{Change: change, Stopped: true, Switch: ExitSwitchNotAttempted}
		check(stopped, true, 2)
		<-time.After(2 * minRetryInterval)
		check(stopped, false, 2)
	})
}
