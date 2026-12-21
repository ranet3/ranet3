// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"testing/synctest"
)

func TestExitAskedBlank(t *testing.T) {
	for _, c := range []struct {
		name, wake string
		writes     int
		dropped    uint64
	}{
		{"read", "mesh", 0, 3},
		{"reread", "kernel", 1, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k, _ := watchedHarness(t)
			sets := k.fallback
			if sets == nil || !k.rec.holds(*sets) {
				t.Fatal("the start left no clean switch")
			}
			pass := func(trigger string, reads, writes int, dropped uint64, failure error) {
				t.Helper()
				before, written := k.reads, k.fallbackWrites
				r.trigger = trigger
				report, err := r.reconcilePass()
				if got, made := k.reads-before, k.fallbackWrites-written; got != reads || made != writes || k.fallbackDeletes != 0 {
					t.Errorf("%s read %d times, wrote %d times and deleted %d times, want %d, %d and 0", trigger, got, made, k.fallbackDeletes, reads, writes)
				}
				want := askedBlankWantReport(0, failure != nil)
				if !errors.Is(err, failure) || err != nil && err.Error() != want.SwitchError {
					t.Errorf("%s returned %q, want %q preserving the backend error", trigger, err, want.SwitchError)
				}
				if report != want {
					t.Errorf("%s reported %+v, want %+v", trigger, report, want)
				}
				state, fault := FallbackHolding, ""
				if failure != nil {
					state, fault = FallbackNotHolding, "operation failed without an error message"
				}
				exit := r.Stats().Exit
				if exit == nil || exit.Fallback == nil {
					t.Fatal("the requested switch has no status")
				}
				s := exit.Fallback
				if s.State != state || s.Fault != fault || r.fallbackState != state || r.fallbackFault != fault {
					t.Errorf("%s reported %q with %q and kept %q with %q, want %q with %q", trigger, s.State, s.Fault, r.fallbackState, r.fallbackFault, state, fault)
				}
				if !s.DropsRead || s.Uncounted || s.Dropped != dropped || s.DroppedBytes != 60*dropped {
					t.Errorf("%s reported %+v, want %d drops and %d bytes", trigger, s, dropped, 60*dropped)
				}
				if !r.fallbackDropsRead || r.fallbackDropped != dropped || r.fallbackBytes != 60*dropped {
					t.Errorf("%s kept %d drops and %d bytes, want %d and %d", trigger, r.fallbackDropped, r.fallbackBytes, dropped, 60*dropped)
				}
				if !reflect.DeepEqual(k.fallback, sets) || k.rec.moved.Load() {
					t.Errorf("%s changed the switch sets or left a monitor change pending", trigger)
				}
				if failure != nil && k.rec.clean != nil {
					t.Errorf("%s kept clean evidence after a failed read", trigger)
				}
				if failure == nil && !k.rec.holds(*sets) {
					t.Errorf("%s lost clean evidence for the same sets", trigger)
				}
			}

			k.fallbackDropped = 3
			pass("network", 1, 0, 3, nil)
			k.fallbackDropped = 7
			pass(c.wake, 0, 0, 3, nil)

			k.rec.moved.Store(true)
			blank := askedBlankFailure(k, c.writes)
			pass(c.wake, 1+c.writes, c.writes, c.dropped, blank)

			k.during, k.failFallback, k.spoiled = nil, nil, ""
			k.fallbackDropped = 11
			pass(c.wake, 1, 0, 11, nil)
			k.fallbackDropped = 13
			pass(c.wake, 0, 0, 11, nil)
		})
	}
	t.Run("published", askedBlankPublished)
}

func askedBlankFailure(k *watchedKernel, writes int) error {
	blank := errors.New("")
	if writes == 0 {
		k.failFallback = blank
		return blank
	}
	reads, written := k.reads, k.fallbackWrites
	k.spoiled = "its set lan4 holds { }"
	k.during = func() {
		if k.reads == reads+2 && k.fallbackWrites == written+1 {
			k.spoiled, k.failFallback = "", blank
		}
	}
	return blank
}

func askedBlankWantReport(change uint64, failed bool) ExitReport {
	want := ExitReport{
		Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: ExitSwitchHolding,
	}
	if failed {
		want.Switch = ExitSwitchNotHolding
		want.SwitchError = "write the kill switch, " + fakeTableForm.where + ": "
	}
	return want
}

func askedBlankPublished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const change = 1
		mode := &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
		table := fallbackTestTable().WithExit(mode, netip.Addr{}, nil, false, change)
		r, fake := fallbackTableHarness(t, table, &hostNetwork{state: recordHost})
		k := &watchedKernel{fakeKernel: fake, rec: &switchRecord{}}
		r.use(k)
		// The initial snapshot already includes the fixture's route.
		select {
		case <-r.src.Changes():
		default:
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			synctest.Wait()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			default:
				t.Error("the reconciler did not stop")
			}
		}()

		check := func(verified bool) {
			t.Helper()
			synctest.Wait()
			report, last, _, _ := r.ExitReports()
			if want := askedBlankWantReport(change, !verified); report != want || last != change {
				t.Errorf("published %+v with last applied %d, want %+v with last applied %d", report, last, want, change)
			}
			if !report.Applied(change) || report.Verified(change, true) != verified {
				t.Errorf("published %+v, want applied and verified %v", report, verified)
			}
		}
		check(true)
		for writes := range 2 {
			before := k.reads
			askedBlankFailure(k, writes)
			r.wakeLoop()
			check(false)
			if k.reads != before+1+writes {
				t.Errorf("failure read the switch %d times, want %d", k.reads-before, 1+writes)
			}
			k.during, k.failFallback, k.spoiled = nil, nil, ""
			before = k.reads
			r.wakeLoop()
			check(true)
			if k.reads != before+1 {
				t.Errorf("recovery read the switch %d times, want 1", k.reads-before)
			}
		}
	})
}
