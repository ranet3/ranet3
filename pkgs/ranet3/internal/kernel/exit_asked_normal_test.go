// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

type askedNormalKernel struct {
	*fakeKernel
	calls []string
}

func (k *askedNormalKernel) Routes() ([]Route, error) {
	k.calls = append(k.calls, "routes")
	return k.fakeKernel.Routes()
}

func (k *askedNormalKernel) holdsFallback() (bool, error) {
	k.calls = append(k.calls, "list chains")
	return k.fakeKernel.holdsFallback()
}

func (k *askedNormalKernel) readFallback(sets fallbackSets) (fallbackRead, error) {
	read, err := k.fakeKernel.readFallback(sets)
	k.calls = append(k.calls, "read("+read.fault+")")
	return read, err
}

func (k *askedNormalKernel) writeFallback(sets fallbackSets, remake bool) error {
	k.calls = append(k.calls, "write")
	return k.fakeKernel.writeFallback(sets, remake)
}

func askedNormalCheck(t *testing.T, r *Reconciler, k *askedNormalKernel, writes int, state FallbackState, fault string, calls ...string) {
	t.Helper()
	if !slices.Equal(k.calls, calls) {
		t.Fatalf("backend calls %q, want %q", k.calls, calls)
	}
	k.calls = nil
	if k.fallback == nil || k.fallbackWrites != writes || k.fallbackDeletes != 0 {
		t.Fatalf("chains present %v after %d writes and %d deletes, want present after %d writes and no deletes", k.fallback != nil, k.fallbackWrites, k.fallbackDeletes, writes)
	}
	exit := r.Stats().Exit
	if exit == nil || exit.Fallback == nil {
		t.Fatal("missing switch status")
	}
	s := exit.Fallback
	if s.State != state || s.Fault != fault {
		t.Fatalf("switch reads %s with %q, want %s with %q", s.State, s.Fault, state, fault)
	}
	var bytes uint64
	if state == FallbackHolding {
		bytes = 60 * k.fallbackDropped
	}
	if !s.DropsRead || s.Uncounted || s.Dropped != k.fallbackDropped || s.DroppedBytes != bytes {
		t.Fatalf("switch counters %+v, want %d drops and %d bytes", s, k.fallbackDropped, bytes)
	}
}

func TestExitAskedNormal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const change = 17
		mode := &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
		table := fallbackTestTable().WithExit(mode, netip.Addr{}, nil, false, change)
		r, fake := fallbackTableHarness(t, table, &hostNetwork{state: exitPassHost("docker0")})

		// Once the routes and refusal rules stand, the switch follows the route listing.
		if _, err := r.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		k := &askedNormalKernel{fakeKernel: fake}
		r.use(k)
		k.fallbackDropped = 3
		holding := ExitReport{
			Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Asked: true, Switch: ExitSwitchHolding,
		}
		report, err := r.reconcilePass()
		askedNormalCheck(t, r, k, 1, FallbackHolding, "", "routes", "read()")
		if err != nil || report != holding {
			t.Fatalf("clean pass returned %+v and %v, want %+v and no error", report, err, holding)
		}
		if report.Applied(0) || report.Verified(0, true) {
			t.Fatalf("unstamped pass %+v counted as applied or verified", report)
		}

		listErr := errors.New("route listing refused")
		k.failList = listErr
		report, err = r.reconcilePass()
		const note = "the pass did not list the routes, so the state reads the last listing"
		askedNormalCheck(t, r, k, 1, FallbackHolding, note, "routes", "read()")
		if !errors.Is(err, listErr) || !strings.Contains(report.RouteError, listErr.Error()) || report.RouteError != err.Error() {
			t.Fatalf("route diagnostic %q and error %v, want the listing failure alone", report.RouteError, err)
		}
		if !report.Judged || !report.AskedKnown || !report.Asked || report.Switch != ExitSwitchHolding ||
			report.SwitchError != "" || report.RuleError != "" || report.OtherError != "" {
			t.Fatalf("route failure alone should leave a requested holding switch, got %+v", report)
		}

		writeErr := errors.New("chain rewrite refused")
		k.failWrite = writeErr
		k.spoiled = "its set lan4 holds { }"
		fault := k.spoiled + ", and the write failed: " + writeErr.Error()
		failed := report
		failed.Switch = ExitSwitchNotHolding
		failed.SwitchError = "write the kill switch, " + fakeTableForm.where + ": " + fault
		report, err = r.reconcilePass()
		askedNormalCheck(t, r, k, 1, FallbackNotHolding, fault, "routes", "read("+k.spoiled+")", "write")
		if report != failed || !errors.Is(err, listErr) || !errors.Is(err, writeErr) ||
			err.Error() != failed.RouteError+"\n"+failed.SwitchError {
			t.Fatalf("failed rewrite returned %+v and %v, want %+v and both errors in order", report, err, failed)
		}

		k.failList, k.failWrite = nil, nil
		k.fallback = nil
		const reason = "its set lan6 holds { }"
		k.spoiled, k.fallbackDropped = reason, 5
		bad := holding
		bad.Switch, bad.SwitchError = ExitSwitchNotHolding, reason
		report, err = r.reconcilePass()
		askedNormalCheck(t, r, k, 2, FallbackNotHolding, reason, "routes", "read(its chains are missing)", "write", "read("+reason+")")
		if err != nil || report != bad {
			t.Fatalf("bad readback returned %+v and %v, want %+v and no error", report, err, bad)
		}

		askedNormalRecovery(t, r, k, change, reason)
	})
}

func askedNormalRecovery(t *testing.T, r *Reconciler, k *askedNormalKernel, change uint64, reason string) {
	t.Helper()
	// The fixture's route change has already been reconciled.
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
				t.Errorf("withdrawal failed with %v", err)
			}
		default:
			t.Error("Run did not return after cancellation")
		}
	}()

	synctest.Wait()
	got, last, changed, _ := r.ExitReports()
	askedNormalCheck(t, r, k, 3, FallbackNotHolding, reason, "routes", "read("+reason+")", "write", "read("+reason+")")
	if got.Change != change || last != change || !got.Applied(change) || got.Verified(change, true) ||
		!got.AskedKnown || !got.Asked || got.Switch != ExitSwitchNotHolding || got.SwitchError != reason || got.OtherError != "" {
		t.Fatalf("bad readback published %+v with last applied %d, want change %d applied but unverified", got, last, change)
	}

	k.spoiled, k.fallbackDropped = "", 7
	r.wakeLoop()
	synctest.Wait()
	select {
	case <-changed:
	default:
		t.Fatal("recovery did not publish a new report")
	}
	got, last, _, _ = r.ExitReports()
	askedNormalCheck(t, r, k, 3, FallbackHolding, "", "routes", "read()")
	if got.Change != change || last != change || !got.Applied(change) || !got.Verified(change, true) ||
		got.Verified(change, false) || got.Switch != ExitSwitchHolding || got.SwitchError != "" {
		t.Fatalf("recovery published %+v with last applied %d, want verified holding for change %d", got, last, change)
	}
}
