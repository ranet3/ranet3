// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

type askedRepairPlatform struct {
	*fakeKernel
	standErr  error
	disarmErr error
	calls     []string
}

func (p *askedRepairPlatform) standSourced(*Reconciler, passNetwork) error {
	p.calls = append(p.calls, "stand")
	return p.standErr
}

func (p *askedRepairPlatform) disarmSourcedPeers(*Reconciler) error {
	p.calls = append(p.calls, "disarm")
	return p.disarmErr
}

func (p *askedRepairPlatform) readFallback(sets fallbackSets) (fallbackRead, error) {
	p.calls = append(p.calls, "read")
	return p.fakeKernel.readFallback(sets)
}

func (p *askedRepairPlatform) holdsFallback() (bool, error) {
	p.calls = append(p.calls, "list")
	return p.fakeKernel.holdsFallback()
}

func TestExitAskedRepair(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cached bool
	}{
		{"standing switch", false},
		{"stale clearance", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
			if got, fault := r.guardedClear(); got != ExitSwitchDeleted || fault != "" || !r.fallbackClear {
				t.Fatalf("initial clearance is %t with switch %q and fault %q", r.fallbackClear, got, fault)
			}
			clearance := r.fallbackClear
			fake.fallbackDropped = 7
			if _, err := r.reconcilePass(); err != nil {
				t.Fatal(err)
			}

			// A failed route listing leaves a note on a switch that still holds.
			fake.failList = errors.New("route listing failed")
			if prior, err := r.reconcilePass(); err == nil || prior.RouteError == "" {
				t.Fatalf("the failed listing gave report %+v and error %v", prior, err)
			}
			fake.failList = nil
			held := fake.fallback
			writes, deletes := fake.fallbackWrites, fake.fallbackDeletes
			exit := r.exitStatus
			if held == nil || writes == 0 || !r.switchAsked || r.fallbackClear || exit == nil || exit.Fallback == nil {
				t.Fatal("the previous pass did not leave a requested switch and its status")
			}
			status := *exit.Fallback
			if status.State != FallbackHolding || status.Fault == "" || !status.DropsRead ||
				status.Dropped != fake.fallbackDropped || status.DroppedBytes != 60*fake.fallbackDropped {
				t.Fatalf("unexpected previous switch status %+v", status)
			}
			if tc.cached {
				// Only the stale bit differs from the last requested pass.
				r.fallbackClear = clearance
			}

			p := &askedRepairPlatform{
				fakeKernel: fake,
				standErr:   errors.New("sourced stand failed"),
				disarmErr:  errors.New("peer disarm failed"),
			}
			r.use(p)
			r.reloadPrevious = &accepted{table: r.table, addresses: r.addresses, overlay: r.rt.Overlay, announced: r.rt.Announced}
			r.table = r.table.WithMode(&ExitMode{Fallback: FallbackUplink})
			r.table.Sourced = &Sourced{ID: 201, To: handoverOverlay}
			changed := make(chan struct{}, 1)
			r.sourcedChanged.Store(&changed)

			report, err := r.reconcilePass()
			if !slices.Equal(p.calls, []string{"stand", "disarm"}) {
				t.Errorf("the failed pass called %v, want stand then disarm only", p.calls)
			}
			want := p.standErr.Error() + "\n" + p.disarmErr.Error()
			if !errors.Is(err, p.standErr) || !errors.Is(err, p.disarmErr) || err.Error() != want {
				t.Errorf("the failed pass returned %v, want both errors in order %q", err, want)
			}
			if report != (ExitReport{AskedKnown: true, OtherError: want}) {
				t.Errorf("the failed pass reported %+v, want the two sourced errors and that no switch is asked for", report)
			}
			if fake.fallback != held || fake.fallbackWrites != writes || fake.fallbackDeletes != deletes {
				t.Errorf("repair kept the original switch %t after %d writes and %d deletes",
					fake.fallback == held, fake.fallbackWrites-writes, fake.fallbackDeletes-deletes)
			}
			if !r.switchAsked || r.fallbackClear != tc.cached || r.fallbackState != status.State || r.fallbackFault != status.Fault {
				t.Errorf("repair left asked %t, clear %t, state %q and fault %q", r.switchAsked, r.fallbackClear, r.fallbackState, r.fallbackFault)
			}
			if !r.fallbackDropsRead || r.fallbackDropped != status.Dropped || r.fallbackBytes != status.DroppedBytes {
				t.Errorf("repair left drops read %t, packets %d and bytes %d", r.fallbackDropsRead, r.fallbackDropped, r.fallbackBytes)
			}
			if r.exitStatus != exit || !reflect.DeepEqual(exit.Fallback, &status) {
				t.Errorf("repair changed the previous exit status to %+v", r.exitStatus)
			}
			stats := r.Stats()
			if stats.Err != want || stats.Exit == nil || !reflect.DeepEqual(stats.Exit.Fallback, &status) {
				t.Errorf("the recorded pass has error %q and exit %+v, want %q and the old switch", stats.Err, stats.Exit, want)
			}
		})
	}
}
