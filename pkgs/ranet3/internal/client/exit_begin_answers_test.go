// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBeginTableAnswers(t *testing.T) {
	refused := errors.New("table refused")
	unrestored := fmt.Errorf("pass refused: %w", kernel.ErrUnrestored)
	for _, tc := range []struct {
		name     string
		direct   bool
		canceled bool
		apart    bool
		remove   bool
		err      error
	}{
		{name: "synchronous refusal", direct: true, err: refused},
		{name: "ready acceptance"},
		{name: "ready refusal", err: refused},
		{name: "unrestored refusal", err: kernel.ErrUnrestored},
		{name: "synchronous unrestored refusal while apart", direct: true, apart: true, err: unrestored},
		{name: "acceptance while apart", apart: true},
		{name: "refusal while apart", apart: true, err: refused},
		{name: "ready acceptance on cancellation", canceled: true},
		{name: "ready refusal on cancellation", canceled: true, err: refused},
		{name: "first acceptance on removal", remove: true},
		{name: "first refusal on removal", remove: true, err: refused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := reloadTableFinalConfig("none", false)
			next := reloadTableFinalConfig("none", false)
			if tc.remove {
				next.Cap.Exit = nil
			} else {
				slices.Reverse(next.Cap.Exit.Paths["west"])
			}
			record := func() exitRecord {
				return exitRecord{
					saved: &exitchoice.Choice{Kind: "path", Name: "west"},
					at:    time.Unix(1, 0).UTC(),
				}
			}
			c, run, selected, check := beginPair(t, old, next, record())
			if tc.canceled {
				var cancel context.CancelFunc
				run.wait, cancel = context.WithCancel(run.wait)
				cancel()
			}
			var previous *control.ReloadStatus
			if tc.apart {
				c.tableApart = true
				previous = &control.ReloadStatus{
					Path: "previous", State: control.ReloadRefused, Error: "earlier refusal",
					Since: run.asked.Add(-2 * time.Second), At: run.asked.Add(-time.Second),
				}
				c.lateReload.Store(new(*previous))
			}

			mode, err := old.ExitPolicy()
			if err != nil {
				t.Fatal(err)
			}
			a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
			written := next.WrittenTable()
			want := written.WithExit(mode, old.ExitSource(), []netip.Addr{b, a}, false, 12)
			first := want
			wantPrepares := 0
			if tc.remove {
				first = written.WithExit(mode, old.ExitSource(), []netip.Addr{a, b}, false, 0)
				want = written.WithExit(nil, netip.Addr{}, nil, false, 12)
				wantPrepares = 1
			}
			wantSelection := selected
			wantSelection.table = &want
			wantOverlay := slices.Clone(next.Overlay)
			wantRoutes := next.Routes().Announced()
			checkOffer := func(got, expected kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) {
				t.Helper()
				if !reflect.DeepEqual(got, expected) {
					t.Errorf("table = %+v, want %+v", got, expected)
				}
				if !reflect.DeepEqual(overlay, wantOverlay) || !slices.Equal(routes, wantRoutes) {
					t.Errorf("overlay %v, routes %v, want %v, %v", overlay, routes, wantOverlay, wantRoutes)
				}
			}
			var answer chan error
			var offers, prepares, finals int
			c.SetReconciler(Reconciler{
				PrepareFinal: func(table kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) (func() (<-chan error, error), error) {
					prepares++
					checkOffer(table, want, overlay, routes)
					return func() (<-chan error, error) {
						finals++
						return nil, nil
					}, nil
				},
				Table: func(table kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) (<-chan error, error) {
					offers++
					checkOffer(table, first, overlay, routes)
					if prepares != wantPrepares || c.exitChange != 12 || c.requested.table.ExitChange() != 7 {
						t.Errorf("at offer got %d preparations, issued %d, requested %d", prepares, c.exitChange, c.requested.table.ExitChange())
					}
					if run.retabled || run.judged || (run.table.final != nil) != tc.remove {
						t.Error("unexpected reload state at first offer")
					}
					if tc.direct {
						return nil, tc.err
					}
					answer = make(chan error, 1)
					answer <- tc.err
					return answer, nil
				},
			})

			c.reloadMu.Lock()
			defer func() {
				pending := c.pending
				c.reloadMu.Unlock()
				if pending != nil {
					<-pending.done
				}
			}()
			err = c.beginTable(run, selected)
			if c.pending != nil || run.back != nil || len(answer) != 0 {
				t.Fatal("first reply left pending, restoring or unread")
			}
			if err != tc.err {
				t.Errorf("beginTable returned %v, want %v", err, tc.err)
			}
			if offers != 1 || prepares != wantPrepares || finals != 0 {
				t.Errorf("got %d offers, %d preparations and %d final calls", offers, prepares, finals)
			}
			if c.exitChange != 12 || selected.table.ExitChange() != 0 || !reflect.DeepEqual(c.record, record()) {
				t.Errorf("issued %d, preview stamp %d, record %+v", c.exitChange, selected.table.ExitChange(), c.record)
			}
			if !reflect.DeepEqual(run.table.first, &first) || !reflect.DeepEqual(run.table.selected, wantSelection) ||
				(run.table.final != nil) != tc.remove {
				t.Error("reload lost the prepared first table, selection or final handoff")
			}
			accepted := tc.err == nil
			if run.retabled != accepted || run.judged != accepted || len(run.applied) != 0 || c.stopBegun.Load() {
				t.Errorf("retabled %t, judged %t, applied %v, stopping %t", run.retabled, run.judged, run.applied, c.stopBegun.Load())
			}
			if accepted {
				check("")
				if run.stage != "" || !run.result.Applies || c.serving.Load() != run.oldView {
					t.Error("first acceptance changed trust or published the proposal")
				}
			} else {
				check("retable")
				if run.result.Applies || run.result.Failure != "apply failed: retable" || run.result.Refused == nil {
					t.Error("missing retable refusal on the run")
				}
			}
			failedRestore := errors.Is(tc.err, kernel.ErrUnrestored)
			if c.tableApart != (tc.apart || failedRestore) || c.steeringPending != failedRestore {
				t.Errorf("tableApart = %t, and the tun waits for the previous request %t", c.tableApart, c.steeringPending)
			}
			status := c.lateReload.Load()
			if failedRestore {
				if status == nil || status.State != control.ReloadRefused || status.Path != run.path ||
					status.Since != run.asked || status.At.IsZero() || status.Error != tc.err.Error() {
					t.Errorf("refusal status = %+v", status)
				}
			} else if !reflect.DeepEqual(status, previous) {
				t.Errorf("status = %+v, want %+v", status, previous)
			}
		})
	}
}
