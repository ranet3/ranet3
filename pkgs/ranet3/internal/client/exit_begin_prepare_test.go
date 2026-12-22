// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

type beginPrepareFilter struct {
	borderFilter
	current egress.Border
	reads   int
	writes  int
}

func (f *beginPrepareFilter) Capability() egress.Border {
	f.reads++
	return f.current
}

func (f *beginPrepareFilter) Apply(context.Context, egress.Border) error {
	f.writes++
	return errors.New("unexpected filter request")
}

func TestBeginTablePrepareFailure(t *testing.T) {
	refusal := errors.New("final request refused")
	unrestored := fmt.Errorf("final request refused: %w", kernel.ErrUnrestored)
	for _, tc := range []struct {
		name         string
		missingTable bool
		exhausted    bool
		missingFinal bool
		cause        error
		issued       uint64
		prepared     int
		want         string
	}{
		{
			name: "missing table adapter", missingTable: true, issued: 11,
			want: "config: cap.table changed and no reconciler is running to take it, restart to apply",
		},
		{
			name: "exhausted stamp", exhausted: true, issued: math.MaxUint64,
			want: "client: exit change numbers exhausted",
		},
		{
			name: "missing final adapter", missingFinal: true, issued: 12,
			want: "client: reconciler cannot prepare the final reload table",
		},
		{
			name: "missing handoff", issued: 12, prepared: 1,
			want: "client: reconciler returned no final table handoff",
		},
		{
			name: "refused final", cause: refusal, issued: 12, prepared: 1,
			want: "client: prepare final reload table: " + refusal.Error(),
		},
		{
			name: "wrapped unrestored", cause: unrestored, issued: 12, prepared: 1,
			want: "client: prepare final reload table: " + unrestored.Error(),
		},
	} {
		for _, apart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/apart=%t", tc.name, apart), func(t *testing.T) {
				old := reloadTableFinalConfig("none", false)
				next := reloadTableFinalConfig("", true)
				next.Cap.Table.ID = old.Cap.Table.ID
				next.Cap.Table.Addresses = slices.Clone(old.Cap.Table.Addresses[:1])
				saved := exitchoice.Choice{Kind: "path", Name: "west"}
				record := exitRecord{saved: new(saved), at: time.Unix(1, 0).UTC()}
				c, run, selected, check := beginPair(t, old, next, record)
				if tc.exhausted {
					c.exitChange = math.MaxUint64
				}
				previous := control.ReloadStatus{Path: "previous", State: control.ReloadRefused, Error: "earlier refusal"}
				var status *control.ReloadStatus
				if apart {
					c.tableApart = true
					status = new(previous)
					c.lateReload.Store(status)
				}
				filter := &beginPrepareFilter{current: *old.Border()}
				var border borderFilter = filter
				c.border.Store(&border)

				want := next.WrittenTable().WithExit(nil, netip.Addr{}, nil, false, 12)
				overlay := slices.Clone(next.Overlay)
				announced := next.Routes().Announced()
				var prepared, submitted, reports int
				r := Reconciler{
					Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
						reports++
						var report kernel.ExitReport
						return report, 7, nil, nil
					},
					Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
						submitted++
						return nil, errors.New("unexpected table submission")
					},
					PrepareFinal: func(table kernel.Table, gotOverlay []schema.Prefix, gotAnnounced []netip.Prefix) (func() (<-chan error, error), error) {
						prepared++
						if c.exitChange != 12 || !reflect.DeepEqual(table, want) {
							t.Errorf("prepared table = %+v at change %d, want %+v at change 12", table, c.exitChange, want)
						}
						if !reflect.DeepEqual(gotOverlay, overlay) || !slices.Equal(gotAnnounced, announced) {
							t.Errorf("prepared overlay and announcements = %v, %v, want %v, %v", gotOverlay, gotAnnounced, overlay, announced)
						}
						return nil, tc.cause
					},
				}
				if tc.missingTable {
					r.Table = nil
				}
				if tc.missingFinal {
					r.PrepareFinal = nil
				}
				c.SetReconciler(r)

				c.reloadMu.Lock()
				defer c.reloadMu.Unlock()
				err := c.beginTable(run, selected)
				if err == nil || err.Error() != tc.want {
					t.Errorf("beginTable error = %v, want %q", err, tc.want)
				}
				if tc.cause != nil && !errors.Is(err, tc.cause) {
					t.Errorf("beginTable error %v lost cause %v", err, tc.cause)
				}
				if errors.Is(err, kernel.ErrUnrestored) != errors.Is(tc.cause, kernel.ErrUnrestored) {
					t.Errorf("unexpected ErrUnrestored match for %v", err)
				}
				if c.exitChange != tc.issued || prepared != tc.prepared {
					t.Errorf("issued change and preparations = %d, %d, want %d, %d", c.exitChange, prepared, tc.issued, tc.prepared)
				}
				if submitted != 0 || reports != 0 || filter.reads != 0 || filter.writes != 0 {
					t.Errorf("unexpected calls to Table %d, Reports %d, Capability %d, Apply %d", submitted, reports, filter.reads, filter.writes)
				}
				check("retable")
				result := run.result
				if result.Row != trustdoc.D15 || result.Applies || result.Failure != "apply failed: retable" ||
					result.Refused == nil || result.Refused.Reason != result.Failure {
					t.Error("run did not retain the retable trust refusal")
				}
				if c.tableApart != apart || c.lateReload.Load() != status || status != nil && !reflect.DeepEqual(*status, previous) {
					t.Error("preparation failure changed divergence or reload status")
				}
				if c.pending != nil || c.stopBegun.Load() || run.behindStop || run.back != nil {
					t.Error("preparation failure started pending work, shutdown or restoration")
				}
				if run.retabled || run.judged || len(run.applied) != 0 || run.tunMTU != 0 {
					t.Error("preparation failure advanced the reload")
				}
				if !reflect.DeepEqual(run.table, reloadTable{}) || !reflect.DeepEqual(run.border, borderLeg{}) {
					t.Error("preparation failure retained a table or filter request")
				}
				if c.record != record || !reflect.DeepEqual(*c.record.saved, saved) {
					t.Error("preparation failure changed the saved choice")
				}
				if selected.table.ExitChange() != 0 {
					t.Error("preparation stamped the preview in place")
				}
				if read := c.readExit(); read.change != 7 || !read.applied {
					t.Errorf("applied exit = %d, %t, want 7, true", read.change, read.applied)
				}
			})
		}
	}
}
