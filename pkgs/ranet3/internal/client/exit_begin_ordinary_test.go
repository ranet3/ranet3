// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBeginTableOrdinary(t *testing.T) {
	addr := prepareExitMatrixAddr
	for _, tc := range []struct {
		name       string
		held       bool
		source     netip.Addr
		resolution exitchoice.Resolution
	}{
		{
			name:       "saved path",
			source:     addr(1),
			resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{addr(3), addr(2)}},
		},
		{
			name:       "held name",
			held:       true,
			resolution: exitchoice.Resolution{State: "held", Reason: "path no longer defined"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := reloadTableFinalConfig("none", false)
			old.Cap.Table.Sourced = nil
			old.Cap.Route.Announce[0].Prefix = schema.Prefix{Prefix: netip.PrefixFrom(addr(5), 128)}
			nextConfig := func() *config.Config {
				cfg := reloadTableFinalConfig("none", true)
				cfg.Cap.Table.ID = old.Cap.Table.ID
				cfg.Cap.Table.Sourced = nil
				if tc.held {
					cfg.Cap.Exit.Paths = nil
				}
				return cfg
			}

			wantFile := nextConfig()
			mode, err := wantFile.ExitPolicy()
			if err != nil {
				t.Fatal(err)
			}
			wantTable := wantFile.WrittenTable().WithExit(mode, tc.source, tc.resolution.SIDs, tc.held, 12)
			wantAnnounced := []netip.Prefix{netip.PrefixFrom(addr(7), 128), netip.PrefixFrom(addr(6), 128)}
			saved := exitchoice.Choice{Kind: "path", Name: "west"}
			record := exitRecord{saved: new(saved), at: time.Unix(1, 0).UTC()}
			c, run, selected, check := beginPair(t, old, nextConfig(), record)
			wantSelected := selected
			wantSelected.resolution, wantSelected.table = tc.resolution, &wantTable

			checkTable := func() {
				t.Helper()
				if c.exitChange != 12 || selected.table.ExitChange() != 0 {
					t.Errorf("issued %d, input stamp %d, want 12 and 0", c.exitChange, selected.table.ExitChange())
				}
				if !reflect.DeepEqual(run.table.first, &wantTable) {
					t.Errorf("first table = %+v, want %+v", run.table.first, wantTable)
				}
				if got := run.table.selected; !reflect.DeepEqual(got, wantSelected) {
					t.Errorf("retained selection = %+v with table %+v, want %+v with table %+v", got, got.table, wantSelected, wantTable)
				}
				if run.table.final != nil {
					t.Error("ordinary offer has a final handoff")
				}
			}

			var offers, prepares, finals, reports int
			c.SetReconciler(Reconciler{
				Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
					offers++
					checkTable()
					if run.retabled || run.judged {
						t.Error("marked accepted before Table returned")
					}
					if !reflect.DeepEqual(table, wantTable) {
						t.Errorf("offered table = %+v, want %+v", table, wantTable)
					}
					if !reflect.DeepEqual(overlay, wantFile.Overlay) || !slices.Equal(announced, wantAnnounced) {
						t.Errorf("offered overlay %v and announcements %v, want %v and %v", overlay, announced, wantFile.Overlay, wantAnnounced)
					}
					return nil, nil
				},
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					prepares++
					return func() (<-chan error, error) {
						finals++
						return nil, nil
					}, nil
				},
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					reports++
					var report kernel.ExitReport
					return report, 12, nil, nil
				},
			})

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			if err := c.beginTable(run, selected); err != nil {
				t.Fatal(err)
			}
			checkTable()
			if offers != 1 || prepares != 0 || finals != 0 || reports != 0 {
				t.Errorf("got %d offers, %d preparations, %d final calls and %d report reads, want 1, 0, 0, 0", offers, prepares, finals, reports)
			}
			if !run.retabled || run.judged {
				t.Errorf("retabled = %t, judged = %t, want true and false", run.retabled, run.judged)
			}
			if run.stage != "" || !run.result.Applies || len(run.applied) != 0 {
				t.Errorf("stage = %q, applies = %t, applied = %v", run.stage, run.result.Applies, run.applied)
			}
			if c.pending != nil || run.back != nil || c.lateReload.Load() != nil {
				t.Error("answerless offer left a wait or status")
			}
			if c.tableApart || c.stopBegun.Load() || run.behindStop {
				t.Error("answerless offer left the table apart or the client stopping")
			}
			if c.record.saved != record.saved || !reflect.DeepEqual(c.record, exitRecord{saved: &saved, at: record.at}) {
				t.Errorf("saved record changed to %+v", c.record)
			}
			if read := c.readExit(); reports != 1 || read.change != 7 || read.applied || read.verified {
				t.Errorf("report for change 12 gave %+v after %d reads", read, reports)
			}
			check("")
		})
	}
}
