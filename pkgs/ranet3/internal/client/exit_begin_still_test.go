// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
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

func TestBeginTableStill(t *testing.T) {
	for _, tc := range []struct {
		name    string
		noTable bool
		rename  bool
		apart   bool
		unbound bool
		offers  int
		issued  uint64
		stamp   uint64
	}{
		{name: "overlay without tables", noTable: true},
		{name: "renamed default path", rename: true, issued: 11, stamp: 7},
		{name: "saved path", issued: 11, stamp: 7},
		{name: "apart without binding", apart: true, unbound: true, issued: 11, stamp: 7},
		{name: "apart with binding", apart: true, offers: 1, issued: 12, stamp: 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := reloadTableFinalConfig("none", false)
			next := reloadTableFinalConfig("none", false)
			var record exitRecord
			var table *kernel.Table
			resolution := exitchoice.Resolution{State: "off"}
			if tc.noTable {
				old.Cap.Table, next.Cap.Table = nil, nil
				old.Cap.Exit, next.Cap.Exit = nil, nil
				next.Overlay = append(next.Overlay, schema.Prefix{Prefix: netip.MustParsePrefix("192.0.2.0/24")})
			} else {
				old.Cap.Exit.Forward, next.Cap.Exit.Forward = nil, nil
				name := "west"
				if tc.rename {
					name = "east"
					old.Cap.Exit.Default = new("west")
					next.Cap.Exit.Default = new("east")
					next.Cap.Exit.Paths = map[string][]schema.Addr{"east": next.Cap.Exit.Paths["west"]}
				} else {
					record.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
					record.at = time.Unix(1, 0).UTC()
				}
				sids := []netip.Addr{prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)}
				resolution = exitchoice.Resolution{State: "path", Name: name, SIDs: sids}
				mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
				table = new(next.WrittenTable().WithExit(mode, prepareExitMatrixAddr(9), sids, false, tc.stamp))
			}

			c, run, selected, check := beginPair(t, old, next, record)
			replayed := tc.offers == 1
			var first *kernel.Table
			if replayed {
				first = table
			}
			var offers, prepares, reports int
			var answer chan error
			r := Reconciler{
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					prepares++
					return nil, nil
				},
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					reports++
					var report kernel.ExitReport
					return report, 0, nil, nil
				},
			}
			if !tc.unbound {
				r.Table = func(got kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
					offers++
					if c.exitChange != tc.issued || run.retabled || run.judged {
						t.Errorf("at handoff issued = %d, retabled = %t, judged = %t", c.exitChange, run.retabled, run.judged)
					}
					if !reflect.DeepEqual(&got, first) {
						t.Errorf("offered %+v, want %+v", got, first)
					}
					if !slices.Equal(overlay, next.Overlay) || !slices.Equal(announced, next.Routes().Announced()) {
						t.Errorf("offered overlay %v and announcements %v, want %v and %v", overlay, announced, next.Overlay, next.Routes().Announced())
					}
					answer = make(chan error, 1)
					answer <- nil
					return answer, nil
				}
			}
			c.SetReconciler(r)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			var status *control.ReloadStatus
			if tc.apart {
				c.tableApart = true
				status = &control.ReloadStatus{
					Path:  "previous",
					Since: run.asked.Add(-time.Minute),
					State: control.ReloadRefused,
					At:    run.asked.Add(-time.Second),
					Error: "previous refusal",
				}
				c.lateReload.Store(status)
			}
			accepted, replaced := c.requested.table, c.replaced
			if err := c.beginTable(run, selected); err != nil {
				t.Fatal(err)
			}
			check("")
			if offers != tc.offers || prepares != 0 || reports != 0 {
				t.Errorf("Table = %d, PrepareFinal = %d, Reports = %d, want %d, 0, 0", offers, prepares, reports, tc.offers)
			}
			if c.exitChange != tc.issued {
				t.Errorf("issued = %d, want %d", c.exitChange, tc.issued)
			}
			if c.requested.table != accepted || accepted != nil && accepted.ExitChange() != 7 {
				t.Error("accepted table or stamp changed")
			}
			select {
			case <-replaced:
				t.Error("replacement signaled before commit")
			default:
			}
			if selected.table != nil && selected.table.ExitChange() != 0 {
				t.Errorf("input stamped %d", selected.table.ExitChange())
			}
			got := run.table.selected
			if got.local != selected.local || got.entries != selected.entries || got.steering != selected.steering {
				t.Error("prepared segment tables changed")
			}
			if !reflect.DeepEqual(got.resolution, resolution) || !reflect.DeepEqual(got.table, table) {
				t.Errorf("selected %+v with table %+v, want %+v with table %+v", got.resolution, got.table, resolution, table)
			}
			if !reflect.DeepEqual(run.table.first, first) || run.table.final != nil {
				t.Errorf("first = %+v, final present = %t, want %+v and no final", run.table.first, run.table.final != nil, first)
			}
			if run.retabled != replayed || run.judged != replayed || len(answer) != 0 {
				t.Errorf("retabled = %t, judged = %t, unread = %d, want %t, %t, 0", run.retabled, run.judged, len(answer), replayed, replayed)
			}
			if c.tableApart != tc.apart || c.lateReload.Load() != status {
				t.Errorf("apart = %t, status = %+v, want %t and %+v", c.tableApart, c.lateReload.Load(), tc.apart, status)
			}
			if !tc.apart && !sameBorder(run.border.back, *old.Border()) {
				t.Error("missing original border on a reload without a handoff")
			}
			if c.pending != nil || run.back != nil || c.stopBegun.Load() {
				t.Errorf("pending = %t, restoring = %t, stopping = %t", c.pending != nil, run.back != nil, c.stopBegun.Load())
			}
			if len(run.applied) != 0 || !reflect.DeepEqual(c.record, record) {
				t.Errorf("applied %v with record %+v, want no changes and record %+v", run.applied, c.record, record)
			}
		})
	}
}
