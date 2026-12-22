// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBeginTableKeepsExitRecord(t *testing.T) {
	for _, tc := range []struct {
		name      string
		old, next *config.Config
		outcome   string
		state     string
		delayed   bool
		apart     bool
	}{
		{
			name:    "remove exit",
			old:     reloadTableFinalConfig("none", false),
			next:    reloadTableFinalConfig("", true),
			state:   "off",
			delayed: true,
		},
		{
			name:    "stay off after failed end",
			old:     reloadTableFinalConfig("", false),
			next:    reloadTableFinalConfig("", true),
			outcome: "not removed",
			state:   "off",
		},
		{
			name:  "keep exit",
			old:   reloadTableFinalConfig("none", false),
			next:  reloadTableFinalConfig("none", true),
			state: "path",
		},
		{
			name:  "return with no end due",
			old:   reloadTableFinalConfig("", false),
			next:  reloadTableFinalConfig("none", true),
			state: "auto",
		},
		{
			name:    "apart without a served table",
			old:     prepareExitMatrixConfig(nil),
			next:    prepareExitMatrixConfig(&exitchoice.File{}),
			outcome: "not removed",
			apart:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := tc.old, tc.next
			if tc.apart {
				old.Cap.Table, next.Cap.Table = nil, nil
			} else {
				next.Cap.Table.ID = old.Cap.Table.ID
			}

			dir := t.TempDir()
			at := time.Unix(1700000000, 0).UTC()
			choice := exitchoice.Choice{Kind: "path", Name: "west"}
			if saved, err := exitchoice.Save(dir, choice, at); err != nil || !saved {
				t.Fatalf("saved = %t, err = %v", saved, err)
			}
			path := filepath.Join(dir, "exit")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			// With no end due on return, only the file can reveal an unwanted End.
			record := exitRecord{dir: dir, outcome: tc.outcome}
			wantRecord := record
			if old.Cap.Exit != nil || tc.outcome != "" {
				record.saved, record.at = new(choice), at
				wantRecord.saved, wantRecord.at = &choice, at
			}
			c, run, selected, check := beginPair(t, old, next, record)
			checkRecord := func(step string) {
				t.Helper()
				if !reflect.DeepEqual(c.record, wantRecord) {
					t.Errorf("%s changed the exit record", step)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
					t.Errorf("%s changed the exit file, read error = %v", step, err)
				}
			}

			var prior *control.ReloadStatus
			var want exitSelection
			var first *kernel.Table
			if tc.apart {
				c.tableApart = true
				prior = &control.ReloadStatus{Path: "prior", Since: at, At: at, State: control.ReloadRefused, Error: "restore failed"}
				c.lateReload.Store(prior)
			} else {
				if selected.resolution.State != tc.state || selected.table == nil || selected.table.ExitChange() != 0 {
					t.Fatalf("unexpected selection for %s", tc.state)
				}
				want = selected
				want.table = new(selected.table.WithExitChange(12))
				first = want.table
				if tc.delayed {
					west := []netip.Addr{prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)}
					first = new(want.table.WithExit(c.requested.table.Mode(), prepareExitMatrixAddr(9), west, false, 0))
				}
			}

			wantOverlay := slices.Clone(next.Overlay)
			wantAnnounced := next.Routes().Announced()
			var calls []string
			offer := func(step string, table kernel.Table, expected *kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) {
				calls = append(calls, step)
				checkRecord(step)
				if c.exitChange != 12 {
					t.Errorf("%s saw issued change %d, want 12", step, c.exitChange)
				}
				if !reflect.DeepEqual(&table, expected) {
					t.Errorf("%s table = %+v, want %+v", step, table, expected)
				}
				if !reflect.DeepEqual(overlay, wantOverlay) || !slices.Equal(announced, wantAnnounced) {
					t.Errorf("%s received overlay %v and announcements %v", step, overlay, announced)
				}
			}
			c.SetReconciler(Reconciler{
				PrepareFinal: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
					offer("prepare", table, want.table, overlay, announced)
					return func() (<-chan error, error) {
						calls = append(calls, "final")
						return nil, nil
					}, nil
				},
				Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
					offer("first", table, first, overlay, announced)
					answer := make(chan error, 1)
					answer <- nil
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
			checkRecord("setup")
			err = c.beginTable(run, selected)
			checkRecord("beginTable")
			if c.pending != nil || run.back != nil || c.stopBegun.Load() || run.behindStop || len(run.applied) != 0 {
				t.Error("beginTable left work pending, stopped or applied the file")
			}
			if c.tableApart != tc.apart || c.lateReload.Load() != prior {
				t.Error("beginTable changed table divergence or reload status")
			}
			if tc.apart {
				check("retable")
				if err == nil || strings.Contains(err.Error(), dir) {
					t.Errorf("expected a refusal without store details, got %v", err)
				}
				if c.exitChange != 0 || len(calls) != 0 || run.retabled || run.judged || run.result.Applies {
					t.Errorf("refusal issued %d, calls %v, retabled %t, judged %t, applies %t", c.exitChange, calls, run.retabled, run.judged, run.result.Applies)
				}
				if !reflect.DeepEqual(run.table, reloadTable{}) || !reflect.DeepEqual(run.border, borderLeg{}) {
					t.Error("refusal changed the table or filter")
				}
				return
			}

			check("")
			if err != nil {
				t.Fatal(err)
			}
			wantCalls := []string{"first"}
			if tc.delayed {
				wantCalls = []string{"prepare", "first"}
			}
			if !slices.Equal(calls, wantCalls) {
				t.Errorf("calls = %v, want %v", calls, wantCalls)
			}
			if c.exitChange != 12 || !run.retabled || !run.judged || !run.result.Applies {
				t.Errorf("issued %d, retabled %t, judged %t, applies %t", c.exitChange, run.retabled, run.judged, run.result.Applies)
			}
			if selected.table.ExitChange() != 0 || !reflect.DeepEqual(run.table.selected, want) {
				t.Error("beginTable changed the preview or failed to retain the stamped selection")
			}
			if !reflect.DeepEqual(run.table.first, first) || (run.table.final != nil) != tc.delayed {
				t.Error("beginTable retained the wrong first table or final handoff")
			}
		})
	}
}
