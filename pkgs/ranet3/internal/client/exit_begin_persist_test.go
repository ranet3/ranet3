// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBeginTableOutstandingEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		blocked  bool
		syncOnly bool
		answer   error
	}{
		{name: "nonregular record", blocked: true},
		{name: "saved path"},
		{name: "saved path then table refusal", answer: errors.New("table refused")},
		{name: "directory sync still due", syncOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "exit")
			record := exitRecord{dir: dir, outcome: "not removed"}
			switch {
			case tc.blocked:
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				_, _, record.readErr = exitchoice.Load(dir)
				if record.readErr == nil {
					t.Fatal("loaded a directory as an exit choice")
				}
			case tc.syncOnly:
				record.outcome = "removed, durability unknown"
			default:
				record.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
				record.at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
				if ok, err := exitchoice.Save(dir, *record.saved, record.at); !ok || err != nil {
					t.Fatalf("Save returned %t, %v", ok, err)
				}
			}

			old := reloadTableFinalConfig("", false)
			next := reloadTableFinalConfig("none", true)
			next.Cap.Table.ID = old.Cap.Table.ID
			c, run, selected, check := beginPair(t, old, next, record)
			mode, err := next.ExitPolicy()
			if err != nil {
				t.Fatal(err)
			}
			want := selected
			want.resolution = exitchoice.Resolution{State: "auto"}
			want.table = new(next.WrittenTable().WithExit(mode, netip.Addr{}, nil, false, 12))
			overlay, announced := slices.Clone(next.Overlay), next.Routes().Announced()
			checkEnded := func() {
				t.Helper()
				if c.record != (exitRecord{dir: dir}) {
					t.Errorf("exit record after end = %+v", c.record)
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("exit record still present or inaccessible after end, Lstat returned %v", err)
				}
				if c.exitChange != 12 || !reflect.DeepEqual(run.table.selected, want) {
					t.Errorf("issued %d, selected %+v, want change 12 and %+v", c.exitChange, run.table.selected, want)
				}
				if !reflect.DeepEqual(run.table.first, want.table) || run.table.final != nil {
					t.Errorf("first table %+v, want %+v with no final handoff", run.table.first, want.table)
				}
			}

			var offers, prepares int
			c.SetReconciler(Reconciler{
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					prepares++
					return nil, nil
				},
				Table: func(table kernel.Table, gotOverlay []schema.Prefix, gotAnnounced []netip.Prefix) (<-chan error, error) {
					offers++
					checkEnded()
					if run.retabled || run.judged || c.serving.Load() != run.oldView || c.requested.resolution.State != "off" {
						t.Error("reload advanced before the table answer")
					}
					if !reflect.DeepEqual(table, *want.table) {
						t.Errorf("offered table %+v, want %+v", table, *want.table)
					}
					if !reflect.DeepEqual(gotOverlay, overlay) || !slices.Equal(gotAnnounced, announced) {
						t.Errorf("overlay %v, announced %v, want %v, %v", gotOverlay, gotAnnounced, overlay, announced)
					}
					answer := make(chan error, 1)
					answer <- tc.answer
					return answer, nil
				},
			})

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			err = c.beginTable(run, selected)
			accepted := !tc.blocked && tc.answer == nil
			if accepted {
				check("")
			} else {
				check("retable")
			}
			if run.retabled != accepted || run.judged != accepted || run.back != nil || len(run.applied) != 0 {
				t.Errorf("retabled %t, judged %t, restoring %t, applied %v", run.retabled, run.judged, run.back != nil, run.applied)
			}
			if c.pending != nil || c.lateReload.Load() != nil || c.tableApart || c.stopBegun.Load() {
				t.Errorf("pending %t, status %+v, apart %t, stopping %t",
					c.pending != nil, c.lateReload.Load(), c.tableApart, c.stopBegun.Load())
			}
			if c.requested.resolution.State != "off" || selected.table.ExitChange() != 0 || prepares != 0 {
				t.Errorf("requested %q, input change %d, preparations %d",
					c.requested.resolution.State, selected.table.ExitChange(), prepares)
			}
			if tc.blocked {
				if err == nil || err.Error() != "reload refused (exit choice not removed: exit record is not a regular file)" {
					t.Errorf("end refusal = %v", err)
				}
				if info, err := os.Lstat(path); err != nil || !info.IsDir() {
					t.Errorf("record directory changed, Lstat returned %v, %v", info, err)
				}
				record.cause = "exit record is not a regular file"
				if c.record != record || c.exitChange != 11 || offers != 0 {
					t.Errorf("record %+v, issued %d, offers %d", c.record, c.exitChange, offers)
				}
				if !reflect.DeepEqual(run.table, reloadTable{}) || !reflect.DeepEqual(run.border, borderLeg{}) {
					t.Error("table or filter advanced after failed end")
				}
				return
			}
			if !errors.Is(err, tc.answer) || offers != 1 {
				t.Errorf("got %d offers and %v, want one offer and %v", offers, err, tc.answer)
			}
			checkEnded()
		})
	}
}
