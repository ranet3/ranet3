// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

type beginDelayedBorder struct {
	borderFilter
	current egress.Border
	calls   []string
}

func (b *beginDelayedBorder) Capability() egress.Border {
	b.calls = append(b.calls, "read")
	return b.current
}

func (b *beginDelayedBorder) Apply(_ context.Context, next egress.Border) error {
	b.calls = append(b.calls, "apply")
	b.current = next
	return nil
}

func TestBeginTableDelayed(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, path string
	}{
		{"remove", "none", "", "west"},
		{"remove held", "none", "", "missing"},
		{"fallback", "none", "uplink", "west"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configs := func() (*config.Config, *config.Config) {
				old := reloadTableFinalConfig(tc.from, false)
				next := reloadTableFinalConfig(tc.to, true)
				next.Cap.Table.ID = old.Cap.Table.ID
				return old, next
			}
			old, next := configs()
			saved := exitchoice.Choice{Kind: "path", Name: tc.path}
			record := exitRecord{saved: new(saved), at: time.Unix(1, 0).UTC()}
			if next.Cap.Exit == nil {
				record.dir = t.TempDir()
				if ok, err := exitchoice.Save(record.dir, saved, record.at); err != nil || !ok {
					t.Fatalf("save choice published = %t, err = %v", ok, err)
				}
			}
			c, run, selected, check := beginPair(t, old, next, record)

			from, to := configs()
			mode, err := from.ExitPolicy()
			if err != nil {
				t.Fatal(err)
			}
			source := from.ExitSource()
			path := []netip.Addr{prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)}
			held := tc.path == "missing"
			if held {
				source, path = netip.Addr{}, nil
			}
			first := to.WrittenTable().WithExit(mode, source, path, held, 0)
			final, err := prepareExit(to, &saved, nil, 12)
			if err != nil {
				t.Fatal(err)
			}
			announced := to.Routes().Announced()
			filter := &beginDelayedBorder{current: *old.Border()}
			var f borderFilter = filter
			c.border.Store(&f)
			offer := func(step string, got, want kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) {
				t.Helper()
				filter.calls = append(filter.calls, step)
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s table = %+v, want %+v", step, got, want)
				}
				if !reflect.DeepEqual(overlay, to.Overlay) || !slices.Equal(routes, announced) {
					t.Errorf("%s overlay = %v, announcements = %v, want %v and %v", step, overlay, routes, to.Overlay, announced)
				}
				if c.exitChange != 12 || c.requested.table.ExitChange() != 7 {
					t.Errorf("%s issued = %d, requested = %d", step, c.exitChange, c.requested.table.ExitChange())
				}
				if run.retabled || run.judged {
					t.Errorf("%s retabled = %t, judged = %t before answer", step, run.retabled, run.judged)
				}
			}
			answer := make(chan error, 1)
			answer <- nil
			close(answer)
			c.SetReconciler(Reconciler{
				PrepareFinal: func(table kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) (func() (<-chan error, error), error) {
					offer("prepare", table, *final.table, overlay, routes)
					return func() (<-chan error, error) {
						filter.calls = append(filter.calls, "final")
						return nil, nil
					}, nil
				},
				Table: func(table kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) (<-chan error, error) {
					offer("first", table, first, overlay, routes)
					if !run.border.across || run.table.final == nil {
						t.Error("first offer preceded the filter change or final preparation")
					}
					return answer, nil
				},
			})

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			if err := c.beginTable(run, selected); err != nil {
				t.Fatal(err)
			}
			check("")
			if want := []string{"prepare", "read", "apply", "first"}; !slices.Equal(filter.calls, want) {
				t.Errorf("calls = %v, want %v", filter.calls, want)
			}
			if !run.border.across || len(run.border.held) != 0 || !sameBorder(run.border.back, *from.Border()) ||
				!sameBorder(filter.current, from.Border().Across(to.Overlay)) {
				t.Errorf("border leg = %+v, filter = %+v", run.border, filter.current)
			}
			if !reflect.DeepEqual(run.table.first, &first) || run.table.final == nil {
				t.Errorf("first = %+v, want %+v, final retained = %t", run.table.first, first, run.table.final != nil)
			}
			got := run.table.selected
			if !reflect.DeepEqual(got.table, final.table) || !reflect.DeepEqual(got.resolution, final.resolution) ||
				got.steering != selected.steering || got.entries != selected.entries || got.local != selected.local {
				t.Errorf("retained selection = %+v, table = %+v, want %+v and %+v", got, got.table, final, final.table)
			}
			preview, accepted := selected.table.ExitChange(), c.requested.table.ExitChange()
			if c.exitChange != 12 || preview != 0 || accepted != 7 {
				t.Errorf("issued = %d, preview = %d, requested = %d", c.exitChange, preview, accepted)
			}
			if !run.retabled || !run.judged || len(answer) != 0 {
				t.Errorf("retabled = %t, judged = %t, unread answers = %d", run.retabled, run.judged, len(answer))
			}
			if c.pending != nil || c.lateReload.Load() != nil || c.tableApart || c.stopBegun.Load() || run.back != nil {
				t.Error("first acceptance left a pending reload, status, divergence, stop or restoration")
			}
			if c.record != record || !reflect.DeepEqual(c.record.saved, &saved) {
				t.Errorf("saved choice changed to %+v", c.record)
			}
			if record.dir != "" {
				got, at, err := exitchoice.Load(record.dir)
				if err != nil || got == nil || got.Kind != saved.Kind || got.Name != saved.Name || !at.Equal(record.at) {
					t.Errorf("choice after first offer = %+v, at = %v, err = %v", got, at, err)
				}
			}
			if c.serving.Load() != run.oldView || !run.result.Applies || run.stage != "" || len(run.applied) != 0 {
				t.Errorf("reload advanced beyond the first table, stage = %q, applied = %v", run.stage, run.applied)
			}
		})
	}
}
