// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitRecoverOverlay(t *testing.T) {
	final := errors.New("final table refused")
	cause := errors.Join(final, kernel.ErrUnrestored)
	back := errors.New("served table refused")
	for _, test := range []struct {
		name    string
		answer  chan error
		refused bool
		apart   bool
	}{
		{name: "accepted", answer: answerOf(nil)},
		{name: "refused", answer: answerOf(back), refused: true, apart: true},
		{name: "no answer owed", apart: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, path, reconciler, filter := stepNode(t, &kernel.Table{}, overlayOf("198.51.100.0/24"))
			reconciler.mu.Lock()
			reconciler.answers = []chan error{test.answer}
			reconciler.mu.Unlock()
			if len(filter.took()) != 0 || filter.calls() != 0 || reconciler.handed() != 0 {
				t.Fatal("unexpected filter or table request before recovery")
			}

			c.reloadMu.Lock()
			table := c.requested.table
			if c.pending != nil || c.tableApart || table == nil || table.ExitChange() == 0 {
				c.reloadMu.Unlock()
				t.Fatal("recovery needs a stamped table in force and no pending reload")
			}
			accepted := *table
			view := c.serving.Load()
			old := view.cfg
			next := *old
			next.Overlay = overlayOf("198.51.100.0/24", "203.0.113.0/24")
			filter.mu.Lock()
			filter.border = *next.Border()
			filter.mu.Unlock()

			asked := time.Now().UTC()
			run := &reloadRun{
				path: path, asked: asked, oldView: view, cfg: &next,
				wait: context.Background(), retabled: true, judged: true,
			}
			if !test.apart {
				earlier := asked.Add(-time.Second)
				c.lateReload.Store(&control.ReloadStatus{
					Path: path, Since: earlier, State: control.ReloadRefused, At: earlier, Error: "earlier refusal",
				})
			}
			err := c.refuseFinal(run, cause)
			apart, row := c.tableApart, c.lateReload.Load()
			pending := c.pending != nil || run.back != nil
			unchanged := c.serving.Load().cfg == old && c.requested.table == table && reflect.DeepEqual(*table, accepted)
			c.reloadMu.Unlock()

			if run.stage != "retable" || !errors.Is(err, final) || !errors.Is(err, kernel.ErrUnrestored) {
				t.Fatal("lost the final table refusal or its stage")
			}
			if test.refused {
				if !errors.Is(err, back) || !strings.Contains(err.Error(), "the old policy could not be restored") {
					t.Fatal("missing failure to restore the served table")
				}
			} else if err != cause {
				t.Fatal("expected only the final table refusal")
			}
			if pending || len(test.answer) != 0 {
				t.Fatal("recovery left a pending reload or an unread answer")
			}
			if !unchanged {
				t.Fatal("recovery changed the served configuration or requested table")
			}

			want := *old.Border()
			if test.apart {
				want.Toward = [][]schema.Prefix{next.Overlay}
			}
			steps := []string{
				filterStep(next.Overlay, old.Overlay),
				tableStep(old.Overlay),
				filterStep(old.Overlay, want.Toward...),
			}
			if got := filter.took(); !slices.Equal(got, steps) {
				t.Fatalf("recovery steps %q, want %q", got, steps)
			}
			got := filter.Capability()
			if !slices.Equal(got.Overlay, old.Overlay) || !reflect.DeepEqual(got.Toward, want.Toward) {
				t.Fatal("filter kept the wrong overlays")
			}
			if !sameBorder(got, want) {
				t.Fatal("filter did not restore the served rules")
			}
			if apart != test.apart {
				t.Fatalf("tableApart = %t, want %t", apart, test.apart)
			}
			if test.apart {
				if row == nil || row.State != control.ReloadRefused || row.Path != path ||
					row.Since != asked || row.At.IsZero() || row.Error != err.Error() {
					t.Fatal("missing or incorrect refusal for this reload")
				}
			} else if row != nil {
				t.Fatal("confirmed restoration left a reload row")
			}

			reconciler.mu.Lock()
			defer reconciler.mu.Unlock()
			if len(reconciler.tables) != 1 || !reflect.DeepEqual(reconciler.tables[0], accepted) {
				t.Fatal("expected one offer of the accepted stamped table")
			}
			if !slices.Equal(reconciler.overlays[0], old.Overlay) ||
				!reflect.DeepEqual(reconciler.announced[0], old.Routes().Announced()) {
				t.Fatal("table offer did not carry the served overlay and announcements")
			}
		})
	}
}
