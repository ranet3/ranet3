// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitRecoverFilter(t *testing.T) {
	before := overlayOf("198.51.100.0/24")
	after := overlayOf("198.51.100.0/24", "203.0.113.0/24")
	ahead, table := filterStep(after, before), tableStep(before)
	served, both := filterStep(before), filterStep(before, after)
	final := errors.New("final table refused")
	back := errors.New("previous table refused")
	refusal := errors.New("filter request refused")
	for name, test := range map[string]struct {
		failAt int
		unread bool
		reply  error
		steps  []string
		held   string
	}{
		"refused ahead":        {failAt: 1, held: filterStep(after)},
		"unread ahead":         {failAt: 1, unread: true, steps: []string{ahead}, held: ahead},
		"refused behind":       {failAt: 2, steps: []string{ahead, table}, held: ahead},
		"unread behind":        {failAt: 2, unread: true, steps: []string{ahead, table, served}, held: served},
		"refused holding both": {failAt: 2, reply: back, steps: []string{ahead, table}, held: ahead},
		"unread holding both":  {failAt: 2, reply: back, unread: true, steps: []string{ahead, table, both}, held: both},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
			if c.ctx.Err() != nil || filter.calls() != 0 || len(filter.took()) != 0 || reconciler.handed() != 0 {
				t.Fatal("expected a running node with no requests")
			}
			answer := answerOf(test.reply)
			reconciler.mu.Lock()
			reconciler.answers = []chan error{answer}
			reconciler.mu.Unlock()

			refuse := func() {
				filter.mu.Lock()
				filter.refusal = refusal
				filter.mu.Unlock()
			}
			var wantStop error
			switch {
			case test.unread:
				filter.unreadFrom(test.failAt)
				wantStop = context.Canceled
			case test.failAt == 1:
				refuse()
			default:
				r := c.reconcilerNow()
				set := r.Table
				r.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
					reply, err := set(table, overlay, announced)
					refuse()
					return reply, err
				}
				c.SetReconciler(r)
			}

			c.reloadMu.Lock()
			if c.pending != nil || c.tableApart || c.lateReload.Load() != nil ||
				c.requested.table == nil || c.requested.table.ExitChange() == 0 {
				c.reloadMu.Unlock()
				t.Fatal("expected a stamped table and no outstanding reload")
			}
			requested := *c.requested.table
			oldView := c.serving.Load()
			next := *oldView.cfg
			next.Overlay = after
			filter.mu.Lock()
			filter.border = *next.Border()
			filter.mu.Unlock()
			run := &reloadRun{
				path:     path,
				asked:    time.Now().UTC(),
				oldView:  oldView,
				cfg:      &next,
				result:   TrustResult{Held: oldView.held, Index: oldView.index, Applies: true},
				wait:     context.Background(),
				retabled: true,
				judged:   true,
			}
			err := c.refuseFinal(run, final)
			apart, pending := c.tableApart, c.pending != nil || run.back != nil
			row := c.lateReload.Load()
			view := c.serving.Load()
			c.reloadMu.Unlock()

			if pending || !apart {
				t.Fatalf("pending = %t, table apart = %t, want false and true", pending, apart)
			}
			if run.stage != "retable" || view.cfg != oldView.cfg || view.result.Refused == nil ||
				view.result.Refused.Reason != "apply failed: retable" || !run.result.Applies {
				t.Fatal("expected a retable refusal with the served file and admitted result unchanged")
			}
			if !errors.Is(err, final) || !strings.Contains(err.Error(), "the old policy could not be restored") ||
				errors.Is(err, back) != (test.reply != nil) {
				t.Fatal("the refusal lost the final table or restoration failure")
			}
			if errors.Is(err, errUnread) != test.unread || errors.Is(err, refusal) == test.unread {
				t.Fatal("the filter failure did not distinguish refusal from missing readback")
			}
			if row == nil || row.State != control.ReloadRefused || row.Path != path || !row.Since.Equal(run.asked) ||
				row.At.IsZero() || row.Error != err.Error() {
				t.Fatal("the reload did not retain the complete refusal")
			}
			if got := c.ctx.Err(); got != wantStop {
				t.Fatalf("client context error = %v, want %v", got, wantStop)
			}
			if got := filter.calls(); got != test.failAt {
				t.Fatalf("filter got %d requests, want %d", got, test.failAt)
			}
			if got := filter.took(); !slices.Equal(got, test.steps) {
				t.Fatalf("steps %v, want %v", got, test.steps)
			}
			border := filter.Capability()
			if got := filterStep(border.Overlay, border.Toward...); got != test.held {
				t.Fatalf("filter kept %s, want %s", got, test.held)
			}
			want := test.failAt - 1
			if got := reconciler.handed(); got != want {
				t.Fatalf("reconciler got %d tables, want %d", got, want)
			}
			if want == 1 {
				reconciler.mu.Lock()
				returned := reconciler.tables[0]
				reconciler.mu.Unlock()
				if len(answer) != 0 || !reflect.DeepEqual(returned, requested) {
					t.Fatal("the return must hand back the stamped table and take its answer")
				}
			}
		})
	}
}
