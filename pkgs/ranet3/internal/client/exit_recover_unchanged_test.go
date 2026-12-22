// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestExitRecoverUnchanged(t *testing.T) {
	refusal := errors.New("final table refused")
	for name, test := range map[string]struct {
		cause     error
		apart     bool
		answer    chan error
		wantApart bool
	}{
		"unrestored, no answer owed": {cause: kernel.ErrUnrestored, wantApart: true},
		"joined, no answer owed":     {cause: errors.Join(refusal, kernel.ErrUnrestored), wantApart: true},
		"unrestored, accepted":       {cause: kernel.ErrUnrestored, answer: answerOf(nil)},
		"apart, no answer owed":      {cause: refusal, apart: true, wantApart: true},
		"ordinary, no answer owed":   {cause: refusal},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, filter := stepNode(t, &kernel.Table{}, overlayOf("198.51.100.0/24"))
			view := c.serving.Load()
			old := view.cfg
			next := *old
			filter.mu.Lock()
			filter.border = *next.Border()
			filter.mu.Unlock()
			if len(filter.took()) != 0 {
				t.Fatal("unexpected steps before the final refusal")
			}
			reconciler.mu.Lock()
			reconciler.answers = []chan error{test.answer}
			reconciler.mu.Unlock()

			asked := time.Now().UTC()
			run := &reloadRun{
				path:     path,
				asked:    asked,
				oldView:  view,
				cfg:      &next,
				result:   TrustResult{Held: view.held, Index: view.index, Applies: true},
				retabled: true,
				judged:   true,
				wait:     context.Background(),
			}
			var previous kernel.Table
			func() {
				c.reloadMu.Lock()
				defer c.reloadMu.Unlock()
				if c.pending != nil || c.lateReload.Load() != nil {
					t.Fatal("unexpected reload before the final refusal")
				}
				if c.requested.table == nil || c.requested.table.ExitChange() == 0 {
					t.Fatal("missing stamped table before the final refusal")
				}
				previous = *c.requested.table
				c.tableApart = test.apart
				err := c.refuseFinal(run, test.cause)
				if !errors.Is(err, test.cause) || err.Error() != test.cause.Error() {
					t.Fatalf("final refusal returned %v, want %v alone", err, test.cause)
				}
				if run.back != nil || c.pending != nil || len(test.answer) != 0 {
					t.Fatal("the handback left an outstanding answer or pending reload")
				}
				if c.tableApart != test.wantApart {
					t.Fatalf("tableApart is %t, want %t", c.tableApart, test.wantApart)
				}
				if !reflect.DeepEqual(c.requested.table, &previous) {
					t.Fatal("the final refusal changed the requested table")
				}
				status := c.lateReload.Load()
				if test.wantApart {
					if status == nil || status.State != control.ReloadRefused || status.Path != path ||
						status.Since != asked || status.At.IsZero() || status.Error != test.cause.Error() {
						t.Fatal("status did not retain the final refusal with its original path and request time")
					}
				} else if status != nil {
					t.Fatal("status kept a refusal with the table restored")
				}
			}()

			served := c.serving.Load()
			if served.cfg != old || served.held != view.held || served.index != view.index {
				t.Fatal("the final refusal replaced the served configuration or trust")
			}
			if run.stage != "retable" || served.result.Refused == nil || served.result.Refused.Reason != "apply failed: retable" {
				t.Fatal("trust did not record the final table refusal")
			}
			if !run.result.Applies || run.result.Refused != nil {
				t.Fatal("the final refusal changed the admitted trust result")
			}
			if steps := filter.took(); !slices.Equal(steps, []string{tableStep(old.Overlay)}) {
				t.Fatalf("got steps %v, want only the previous table", steps)
			}
			if filter.calls() != 0 || !reflect.DeepEqual(filter.Capability(), *old.Border()) {
				t.Fatal("the handback rewrote or changed the filter")
			}
			reconciler.mu.Lock()
			defer reconciler.mu.Unlock()
			if !reflect.DeepEqual(reconciler.tables, []kernel.Table{previous}) {
				t.Fatal("the reconciler did not get exactly the previous stamped table")
			}
			if len(reconciler.overlays) != 1 || !slices.Equal(reconciler.overlays[0], old.Overlay) ||
				len(reconciler.announced) != 1 || !slices.Equal(reconciler.announced[0], old.Routes().Announced()) {
				t.Fatal("the previous table came without its served overlay and announcements")
			}
		})
	}
}
