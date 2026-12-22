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
)

func TestExitRecoverStoppingBeforeQueue(t *testing.T) {
	c, path, reconciler, filter := stepNode(t, &kernel.Table{}, overlayOf("198.51.100.0/24"))
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	if c.pending != nil || c.tableApart || c.lateReload.Load() != nil || len(filter.took()) != 0 {
		t.Fatal("expected a settled reload with no filter steps")
	}
	requested := c.requested.table
	if requested == nil || requested.ExitChange() == 0 {
		t.Fatal("missing stamped table for the served configuration")
	}
	table, change, replaced := *requested, c.exitChange, c.replaced
	oldView := c.serving.Load()
	old := oldView.cfg
	next := *old
	next.Overlay = overlayOf("198.51.100.0/24", "203.0.113.0/24")
	filter.mu.Lock()
	filter.border = *next.Border()
	filter.mu.Unlock()
	reconciler.mu.Lock()
	reconciler.refusal = kernel.ErrStopping
	reconciler.mu.Unlock()

	asked := time.Now().UTC()
	run := &reloadRun{
		path:     path,
		asked:    asked,
		oldView:  oldView,
		cfg:      &next,
		result:   TrustResult{Applies: true, Held: oldView.held, Index: oldView.index},
		retabled: true,
		judged:   true,
		wait:     context.Background(),
	}
	run.table.final = func() (<-chan error, error) { return nil, kernel.ErrStopping }
	want := []string{
		filterStep(next.Overlay, old.Overlay),
		tableStep(old.Overlay),
		filterStep(old.Overlay, next.Overlay),
	}
	_, cause := run.table.final()
	err := c.refuseFinal(run, cause)
	if !errors.Is(err, kernel.ErrStopping) || strings.Count(err.Error(), kernel.ErrStopping.Error()) != 2 ||
		!strings.Contains(err.Error(), "the old policy could not be restored") {
		t.Fatal("expected both stopping errors and the failed policy restoration")
	}
	if got := filter.took(); !slices.Equal(got, want) {
		t.Fatalf("got steps %v, want %v", got, want)
	}
	if !sameBorder(filter.Capability(), old.Border().Across(next.Overlay)) {
		t.Fatal("filter did not hold both overlays under the served policy")
	}
	if !c.tableApart || c.pending != nil || run.back != nil {
		t.Fatal("expected divergent tables with no outstanding answer")
	}
	row := c.lateReload.Load()
	if row == nil || row.State != control.ReloadRefused || row.Path != path || row.Since != asked ||
		row.At.IsZero() || row.Error != err.Error() {
		t.Fatal("missing or incorrect refusal in reload status")
	}
	view := c.serving.Load()
	if view.cfg != old || view.held != oldView.held || view.index != oldView.index {
		t.Fatal("refusal changed the served configuration or trust")
	}
	if run.stage != "retable" || !run.result.Applies || run.result.Refused != nil {
		t.Fatal("expected a retable refusal with the admitted trust result intact")
	}
	if view.result.Applies || view.result.Failure != "apply failed: retable" ||
		view.result.Refused == nil || view.result.Refused.Reason != view.result.Failure {
		t.Fatal("served trust did not record the retable refusal")
	}
	if c.requested.table != requested || !reflect.DeepEqual(*requested, table) ||
		c.exitChange != change || c.replaced != replaced {
		t.Fatal("refusal changed the requested table, counter or replacement signal")
	}
	reconciler.mu.Lock()
	defer reconciler.mu.Unlock()
	if len(reconciler.tables) != 1 || !reflect.DeepEqual(reconciler.tables[0], table) ||
		!slices.Equal(reconciler.overlays[0], old.Overlay) || !slices.Equal(reconciler.announced[0], old.Routes().Announced()) {
		t.Fatal("expected one return offer of the stamped table with the served overlay and announcements")
	}
}
