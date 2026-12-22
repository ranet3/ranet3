// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestExitDirectPriorityDisable(t *testing.T) {
	answer := make(chan error, 1)
	h := directFinal(t, answer, nil, true)
	c, run := h.c, h.run
	if !c.subsystemRunning(control.SubsystemReconciler) {
		t.Fatal("the reconciler started disabled")
	}

	finished := make(chan error, 1)
	go func() { finished <- h.finish() }()
	awaited(t, "the final cap.table offer", h.offered)
	c.waitMu.Lock()
	registered := c.waitCut != nil
	c.waitMu.Unlock()
	wait := run.wait
	if !registered || wait == nil || wait.Err() != nil {
		t.Fatal("the final offer had no active pass wait")
	}

	ctx := context.Background()
	var disabled error
	within(t, "disable during the final pass wait", func() {
		_, disabled = c.SetSubsystem(ctx, control.SubsystemReconciler, false)
	})
	if disabled != nil || c.subsystemRunning(control.SubsystemReconciler) {
		t.Fatalf("disable returned %v, want the reconciler disabled", disabled)
	}
	err := awaited(t, "the reload interrupted by disable", finished)
	if !errors.Is(err, errReloadPending) || !errors.Is(err, errYielded) || !errors.Is(context.Cause(wait), errYielded) {
		t.Fatalf("reload returned %v with wait cause %v, want pending after yielding", err, context.Cause(wait))
	}

	held := pendingOf(c)
	if held == nil || held.run != run || !held.final || held.answer != answer || held.refusal != nil || held.done == nil {
		t.Fatal("the pending reload does not own the final answer")
	}
	before := c.Status().Reload
	if before == nil || before.State != control.ReloadPending || before.Path != run.path ||
		before.Since.IsZero() || !before.Since.Equal(run.asked) || !before.At.IsZero() || before.Error != "" {
		t.Fatalf("reload status after disable is %+v, want the original request pending", before)
	}
	attrs, pending := nextReload(t, c, h.following)
	if !pending || !maps.Equal(attrs, map[string]string{"path": run.path, "state": control.ReloadPending}) {
		t.Fatalf("reload event after disable is %v with pending %t", attrs, pending)
	}

	var enabled error
	within(t, "enable while the final answer is pending", func() {
		_, enabled = c.SetSubsystem(ctx, control.SubsystemReconciler, true)
	})
	want := "control: the reload of " + before.Path + " asked at " + stamp(before.Since) +
		" still waits for the reconciler's decision on its cap.table to be recorded" +
		", so this node cannot enable the reconciler until ranet3 status --long shows how that reload ended"
	if enabled == nil || enabled.Error() != want {
		t.Errorf("enable returned %v, want %q", enabled, want)
	}
	if c.subsystemRunning(control.SubsystemReconciler) || pendingOf(c) != held || c.config() != h.old {
		t.Fatal("enable changed the disabled reconciler, pending reload or served configuration")
	}
	if run.table.final != nil || run.release == nil {
		t.Error("the pending run must have spent its final offer and kept its reservation")
	}
	if calls, releases := h.calls.Load(), h.releases.Load(); calls != 1 || releases != 0 {
		t.Errorf("before the answer got %d offers and %d releases, want 1 and 0", calls, releases)
	}
	select {
	case <-held.done:
		t.Fatal("the worker ended before the final answer")
	default:
	}

	answer <- nil
	awaited(t, "the final reload worker to finish", held.done)
	attrs, pending = nextReload(t, c, h.following)
	applied := strings.Join(changedCapabilities(h.old, h.next), ",")
	if pending || attrs["path"] != run.path || attrs["state"] != "" || attrs["err"] != "" || attrs["applied"] != applied {
		t.Errorf("reload event after confirmation is %v with pending %t, want %q applied", attrs, pending, applied)
	}
	after := c.Status().Reload
	if after == nil || after.State != control.ReloadApplied || after.Path != run.path ||
		!after.Since.Equal(run.asked) || after.At.IsZero() || after.Error != "" {
		t.Errorf("reload status after confirmation is %+v, want the original request applied", after)
	}
	if c.config() != h.next || c.subsystemRunning(control.SubsystemReconciler) {
		t.Error("confirmation did not leave the new configuration served with the reconciler disabled")
	}
	if calls, releases, back := h.calls.Load(), h.releases.Load(), h.stand.handed(); calls != 1 || releases != 1 || back != 0 {
		t.Errorf("got %d final offers, %d releases and %d restorations, want 1, 1 and 0", calls, releases, back)
	}
	if run.release != nil || len(answer) != 0 {
		t.Error("the worker left the reservation or final answer outstanding")
	}
	reloads := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	if len(reloads) != 2 {
		t.Errorf("got %d reload events, want pending and applied", len(reloads))
	}
}
