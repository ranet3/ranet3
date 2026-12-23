// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestExitContChainWaitsForBothTablesOnOneWorker(t *testing.T) {
	final := make(chan error, 1)
	c := contPending(t, final, nil, nil, nil)
	node := c.c
	checkCounts := func(wantCalls, wantReleases int32) {
		t.Helper()
		calls, releases, tables := c.calls.Load(), c.releases.Load(), c.reconciler.handed()
		if calls != wantCalls || releases != wantReleases || tables != 1 {
			t.Fatalf("got %d final offers, %d releases and %d table calls, want %d, %d and 1", calls, releases, tables, wantCalls, wantReleases)
		}
	}

	var first pendingReload
	within(t, "the first pending table", func() {
		node.reloadMu.Lock()
		defer node.reloadMu.Unlock()
		first = *c.first
	})
	if first.final || first.stopped || first.stop == nil || first.done == nil {
		t.Fatal("the initial record must be waiting for the first answer with stop and done channels")
	}
	row := node.lateReload.Load()
	if row == nil || row.State != control.ReloadPending || row.Since.IsZero() {
		t.Fatalf("got initial reload status %+v, want pending with a start time", row)
	}
	since := row.Since
	checkCounts(0, 0)

	c.answer <- nil
	awaited(t, "the final table offer", c.called)

	// The offer signals before the worker commits its next wait under reloadMu.
	var problem string
	within(t, "the worker to leave the final table pending", func() {
		node.reloadMu.Lock()
		defer node.reloadMu.Unlock()
		next, run := node.pending, first.run
		switch {
		case next == nil || next == c.first:
			problem = "the final table has no fresh pending record"
		case next.run != run || next.answer != final || !next.final || next.refusal != nil:
			problem = "the successor does not hold the final answer for the original run"
		case next.stop != first.stop || next.done != first.done || next.stopped:
			problem = "the successor lost the original worker's stop or join"
		case !run.retabled || !run.judged || run.table.final != nil:
			problem = "the run did not record the first confirmation and consume the final offer"
		case run.release == nil:
			problem = "the pending final table lost its writer reservation"
		case node.serving.Load() != run.oldView || len(run.applied) != 0:
			problem = "the reload changed the served state or recorded changes before the final answer"
		}
	})
	if problem != "" {
		t.Fatal(problem)
	}
	select {
	case <-first.done:
		t.Fatal("the worker finished before the final answer")
	case <-first.stop:
		t.Fatal("the worker was stopped between answers")
	default:
	}
	if node.lateReload.Load() != row {
		t.Fatal("the final offer replaced the pending status")
	}
	if status := node.Status().Reload; status == nil || status.State != control.ReloadPending || status.Path != c.path ||
		!status.Since.Equal(since) || !status.At.IsZero() || status.Error != "" {
		t.Fatalf("got reload status %+v before the final answer, want the original pending reload", status)
	}
	c.unmoved(t)
	c.checkReloadCount(t, 1)
	checkCounts(1, 0)

	final <- nil
	awaited(t, "the original worker to finish after the final answer", first.done)
	checkCounts(1, 1)
	c.checkReloadCount(t, 2)
	attrs, pending := nextReload(t, node, c.following)
	if pending || len(final) != 0 || first.run.release != nil {
		t.Fatal("the worker left a pending reload, an unread final answer or a writer reservation")
	}
	if attrs["path"] != c.path || attrs["state"] != "" || attrs["err"] != "" || attrs["stage"] != "" ||
		!strings.Contains(attrs["applied"], "cap.table") || attrs["applied"] != strings.Join(first.run.applied, ",") {
		t.Fatalf("got final reload event %v, want the applied changes including cap.table", attrs)
	}
	if status := node.Status().Reload; status == nil || status.State != control.ReloadApplied || status.Path != c.path ||
		!status.Since.Equal(since) || status.At.IsZero() || status.Error != "" {
		t.Fatalf("got final reload status %+v, want the original reload applied", status)
	}
	if got := node.config(); got == c.old || got != first.run.cfg {
		t.Error("the worker did not publish the proposed configuration")
	}
	if got := node.speaker.Stats().Originated; got != 1 {
		t.Errorf("the worker announced %d prefixes, want 1", got)
	}
}
