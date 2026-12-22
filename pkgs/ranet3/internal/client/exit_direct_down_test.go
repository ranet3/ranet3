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

func TestExitDirectDownInterruptsFinalWait(t *testing.T) {
	answer := make(chan error, 1)
	h := directFinal(t, answer, nil, true)
	c, run := h.c, h.run
	finished := make(chan error, 1)
	go func() { finished <- h.finish() }()
	awaited(t, "the final table offer", h.offered)
	if run.wait == nil || run.wait.Err() != nil {
		t.Fatal("the final offer had no active wait for down to interrupt")
	}

	ctx := context.Background()
	var downErr error
	within(t, "down during the final table wait", func() { _, downErr = c.Down(ctx) })
	if downErr != nil {
		t.Fatalf("down during the final table wait failed with %v", downErr)
	}
	err := awaited(t, "the reload interrupted by down", finished)
	if cause := context.Cause(run.wait); cause != errYielded {
		t.Fatalf("down ended the wait with %v, want %v", cause, errYielded)
	}
	want := "config: " + errReloadPending.Error() + ", since " + errYielded.Error()
	if !errors.Is(err, errReloadPending) || !errors.Is(err, errYielded) || err.Error() != want {
		t.Fatalf("the interrupted reload returned %v, want %q with both causes", err, want)
	}

	held := pendingOf(c)
	if held == nil || held.run != run || !held.final || held.answer != answer || held.refusal != nil || held.done == nil {
		t.Fatal("down did not leave the final answer pending on the original reload")
	}
	down := c.Status().Down
	if down == nil || down.Since.IsZero() {
		t.Fatal("down did not record when the node went down")
	}
	path, asked, since := run.path, run.asked, down.Since
	reloadStatus := func() *control.ReloadStatus {
		t.Helper()
		status := c.Status()
		if status.Down == nil || !status.Down.Since.Equal(since) {
			t.Fatal("the node did not stay down")
		}
		r := status.Reload
		if r == nil || r.Path != path || r.Since.IsZero() || !r.Since.Equal(asked) {
			t.Fatalf("status lost the original reload request, got %+v", r)
		}
		return r
	}
	checkPending := func() {
		t.Helper()
		c.reloadMu.Lock()
		kept := c.pending == held && held.stop != nil && !held.stopped && run.release != nil && run.table.final == nil
		c.reloadMu.Unlock()
		if !kept {
			t.Fatal("the pending reload lost ownership of the final offer")
		}
		select {
		case <-held.done:
			t.Fatal("the worker finished before the final answer")
		default:
		}
		if r := reloadStatus(); r.State != control.ReloadPending || r.Error != "" || !r.At.IsZero() {
			t.Fatalf("want a pending reload while down, got %+v", r)
		}
		if c.config() != h.old {
			t.Fatal("the reload replaced the served configuration before the final answer")
		}
		calls, backs, releases := h.calls.Load(), h.stand.handed(), h.releases.Load()
		if calls != 1 || backs != 0 || releases != 0 {
			t.Fatalf("got %d final offers, %d restorations and %d releases before the final answer", calls, backs, releases)
		}
	}
	checkPending()
	attrs, pending := nextReload(t, c, h.following)
	if !pending || !maps.Equal(attrs, map[string]string{"path": path, "state": control.ReloadPending}) {
		t.Fatalf("unexpected reload event after down, got %v with pending %t", attrs, pending)
	}

	var upErr error
	within(t, "up before the final answer", func() { _, upErr = c.Up(ctx) })
	prefix := "control: the reload of " + path + " asked at " + stamp(asked) +
		" still waits for the reconciler's decision on its cap.table to be recorded, so this node cannot "
	const suffix = " until ranet3 status --long shows how that reload ended"
	if upErr == nil || len(upErr.Error()) <= len(prefix)+len(suffix) ||
		!strings.HasPrefix(upErr.Error(), prefix) || !strings.HasSuffix(upErr.Error(), suffix) {
		t.Errorf("up while the final answer was pending returned %v, want the pending reload refusal", upErr)
	}
	checkPending()

	refusal := errors.New("the reconciler refused the final table")
	answerReload(t, c, answer, refusal)
	attrs, pending = nextReload(t, c, h.following)
	if pending || !maps.Equal(attrs, map[string]string{"path": path, "stage": "retable", "err": refusal.Error()}) {
		t.Errorf("unexpected final refusal event, got %v with pending %t", attrs, pending)
	}
	if r := reloadStatus(); r.State != control.ReloadRefused || r.Error != refusal.Error() || r.At.IsZero() {
		t.Errorf("the final refusal left reload status %+v", r)
	}
	if c.config() != h.old {
		t.Error("the refused reload replaced the served configuration")
	}
	calls, backs, releases := h.calls.Load(), h.stand.handed(), h.releases.Load()
	if calls != 1 || backs != 1 || releases != 1 || run.release != nil {
		t.Errorf("got %d final offers, %d restorations and %d releases, want one of each and the release cleared", calls, backs, releases)
	}
	reloads := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	if len(reloads) != 2 {
		t.Errorf("got %d reload events, want only pending and refused", len(reloads))
	}
}
