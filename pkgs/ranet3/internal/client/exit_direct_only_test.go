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

func TestExitDirectOnlyPending(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply error
	}{
		{"success", nil},
		{"refusal", errors.New("final table refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := make(chan error, 1)
			h := directFinal(t, answer, nil, false)
			c, run := h.c, h.run
			reloads := func() int {
				return len(c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0))
			}
			release := run.release
			if release == nil {
				t.Fatal("the reload has no reservation")
			}
			var atRelease *control.ReloadStatus
			var emitted int
			run.release = func() {
				atRelease, emitted = c.lateReload.Load(), reloads()
				release()
			}

			var err error
			within(t, "the reload to return pending", func() { err = h.finish() })
			want := "config: the reload is pending, since " + errPassWait.Error()
			if !errors.Is(err, errReloadPending) || !errors.Is(err, errPassWait) || err.Error() != want {
				t.Fatalf("reload returned %v, want %q with both causes", err, want)
			}
			awaited(t, "the final offer", h.offered)
			var held *pendingReload
			var stopped, canInterrupt bool
			within(t, "the pending reload to yield the client", func() {
				c.reloadMu.Lock()
				held = c.pending
				stopped = held != nil && held.stopped
				c.reloadMu.Unlock()
				c.waitMu.Lock()
				canInterrupt = c.waitCut != nil
				c.waitMu.Unlock()
			})
			if run.wait == nil || run.wait.Err() != context.Canceled || context.Cause(run.wait) != errPassWait || canInterrupt {
				t.Fatal("the expired pass wait lost its cause or remained active")
			}
			if held == nil || held.run != run || held.answer != answer || !held.final || held.refusal != nil {
				t.Fatal("the pending reload does not own the final answer")
			}
			stop, done := held.stop, held.done
			if stopped || stop == nil || done == nil || stop == done {
				t.Fatal("the final offer needs distinct stop and done channels on a running worker")
			}
			select {
			case <-stop:
				t.Fatal("the expired wait stopped the worker")
			case <-done:
				t.Fatal("the worker finished before the final answer")
			default:
			}
			if c.serving.Load() != run.oldView || c.config() != h.old || run.table.final != nil || run.release == nil {
				t.Fatal("expected the old view, a consumed final offer and a retained reservation")
			}
			if h.calls.Load() != 1 || h.stand.handed() != 0 || h.releases.Load() != 0 {
				t.Fatalf("before the answer got %d offers, %d restorations and %d releases",
					h.calls.Load(), h.stand.handed(), h.releases.Load())
			}

			path, since := run.path, run.asked
			check := func(state, detail string, attrs map[string]string, count int) {
				t.Helper()
				var status *control.ReloadStatus
				within(t, "reload status", func() { status = c.Status().Reload })
				if status == nil || path == "" || since.IsZero() || status.Path != path || status.Since != since ||
					status.State != state || status.Error != detail || status.At.IsZero() != (state == control.ReloadPending) {
					t.Fatalf("got reload status %+v, want %s with error %q for the original request", status, state, detail)
				}
				got := awaited(t, "the reload event", h.following).Event.Attrs
				if n := reloads(); n != count || !maps.Equal(got, attrs) {
					t.Fatalf("got %d reload events and attributes %v, want %d and %v", n, got, count, attrs)
				}
			}
			check(control.ReloadPending, "", map[string]string{"path": path, "state": control.ReloadPending}, 1)

			select {
			case answer <- tc.reply:
			default:
				t.Fatal("the final offer already has an answer")
			}
			awaited(t, "the final reload worker", done)
			var left bool
			within(t, "the worker to release the client", func() {
				c.reloadMu.Lock()
				left, stopped = c.pending != nil, held.stopped
				c.reloadMu.Unlock()
			})
			if left || stopped || held.stop != stop || held.done != done || run.back != nil || len(answer) != 0 {
				t.Fatal("the final worker changed owners, stopped or left an answer pending")
			}
			select {
			case <-stop:
				t.Fatal("the final answer closed stop")
			default:
			}
			if run.release != nil || h.releases.Load() != 1 || atRelease != c.lateReload.Load() || emitted != 2 {
				t.Fatalf("got %d releases, status %+v and %d events at release", h.releases.Load(), atRelease, emitted)
			}
			if calls := h.calls.Load(); calls != 1 {
				t.Fatalf("got %d final offers, want one", calls)
			}
			if tc.reply == nil {
				if c.config() != h.next || h.stand.handed() != 0 {
					t.Fatal("late acceptance did not publish the proposal without restoration")
				}
				attrs := map[string]string{"path": path}
				if changes := changedCapabilities(h.old, h.next); len(changes) != 0 {
					attrs["applied"] = strings.Join(changes, ",")
				}
				check(control.ReloadApplied, "", attrs, 2)
			} else {
				if c.config() != h.old || h.stand.handed() != 1 {
					t.Fatal("late refusal did not keep the old file and restore its table once")
				}
				detail := tc.reply.Error()
				check(control.ReloadRefused, detail, map[string]string{"path": path, "stage": "retable", "err": detail}, 2)
			}
		})
	}
}
