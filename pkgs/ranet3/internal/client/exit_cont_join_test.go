// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestExitContJoinAfterBothWithdrawalsLose(t *testing.T) {
	for _, tt := range []struct {
		name  string
		reply error
	}{
		{"confirmed", nil},
		{"refused", errors.New("final table refused")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			final := make(chan error, 1)
			back := make(chan error, 1)
			var attempts atomic.Int32
			leaving := make(chan (<-chan error), 2)
			checked := make(chan struct{}, 2)
			lost := make(chan struct{}, 2)
			defer close(checked) // A failed check can leave a withdrawal waiting.
			c := contPending(t, final, nil, back, func(owed <-chan error) bool {
				if attempts.Add(1) <= 2 {
					leaving <- owed
					if _, ok := <-checked; !ok {
						return true
					}
					lost <- struct{}{}
				}
				return false
			})
			defer func() {
				// A failed observation must not strand shutdown waiting for a reply.
				if t.Failed() {
					close(c.answer)
					close(final)
					close(back)
				}
			}()

			node := c.c
			node.reloadMu.Lock()
			run, stop, done := c.first.run, c.first.stop, c.first.done
			since, oldChange := run.asked, node.requested.table.ExitChange()
			node.reloadMu.Unlock()

			type outcome struct {
				done     bool
				releases int32
				status   *control.ReloadStatus
				events   int
			}
			joined := make(chan outcome, 1)
			go func() {
				node.BeginStop()
				var end outcome
				select {
				case <-done:
					end.done = true
				default:
				}
				end.releases = c.releases.Load()
				end.status = node.lateReload.Load()
				end.events = len(node.events.Recorded(func(kind, _ string, _ []slog.Attr) bool {
					return kind == "daemon.reload"
				}, 0))
				joined <- end
			}()

			checkLeave := func(answer chan error, calls int32) {
				t.Helper()
				if got := awaited(t, "the withdrawal", leaving); got != answer {
					t.Fatalf("withdrawal after %d final offers used the wrong answer", calls)
				}
				var held *pendingReload
				within(t, "reloadMu while Leave is blocked", func() { held = pendingOf(node) })
				checked <- struct{}{}
				awaited(t, "the withdrawal to lose", lost)

				var problem string
				within(t, "the pending record after a failed withdrawal", func() {
					node.reloadMu.Lock()
					defer node.reloadMu.Unlock()
					p := node.pending
					switch {
					case p == nil || p != held || p.run != run || p.answer != answer || p.refusal != nil:
						problem = "the proposal no longer owns its answer"
					case !p.stopped || p.stop != stop || p.done != done:
						problem = "the proposal lost the original stop or join"
					case calls == 0 && (p != c.first || p.final || run.table.final == nil):
						problem = "the first proposal changed before confirmation"
					case calls == 1 && (p == c.first || !p.final || run.table.final != nil):
						problem = "the final offer did not replace the first proposal exactly once"
					case calls == 1 && (!run.behindStop || !run.judged || !run.retabled):
						problem = "the confirmed proposal did not resume behind shutdown"
					case run.release == nil || run.back != nil:
						problem = "the pending reload lost its reservation or began restoration"
					}
				})
				if problem != "" {
					t.Fatal(problem)
				}
				if got := node.lateReload.Load(); got == nil || got.Path != c.path || got.Since != since ||
					got.State != control.ReloadPending || !got.At.IsZero() || got.Error != "" {
					t.Fatalf("the pending status changed during withdrawal to %+v", got)
				}
				offers, releases, tables := c.calls.Load(), c.releases.Load(), c.reconciler.handed()
				if offers != calls || releases != 0 || tables != 1 {
					t.Fatalf("before the reply got %d final offers, %d releases and %d tables", offers, releases, tables)
				}
				c.unmoved(t)
				c.checkReloadCount(t, 1)
				select {
				case <-done:
					t.Fatal("the worker finished before the required reply")
				case <-joined:
					t.Fatal("BeginStop returned before the required reply")
				default:
				}
			}

			awaited(t, "BeginStop to stop the first proposal", stop)
			checkLeave(c.answer, 0)
			c.answer <- nil
			awaited(t, "the final offer", c.called)
			checkLeave(final, 1)
			final <- tt.reply

			end := awaited(t, "BeginStop to join the reload", joined)
			awaited(t, "the original worker to finish", done)
			if !end.done || end.releases != 1 || end.events != 2 {
				t.Fatalf("BeginStop returned with the reload at %+v", end)
			}
			if attempts.Load() != 2 || c.calls.Load() != 1 || c.releases.Load() != 1 {
				t.Fatalf("got %d withdrawals, %d final offers and %d releases", attempts.Load(), c.calls.Load(), c.releases.Load())
			}
			if len(c.answer) != 0 || len(final) != 0 {
				t.Fatal("shutdown left a required reply unread")
			}
			var settled, apart bool
			var restored <-chan error
			within(t, "the terminal reload state", func() {
				node.reloadMu.Lock()
				defer node.reloadMu.Unlock()
				settled = node.pending == nil && run.release == nil && run.behindStop
				apart, restored = node.tableApart, run.back
			})
			if !settled {
				t.Fatal("the reload did not settle and release its reservation with behindStop set")
			}

			attrs := awaited(t, "the end of the reload", c.following).Event.Attrs
			c.checkReloadCount(t, 2)
			status := end.status
			if status == nil || status.Path != c.path || status.Since != since || status.At.IsZero() ||
				attrs["path"] != c.path || attrs["state"] != "" || attrs["err"] != status.Error {
				t.Fatalf("shutdown saw status %+v for the reload recorded as %v", status, attrs)
			}
			if tt.reply == nil {
				if status.State != control.ReloadApplied || status.Error != "" || attrs["stage"] != "" ||
					!strings.Contains(attrs["applied"], "cap.table") {
					t.Fatalf("the confirmed reload ended as %+v with event %v", status, attrs)
				}
				if node.config() != run.cfg || run.cfg == c.old || c.reconciler.handed() != 1 || restored != nil || apart {
					t.Fatal("the confirmed reload failed to publish or handed the table back")
				}
				return
			}

			want := errors.Join(tt.reply, errBackUnjudged).Error()
			if status.State != control.ReloadRefused || status.Error != want || attrs["stage"] != "retable" || attrs["applied"] != "" {
				t.Fatalf("the refused reload ended as %+v with event %v, want %q", status, attrs, want)
			}
			c.unmoved(t)
			s := c.reconciler
			s.mu.Lock()
			returned := len(s.tables) == 2 && s.tables[1].ExitChange() == oldChange
			s.mu.Unlock()
			if !returned || restored != back || !apart {
				t.Fatal("the refusal did not leave exactly one return of the old table unjudged")
			}
		})
	}
}
