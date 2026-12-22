// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestExitContEndedFinalReplies(t *testing.T) {
	const unjudged = "config: this node stopped before the reconciler had judged the reload's cap.table"
	extra := errors.New("additional pass failure")
	stopping := errors.Join(extra, kernel.ErrStopping)
	left := errors.Join(extra, kernel.ErrTableLeft)
	for _, tc := range []struct {
		name  string
		reply error
		want  string
	}{
		{"stopping", kernel.ErrStopping, unjudged},
		{"left", kernel.ErrTableLeft, unjudged},
		{"joined_stopping", stopping, unjudged + "\n" + stopping.Error()},
		{"joined_left", left, unjudged + "\n" + left.Error()},
	} {
		for _, timing := range []string{"ready", "pending"} {
			t.Run(tc.name+"/"+timing, func(t *testing.T) {
				answer := make(chan error, 1)
				c := contPending(t, answer, nil, nil, nil)
				client := c.c
				served := client.serving.Load()
				ready := timing == "ready"
				if ready {
					answer <- tc.reply
				}
				c.answer <- nil
				awaited(t, "the final table offer", c.called)

				var settled, waiting bool
				within(t, "the decision after the final offer", func() {
					client.reloadMu.Lock()
					defer client.reloadMu.Unlock()
					h := client.pending
					settled = h == nil
					waiting = h != nil && h != c.first && h.final && h.answer == answer && h.refusal == nil &&
						h.run == c.first.run && h.stop == c.first.stop && !h.stopped && h.done == c.first.done &&
						h.run.release != nil && h.run.table.final == nil
				})
				if ready {
					if !settled {
						t.Fatal("the ready final reply left the reload pending")
					}
				} else {
					if !waiting {
						t.Fatal("the pending worker did not keep the final answer and reservation")
					}
					select {
					case <-c.first.done:
						t.Fatal("the worker ended before the final reply")
					default:
					}
					if n := c.releases.Load(); n != 0 {
						t.Errorf("the reservation was released %d times before the final reply", n)
					}
					if client.serving.Load() != served {
						t.Error("the serving state changed before the final reply")
					}
					c.checkReloadCount(t, 1)
					answer <- tc.reply
				}

				awaited(t, "the final reply to end the pending worker", c.first.done)
				attrs, pending := nextReload(t, client, c.following)
				if pending || len(attrs) != 2 || attrs["path"] != c.path || attrs["err"] != tc.want {
					t.Fatalf("the reload recorded %v with pending %t, want only the path and %q", attrs, pending, tc.want)
				}
				c.checkReloadCount(t, 2)
				status := client.Status().Reload
				if status == nil || status.Path != c.path || !status.Since.Equal(c.first.run.asked) ||
					status.State != control.ReloadRefused || status.At.IsZero() || status.Error != tc.want {
					t.Errorf("the reload status is %+v, want refusal with %q", status, tc.want)
				}
				if n := c.reconciler.handed(); n != 1 {
					t.Errorf("the reconciler took %d tables, want only the first", n)
				}
				if n := c.calls.Load(); n != 1 || c.first.run.table.final != nil || len(answer) != 0 {
					t.Errorf("the final offer ran %d times, want one consumed offer and reply", n)
				}
				if n := c.releases.Load(); n != 1 || c.first.run.release != nil {
					t.Errorf("the reservation was released %d times, want one release and no remaining claim", n)
				}
				if client.serving.Load() != served {
					t.Error("the unjudged reload replaced the serving state")
				}
				c.unmoved(t)
			})
		}
	}
}
