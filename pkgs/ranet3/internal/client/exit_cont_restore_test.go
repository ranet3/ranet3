// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestExitContRestoreAfterFinalRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		back error
	}{
		{"restored", nil},
		{"failed", errors.New("previous table refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, back := make(chan error, 1), make(chan error, 1)
			c := contPending(t, answer, nil, back, nil)
			node := c.c
			node.reloadMu.Lock()
			run, stop, done := c.first.run, c.first.stop, c.first.done
			since := run.asked
			stamp := node.requested.table.ExitChange()
			initial := node.lateReload.Load()
			node.reloadMu.Unlock()

			if stop == nil || done == nil || initial == nil || !initial.Since.Equal(since) {
				t.Fatal("the first pending reload lacks its worker channels or original start time")
			}

			check := func(state, reason string, events int, releases int32) {
				t.Helper()
				c.unmoved(t)
				c.checkReloadCount(t, events)
				if n := c.calls.Load(); n != 1 {
					t.Fatalf("the final table was offered %d times, want once", n)
				}
				if n := c.releases.Load(); n != releases {
					t.Fatalf("got %d releases while %s, want %d", n, state, releases)
				}
				status := node.Status().Reload
				if status == nil || status.Path != c.path || !status.Since.Equal(since) ||
					status.State != state || status.Error != reason {
					t.Fatalf("got reload status %+v, want %s since %s with error %q", status, state, since, reason)
				}
				if ended := !status.At.IsZero(); ended != (state == control.ReloadRefused) {
					t.Fatalf("the reload was %s with end time %s", state, status.At)
				}
			}
			checkEvent := func(stage, reason string, wantPending bool) {
				t.Helper()
				attrs, pending := nextReload(t, node, c.following)
				if pending != wantPending || attrs["path"] != c.path || attrs["stage"] != stage ||
					attrs["err"] != reason || attrs["state"] != "" || attrs["applied"] != "" {
					t.Fatalf("got reload event %v with pending %t, want %s with error %q and pending %t",
						attrs, pending, stage, reason, wantPending)
				}
			}

			c.answer <- nil
			awaited(t, "the final table offer", c.called)
			var final *pendingReload
			var continued, reserved bool
			within(t, "the final table handoff", func() {
				node.reloadMu.Lock()
				defer node.reloadMu.Unlock()
				final = node.pending
				continued = final != nil && final != c.first && final.run == run && final.final &&
					final.answer == answer && final.refusal == nil && final.stop == stop && final.done == done && !final.stopped
				reserved = run.release != nil && run.table.final == nil
			})
			if !continued {
				t.Fatal("the final answer did not pass to a fresh record on the first worker")
			}
			if !reserved {
				t.Fatal("the final handoff lost the reservation or left the offer callable")
			}
			if node.lateReload.Load() != initial {
				t.Fatal("the final handoff replaced the pending status")
			}
			select {
			case <-done:
				t.Fatal("the first worker ended before the final answer")
			default:
			}
			if n := c.reconciler.handed(); n != 1 {
				t.Fatalf("the reconciler took %d tables before refusal, want only the first", n)
			}
			check(control.ReloadPending, "", 1, 0)

			refusal := errors.New("final table refused")
			answer <- refusal
			awaited(t, "the first worker to finish after the final refusal", done)
			var restoreDone <-chan struct{}
			var restoring, retained bool
			within(t, "the return of the previous table", func() {
				node.reloadMu.Lock()
				defer node.reloadMu.Unlock()
				p := node.pending
				if p == nil {
					return
				}
				restoreDone = p.done
				restoring = p != final && p != c.first && p.run == run && !p.final && p.answer == back &&
					p.done != nil && p.done != done && p.stop != nil && p.stop != stop && !p.stopped
				retained = errors.Is(p.refusal, refusal) && run.release != nil && run.back == back
			})
			if !restoring {
				t.Fatal("the previous table did not pass to a distinct restoration worker on the same run")
			}
			if !retained {
				t.Fatal("restoration lost the original refusal, reservation or return channel")
			}
			select {
			case <-restoreDone:
				t.Fatal("the restoration worker ended before its answer")
			default:
			}
			r := c.reconciler
			r.mu.Lock()
			returned := len(r.tables) == 2 && r.tables[1].ExitChange() == stamp
			r.mu.Unlock()
			if !returned {
				t.Fatal("the reconciler did not take the previous table exactly once with its original stamp")
			}
			check(control.ReloadRestoring, refusal.Error(), 2, 0)
			const waiting = "config: the daemon has not recorded a result for restoring the previous cap.table"
			checkEvent("retable", refusal.Error()+"\n"+waiting, true)

			back <- tc.back
			awaited(t, "the restoration worker to finish", restoreDone)
			want := refusal.Error()
			if tc.back != nil {
				want += "\nconfig: the cap.table before the reload could not be put back: " + tc.back.Error()
			}
			check(control.ReloadRefused, want, 3, 1)
			checkEvent("retable back", want, false)
			if run.release != nil || r.handed() != 2 {
				t.Fatal("the completed restoration kept the reservation or handed another table")
			}
		})
	}
}
