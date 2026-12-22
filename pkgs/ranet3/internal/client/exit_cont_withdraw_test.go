// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestExitContWithdraw(t *testing.T) {
	const unjudged = "config: this node stopped before the reconciler had judged the reload's cap.table"
	refusal := errors.New("final table refused")
	for _, test := range []struct {
		name    string
		ready   bool
		reply   error
		wantErr string
		stage   string
	}{
		{name: "no answer", wantErr: unjudged},
		{name: "ready success", ready: true},
		{name: "ready refusal", ready: true, reply: refusal, wantErr: errors.Join(refusal, errBackUnjudged).Error(), stage: "retable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			answer := make(chan error, 1)
			var back chan error
			wantTables := 1
			if test.reply != nil {
				back = make(chan error, 1)
				wantTables = 2
			}
			var leaves atomic.Int32
			leaving := make(chan bool, 1)
			resume := make(chan struct{}, 1)
			defer close(resume)
			c := contPending(t, answer, nil, back, func(owed <-chan error) bool {
				if leaves.Add(1) == 1 {
					leaving <- owed == answer
					<-resume
				}
				return true
			})

			run, done := c.first.run, c.first.done
			initial := c.c.lateReload.Load()
			served := c.c.serving.Load()
			c.answer <- nil
			awaited(t, "the final table offer", c.called)
			var final *pendingReload
			var waiting bool
			within(t, "the final table to go pending", func() {
				c.c.reloadMu.Lock()
				defer c.c.reloadMu.Unlock()
				final = c.c.pending
				waiting = final != nil && final != c.first && final.final && final.run == run &&
					final.answer == answer && final.refusal == nil && final.stop == c.first.stop &&
					!final.stopped && final.done == done && run.table.final == nil && run.release != nil
			})
			if !waiting || leaves.Load() != 0 {
				t.Fatal("the final table did not take over the pending reload with its reservation")
			}

			stopped := make(chan struct{})
			var joined bool
			go func() {
				defer close(stopped)
				c.c.BeginStop()
				select {
				case <-done:
					joined = true
				default:
				}
			}()
			if !awaited(t, "withdrawal of the final table", leaving) {
				t.Fatal("Leave received another table's answer channel")
			}
			var held bool
			within(t, "the reload lock during Leave", func() {
				c.c.reloadMu.Lock()
				defer c.c.reloadMu.Unlock()
				held = c.c.pending == final && final.stopped && run.release != nil
			})
			if !held || c.releases.Load() != 0 || initial == nil || c.c.lateReload.Load() != initial {
				t.Fatal("the pending reload changed status or lost its reservation during withdrawal")
			}
			c.unmoved(t)
			c.checkReloadCount(t, 1)
			select {
			case <-done:
				t.Fatal("the worker finished during Leave")
			case <-stopped:
				t.Fatal("BeginStop returned during Leave")
			default:
			}

			if test.ready {
				answer <- test.reply
			}
			resume <- struct{}{}
			awaited(t, "BeginStop to return", stopped)
			awaited(t, "the pending reload worker to finish", done)
			if !joined {
				t.Error("BeginStop returned before the pending reload worker finished")
			}
			attrs, pending := nextReload(t, c.c, c.following)
			if pending {
				t.Fatal("the stopped reload left a pending table")
			}
			c.checkReloadCount(t, 2)
			if c.calls.Load() != 1 || leaves.Load() != 1 || c.releases.Load() != 1 || run.release != nil {
				t.Errorf("got %d final offers, %d withdrawals and %d releases, reservation held %t",
					c.calls.Load(), leaves.Load(), c.releases.Load(), run.release != nil)
			}

			wantState := control.ReloadRefused
			if test.wantErr == "" {
				wantState = control.ReloadApplied
				if !run.behindStop || c.c.config() != run.cfg || !strings.Contains(attrs["applied"], "cap.table") {
					t.Errorf("the confirmed table was not published during stop, event %v", attrs)
				}
			} else {
				c.unmoved(t)
				if attrs["applied"] != "" {
					t.Errorf("the refused reload recorded %q as applied", attrs["applied"])
				}
			}
			if !test.ready && c.c.serving.Load() != served {
				t.Error("withdrawal without an answer changed the serving state")
			}
			if back != nil && !c.c.tableApart {
				t.Error("the node treated the previous table as restored without an answer")
			}
			if got := c.reconciler.handed(); got != wantTables || run.back != back {
				t.Errorf("got %d tables, want %d, matching restoration answer %t", got, wantTables, run.back == back)
			}
			status := c.c.Status().Reload
			if status == nil || status.State != wantState || status.Path != c.path || !status.Since.Equal(initial.Since) ||
				status.At.IsZero() || status.Error != test.wantErr {
				t.Errorf("got reload status %+v, want %s with error %q", status, wantState, test.wantErr)
			}
			if attrs["path"] != c.path || attrs["state"] != "" || attrs["stage"] != test.stage || attrs["err"] != test.wantErr {
				t.Errorf("got reload event %v, want stage %q and error %q", attrs, test.stage, test.wantErr)
			}
		})
	}
}
