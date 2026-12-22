// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestExitContStoppedRefusalLeavesReturnUnjudged(t *testing.T) {
	final, back := make(chan error, 1), make(chan error, 1)
	firstLeave, finalLeave := make(chan bool, 1), make(chan bool, 1)
	var leaves atomic.Int32
	var c *contCase
	c = contPending(t, final, nil, back, func(owed <-chan error) bool {
		// A failed setup can start shutdown before contPending returns.
		if c == nil {
			return true
		}
		switch leaves.Add(1) {
		case 1:
			firstLeave <- owed == c.answer
		case 2:
			finalLeave <- owed == final
		default:
			return true
		}
		return false
	})
	defer func() {
		if t.Failed() {
			close(c.answer)
			close(final)
			close(back)
		}
	}()

	node := c.c
	node.reloadMu.Lock()
	run, stop, done := c.first.run, c.first.stop, c.first.done
	served := node.requested.table.WithExitChange(node.exitChange + 1)
	pending := node.lateReload.Load()
	since := pending.Since
	node.reloadMu.Unlock()

	joined := make(chan bool, 1)
	go func() {
		node.BeginStop()
		select {
		case <-done:
			status := node.lateReload.Load()
			joined <- status != nil && status.State == control.ReloadRefused && c.releases.Load() == 1
		default:
			joined <- false
		}
	}()

	awaited(t, "shutdown to stop the first proposal", stop)
	if !awaited(t, "withdrawal of the first proposal", firstLeave) {
		t.Fatal("shutdown tried to withdraw another offer before the first answer")
	}
	var stopped bool
	within(t, "the first proposal after endPending", func() {
		node.reloadMu.Lock()
		stopped = node.pending == c.first && c.first.stopped
		node.reloadMu.Unlock()
	})
	if !stopped || c.calls.Load() != 0 || c.releases.Load() != 0 {
		t.Fatal("shutdown did not leave the first proposal pending with its reservation")
	}

	c.answer <- nil
	awaited(t, "the final offer", c.called)
	if !awaited(t, "withdrawal of the final proposal", finalLeave) {
		t.Fatal("shutdown tried to withdraw the wrong final offer")
	}
	var successor, sameStop, reserved bool
	within(t, "the pending final proposal", func() {
		node.reloadMu.Lock()
		defer node.reloadMu.Unlock()
		p := node.pending
		successor = p != nil && p != c.first && p.run == run && p.final && p.answer == final && p.refusal == nil
		sameStop = p != nil && p.stopped && p.stop == stop && p.done == done
		reserved = run.behindStop && run.table.final == nil && run.release != nil && run.back == nil
	})
	if !successor || !sameStop || !reserved {
		t.Fatalf("final proposal has the same run %t, stop and join %t, reservation behind stop %t", successor, sameStop, reserved)
	}
	select {
	case <-done:
		t.Fatal("the first worker ended before the final answer")
	case <-joined:
		t.Fatal("BeginStop returned before the final answer")
	default:
	}
	if node.lateReload.Load() != pending || pending.State != control.ReloadPending || pending.Since != since {
		t.Fatal("the final offer changed the pending status")
	}
	if c.releases.Load() != 0 || c.calls.Load() != 1 || c.reconciler.handed() != 1 {
		t.Fatalf("before the final answer got %d releases, %d final offers and %d table handoffs",
			c.releases.Load(), c.calls.Load(), c.reconciler.handed())
	}
	c.checkReloadCount(t, 1)
	c.unmoved(t)

	refusal := errors.New("the reconciler refused the final table")
	final <- refusal
	if !awaited(t, "BeginStop to join the first worker", joined) {
		t.Error("BeginStop returned before the original worker recorded the refusal and released the writer")
	}
	awaited(t, "the original worker to finish", done)
	var settled, owed bool
	within(t, "the outcome of the stopped reload", func() {
		node.reloadMu.Lock()
		settled = node.pending == nil && run.release == nil
		owed = run.back == back && node.tableApart
		node.reloadMu.Unlock()
	})
	if !settled || !owed || c.releases.Load() != 1 || c.calls.Load() != 1 || leaves.Load() != 2 {
		t.Fatalf("settled %t, return owed %t, releases %d, final offers %d, withdrawals %d",
			settled, owed, c.releases.Load(), c.calls.Load(), leaves.Load())
	}

	s := c.reconciler
	s.mu.Lock()
	returned := len(s.tables) == 2 && reflect.DeepEqual(s.tables[1], served) &&
		reflect.DeepEqual(s.overlays[1], c.old.Overlay) && reflect.DeepEqual(s.announced[1], c.old.Routes().Announced())
	s.mu.Unlock()
	if !returned {
		t.Error("the reconciler did not receive exactly one return of the served table, overlays and announcements")
	}
	c.unmoved(t)
	c.checkReloadCount(t, 2)
	c.refused(t, refusal.Error(), errBackUnjudged.Error())
	status := node.Status().Reload
	if status == nil || status.Path != c.path || status.Since != since {
		t.Fatalf("the refusal lost the original reload path or start time in %+v", status)
	}
	attrs := awaited(t, "the refusal event", c.following).Event.Attrs
	if attrs["path"] != c.path || attrs["stage"] != "retable" || attrs["err"] != status.Error ||
		attrs["state"] != "" || attrs["applied"] != "" {
		t.Errorf("the final refusal was recorded as %v", attrs)
	}
}
