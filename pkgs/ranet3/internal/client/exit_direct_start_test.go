// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

type directFinalCase struct {
	c               *Client
	run             *reloadRun
	stand           *reconcilerStandIn
	old, next       *config.Config
	offered         chan struct{}
	calls, releases atomic.Int32
	following       <-chan control.Delivery
}

func directFinal(t *testing.T, answer chan error, atOffer error, active bool) *directFinalCase {
	t.Helper()
	c, path, stand, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	if err := c.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	r := c.reconcilerNow()
	r.Enable = func(context.Context, bool) error { return nil }
	r.DropHold = func() {}
	c.SetReconciler(r)
	if active {
		endlessWait(c)
	} else {
		spentWait(c)
	}

	view := c.serving.Load()
	next := *view.cfg
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	selected, err := prepareExit(&next, nil, nil, 2)
	if err != nil {
		t.Fatal(err)
	}

	c.reloadMu.Lock()
	prior := c.requested.table
	if c.pending != nil || c.lateReload.Load() != nil || c.tableApart ||
		prior == nil || prior.ExitChange() != 1 || c.exitChange != 1 {
		c.reloadMu.Unlock()
		t.Fatal("expected a fresh client serving exit change 1")
	}
	budget := c.tunBudget
	change, err := c.issueExit()
	c.reloadMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if selected.table == nil || selected.table.ExitChange() != change {
		t.Fatalf("the proposed table lacks the issued exit change %d", change)
	}
	if budget <= 0 {
		t.Fatalf("the initial tun budget is %d, want a positive value", budget)
	}

	h := &directFinalCase{
		c:         c,
		stand:     stand,
		old:       view.cfg,
		next:      &next,
		offered:   make(chan struct{}),
		following: followClientReload(t, c, stand),
	}
	answerAfterFailure(t, answer)
	result := frozenTrust(view.result, view.held)
	result.Index, result.Applies = view.index, true
	// Simulate first acceptance so only restoration reaches the stand.
	h.run = &reloadRun{
		path:     path,
		oldView:  view,
		cfg:      h.next,
		result:   result,
		tun:      tunPlan{from: budget, to: budget, final: budget},
		retabled: true,
		judged:   true,
		table:    reloadTable{selected: selected, first: selected.table},
		release:  func() { h.releases.Add(1) },
	}
	h.run.table.final = func() (<-chan error, error) {
		if h.calls.Add(1) == 1 {
			close(h.offered)
		}
		return answer, atOffer
	}
	return h
}

func (h *directFinalCase) finish() (err error) {
	asked := time.Now()
	c, run := h.c, h.run
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	run.asked = asked.UTC()
	defer c.releaseReload(run)
	defer func() { run.emit(c.events, err) }()
	wait, done, late := c.passBudget(asked)
	if late != nil {
		return fmt.Errorf("config: the reload of %s was not started: %w", run.path, late)
	}
	defer done()
	run.wait = wait
	return c.finish(run)
}
