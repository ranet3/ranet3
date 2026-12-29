// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
)

type contCase struct {
	*heldReload
	first    *pendingReload
	called   chan struct{}
	calls    atomic.Int32
	releases atomic.Int32
}

// The test sends each answer. The offer closes called under reloadMu.
// After awaiting called, take reloadMu or use pendingOf to see the handoff.
func contPending(t *testing.T, answer chan error, atOffer error, back chan error, leave func(<-chan error) bool) *contCase {
	t.Helper()
	h := &contCase{called: make(chan struct{})}
	h.heldReload = pendingReloadOf(t, func(c *Client, stand *reconcilerStandIn, _ *config.Config) {
		r := c.reconcilerNow()
		r.Reserve = func() (func(), <-chan struct{}, error) {
			return func() { h.releases.Add(1) }, nil, nil
		}
		r.Leave = leave
		c.SetReconciler(r)

		stand.mu.Lock()
		stand.answers = append(stand.answers, back)
		stand.mu.Unlock()
	})
	answerAfterFailure(t, answer)

	var problem string
	c := h.c
	c.reloadMu.Lock()
	first := c.pending
	switch {
	case first == nil || first.answer != h.answer || first.refusal != nil || first.final || first.stopped:
		problem = "the reload is not waiting for the first table answer"
	case first.run == nil || first.run.release == nil || h.releases.Load() != 0:
		problem = "the pending reload lost its writer reservation"
	case first.run.oldView == nil || first.run.oldView.cfg != h.old || h.old.Cap.Table == nil:
		problem = "the pending reload lacks the served cap.table"
	case c.requested.table == nil || c.requested.table.ExitChange() == 0:
		problem = "the previous cap.table lacks an exit change"
	case first.run.table.final != nil:
		problem = "the reload already has a final offer"
	default:
		h.first = first
		first.run.table.final = func() (<-chan error, error) {
			if h.calls.Add(1) == 1 {
				close(h.called)
			}
			return answer, atOffer
		}
	}
	c.reloadMu.Unlock()
	if problem != "" {
		t.Fatal(problem)
	}
	return h
}
