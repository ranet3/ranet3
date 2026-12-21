// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"math"

	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// The writer calls issueExit under reloadMu before any possible handoff.
// Even a refused proposal can leave an application report, so its number
// must never be reused.
func (c *Client) issueExit() (uint64, error) {
	if c.requested.table == nil {
		return 0, errors.New("client: exit change requires cap.table")
	}
	if c.exitChange == 0 || c.requested.table.ExitChange() == 0 {
		return 0, errors.New("client: missing startup exit change")
	}
	if c.exitChange == math.MaxUint64 {
		return 0, errors.New("client: exit change numbers exhausted")
	}
	c.exitChange++
	return c.exitChange, nil
}

// The writer calls acceptExit under reloadMu with an immutable selection
// carrying a fresh nonzero stamp. A verb commits after handoff. A reload
// commits only after the final handoff and all required answers, when
// nothing can still refuse it. Intermediate tables, restoration and changes
// without a handoff leave the request intact.
func (c *Client) acceptExit(next exitSelection) {
	c.requested = next
	if c.replaced != nil {
		close(c.replaced)
		c.replaced = nil
	}
}

type exitRead struct {
	change   uint64
	report   kernel.ExitReport
	applied  bool
	verified bool
	replaced <-chan struct{}
	changed  <-chan struct{}
	finished <-chan struct{}
}

// readExit samples kernel evidence under reloadMu. Wait outside the lock
// and resample under it. Callers must check for stop or completion before
// relying on verification and decide publication separately.
func (c *Client) readExit() exitRead {
	table := c.requested.table
	if table == nil {
		return exitRead{}
	}
	change := table.ExitChange()
	if change == 0 {
		return exitRead{}
	}
	if c.replaced == nil {
		c.replaced = make(chan struct{})
	}
	read := exitRead{change: change, replaced: c.replaced}
	reports := c.reconcilerNow().Reports
	if reports == nil {
		return read
	}

	var lastApplied uint64
	read.report, lastApplied, read.changed, read.finished = reports()
	read.applied = lastApplied == change
	mode := table.Mode()
	read.verified = read.applied && read.report.Verified(change, mode != nil && mode.Refuses())
	return read
}
