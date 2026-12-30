// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"math"
	"runtime"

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
// without a handoff leave the request intact, but for the stamp that
// restamp gives it.
func (c *Client) acceptExit(next exitSelection) {
	if c.requested.off() && next.off() && c.noted == c.requested.change() {
		// The table of a node without cap.exit moves no exit, so the tun follows nothing new by it.
		c.noted = next.change()
	}
	c.requested = next
	c.endDrain()
	c.reread()
}

// reread has whoever waits on what readExit returned read again. The caller
// holds reloadMu.
func (c *Client) reread() {
	if c.replaced != nil {
		close(c.replaced)
		c.replaced = nil
	}
}

// exitsByRule says that rules of its own lead the host's traffic to an exit. On
// macOS its routes do.
const exitsByRule = runtime.GOOS == "linux"

type exitRead struct {
	change   uint64
	report   kernel.ExitReport
	applied  bool
	verified bool
	// settles says that the report applied change, with nothing left of a
	// refused table and the kill switch in where the request needs it. emptied
	// says that the reconciler is stopped, and that a turn on change took out all
	// it had written. No outdated report says either.
	settles bool
	emptied bool
	// ruled says that the change is of a node without cap.exit and that no rule of
	// an exit is left, nor anything of a refused table, whatever became of the
	// routes. With the block a change to no exit waits for its routes as well.
	ruled    bool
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
	if read.report.Outdated {
		return read
	}
	switched := c.requested.switched()
	read.settles = read.report.Settles(change, switched)
	read.ruled = exitsByRule && c.requested.off() && read.report.Ruled(change) && read.report.Left == ""
	read.emptied = read.report.Stopped && read.report.Change == change && read.report.OtherError == ""
	read.verified = read.applied && read.report.Verified(change, switched)
	return read
}
