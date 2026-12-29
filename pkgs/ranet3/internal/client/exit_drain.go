// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"log/slog"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/srv6"
)

// tunDrain is the wait for what the host sent into the tun for the exit before.
type tunDrain struct {
	over  <-chan struct{}
	fault func() error
	// late is when to say next what holds the drain up, and said what was logged of it last
	late time.Time
	said string
}

func (d *tunDrain) cause() string {
	if err := d.fault(); err != nil {
		return fmt.Sprintf("the daemon cannot tell what the tun still holds of what the host sent it before the change, a clean stop and a start on a new tun end this: %v", err)
	}
	return "the tun is not through yet with what the host sent it before the change"
}

// leavesToMesh reports a tun that sends a default by the mesh's own choice.
func leavesToMesh(steering *srv6.SteerTable) bool {
	return steering.Default() == nil && !steering.RefusesDefault()
}

// unasked reports a request that has the tun send a default by an exit nobody
// asked for.
func (s exitSelection) unasked() bool { return s.direct() && leavesToMesh(s.steering) }

// drains reports that the tun can hold what the kernel sent it for an exit,
// which would leave by an exit nobody asked for once the tun follows the
// request. A request that names an exit, auto or a refusal takes that with the
// rest. The caller holds reloadMu.
func (c *Client) drains() bool {
	return c.led && c.requested.unasked() && !leavesToMesh(c.Mesh.Steering())
}

// awaitDrain reports that the tun cannot follow the request yet, since a drain
// is under way that the first call began. The caller holds reloadMu and calls it
// behind a report that lets the tun follow the request (publishExit), so the
// kernel sends the tun no more of what it is drained of.
func (c *Client) awaitDrain(change uint64) bool {
	if !c.drains() {
		c.endDrain()
		return false
	}
	begins := c.drain == nil
	if begins {
		ask := c.drainTUN
		if ask == nil {
			ask = c.Mesh.Drain
		}
		over, fault := ask()
		c.drain = &tunDrain{over: over, fault: fault, late: time.Now().Add(drainPatience)}
	}
	select {
	case <-c.drain.over:
		c.drain = nil
		return false
	default:
	}
	now := time.Now()
	late := !now.Before(c.drain.late)
	if late || begins && c.exitWaits.Load() != nil {
		c.exitWaits.Store(&exitWaiting{change: change, cause: c.drain.cause(), drain: true})
	}
	if begins {
		// followExit can be asleep on what it read before.
		c.reread()
	}
	if late {
		c.drain.late = now.Add(drainPatience)
		if cause := c.drain.cause(); cause != c.drain.said {
			c.drain.said = cause
			slog.Warn("the tun does not follow the exit asked for yet", "waiting", cause)
		}
	}
	return true
}

// endDrain gives up the drain under way, if any. The caller holds reloadMu.
func (c *Client) endDrain() {
	if c.drain != nil {
		c.drain = nil
		c.Mesh.EndDrain()
	}
}

// signals has over close with the drain, and late fire once the log and the
// status have to tell of it. The caller holds reloadMu.
func (d *tunDrain) signals() (over <-chan struct{}, late <-chan time.Time) {
	if d == nil {
		return nil, nil
	}
	return d.over, time.After(time.Until(d.late))
}

// ledBefore reports that the kernel can have sent the host's default into the tun
// by what an earlier process left: into a tun that was there, or by a rule of an
// exit, which leads into a new one once that has routes. What a clean stop leaves
// refuses alone. It takes rules it cannot read for such.
func (c *Client) ledBefore(cfg *config.Config) bool {
	if c.Mesh.Created || cfg.Cap.Table == nil {
		return false
	}
	if c.Mesh.Attached {
		return true
	}
	rules, err := c.ruleDump()
	own := cfg.Cap.Table.Normalized().Proto
	return err != nil || slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == own && rule.CatchesDefault()
	})
}
