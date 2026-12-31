// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/srv6"
)

// tunGrowth is the tun MTU the requested exit allows while the device still
// runs a smaller one.
type tunGrowth struct {
	mtu     int
	refusal string // the device's last refusal, empty before the first try
}

func waitingGrowth(plan tunPlan) *tunGrowth {
	if plan.to == plan.final {
		return nil
	}
	return &tunGrowth{mtu: plan.final}
}

// exitWaiting is why the tun does not follow the exit of change yet.
type exitWaiting struct {
	change uint64
	cause  string
	// drain says that the kernel has the change in and the tun is still drained
	drain bool
}

// switchUnstood opens each cause that is the kill switch, and tableLost each
// that is a refused reload (Client.noteLost).
const (
	switchUnstood = "the kill switch does not stand: "
	tableLost     = "the refused reload of "
)

// exitReported reports whether a reconciler has to say what it did with cfg's
// table before the tun can follow it. A stopped one has to as well, since it
// withdraws the table before in its own time. The caller holds reloadMu.
func (c *Client) exitReported(cfg *config.Config) bool {
	return cfg.Cap.Table != nil && c.reconcilerNow().Table != nil
}

// publishExit installs the steering c.requested still owes, then the tun MTU
// it allows. Only a report that settles that exact change lets a node with a
// reconciler publish, or one of a stop that took everything out behind it. A
// node without cap.exit needs no more of a pass than its rules, since a route
// that failed leads nothing to an exit without them. One with no exit chosen
// needs the routes too, so a change to that which failed keeps the tun closed.
// The caller holds reloadMu, and a reload still pending is its own.
func (c *Client) publishExit(read exitRead) {
	c.drainLeaving(read)
	if c.awaitsNone() && (read.emptied || !read.report.Outdated && read.report.InPlace(read.change, false)) {
		c.exitLeft = false
		defer c.noteExit()
	}
	if !c.steeringPending {
		c.settled = read.settles
		c.noteTableWaiting(read.change, unloggedCause(read))
		return
	}
	if c.stopBegun.Load() || c.ctx.Err() != nil {
		c.endDrain()
		return
	}
	cfg := c.config()
	if c.exitReported(cfg) && !read.settles && !read.emptied && !read.ruled {
		c.settled = false
		c.endDrain()
		if c.owesGrowth() {
			c.noteTableWaiting(read.change, unloggedCause(read))
		} else {
			c.noteExitWaiting(read)
		}
		return
	}
	if c.awaitDrain(read) {
		return
	}
	// A stop and a start have the tun take the same request again.
	waited := c.exitWaits.Swap(nil) != nil
	tell := c.noted != read.change || waited && !c.requested.off()
	c.noted, c.refollows = read.change, false

	defer c.noteExit()
	steering := c.requested.steering
	moved := !sameSteeringDefault(c.Mesh.Steering(), steering)
	if moved {
		// The committed MTU fits both tables, so a refused growth cannot keep the old exit.
		c.steer(steering)
	}
	c.settled, c.carries = read.settles, ""
	c.led = c.led && !c.requested.unasked()
	c.noteTableWaiting(read.change, unloggedCause(read))
	if growth := c.tunWaits.Load(); growth != nil {
		if err := c.growTUN(growth.mtu, steering); err != nil {
			if refusal := err.Error(); refusal != growth.refusal {
				c.tunWaits.Store(&tunGrowth{mtu: growth.mtu, refusal: refusal})
				slog.Warn("the tun keeps its smaller mtu, retrying at the next pass", "mtu", c.tunBudget, "waiting", growth.mtu, "err", err)
				c.notePublished(slog.Int("waiting", growth.mtu), slog.String("err", refusal))
			}
			return
		}
		c.tunBudget, moved, tell = growth.mtu, true, true
		c.tunWaits.Store(nil)
	}
	c.steeringPending = false
	if moved && tell {
		slog.Info(fmt.Sprintf("the tun follows the requested exit at mtu %d", c.tunBudget))
		c.notePublished()
	}
}

// awaitsNone reports that nothing asks for an exit and that the kernel can still
// hold something of one, which a report behind the one that settled the request
// can be the first to have found gone. The caller holds reloadMu.
func (c *Client) awaitsNone() bool { return c.exitLeft && c.requested.unasked() }

// owesGrowth reports that the tun follows the request and lacks its larger MTU
// alone. The caller holds reloadMu.
func (c *Client) owesGrowth() bool {
	return c.tunWaits.Load() != nil && !c.refollows && c.noted == c.requested.change() && sameSteeringDefault(c.Mesh.Steering(), c.requested.steering)
}

// awaitsTable reports a request of which a pass can leave cap.table alone
// undone: one without cap.exit, and one with no exit chosen whose tun follows the
// mesh already. The caller holds reloadMu.
func (c *Client) awaitsTable() bool { return c.requested.off() || c.followsMesh() }

// noteExitWaiting logs each cause that keeps the tun from the requested exit
// once, and keeps it for the status. A request that waits for no exit has the
// log tell of its cap.table (awaitsTable). The caller holds reloadMu.
func (c *Client) noteExitWaiting(read exitRead) {
	next, table := exitWaiting{change: read.change, cause: c.noteLost(read)}, c.awaitsTable()
	if table {
		c.noteTableWaiting(read.change, cmp.Or(next.cause, unloggedCause(read)))
	} else if next.cause == "" {
		next.cause = exitCause(read, c.requested.switched())
	}
	if next.cause == "" {
		c.exitWaits.Store(nil)
		return
	}
	if last := c.exitWaits.Swap(&next); !table && (last == nil || *last != next) {
		slog.Warn("the tun waits for the reconciler to apply the exit asked for", "waiting", next.cause)
	}
}

// noteTableWaiting logs once that the reconciler is not done with change for
// cause where the request waits for no exit. The caller holds reloadMu.
func (c *Client) noteTableWaiting(change uint64, cause string) {
	next := exitWaiting{change: change, cause: cause}
	if next.cause == "" || !c.awaitsTable() || c.tableNoted == next {
		return
	}
	c.tableNoted = next
	slog.Warn("the reconciler is not done with the cap.table asked for", "waiting", next.cause)
}

// unloggedCause names the step of the change read asks for that the last turn
// left undone where it failed at no route and no rule.
func unloggedCause(read exitRead) string {
	report := read.report
	if report.Outdated || report.Stopped || report.Change != read.change || report.RouteError != "" || report.RuleError != "" {
		return ""
	}
	return cmp.Or(report.RoutePending, report.Left)
}

// exitCause names what the last turn left undone of the change read asks for,
// empty where no turn has judged that change. switched says that the change
// needs the kill switch.
func exitCause(read exitRead, switched bool) string {
	report := read.report
	if report.Outdated {
		return ""
	}
	if read.change != 0 && report.Blocked == read.change {
		return report.AdoptionError
	}
	if report.Stopped {
		return report.OtherError
	}
	if report.Change != read.change {
		return ""
	}
	cause := ""
	if switched && report.SwitchError != "" {
		// The pass can have left its routes alone for that.
		cause = switchUnstood + report.SwitchError
	}
	cause = cmp.Or(cause, report.RouteError, report.RoutePending, report.RuleError)
	if cause == "" && switched && report.Judged && !report.Stands() {
		cause = switchUnstood + cmp.Or(report.OtherError, "no pass has read it back")
	}
	if !report.Judged {
		cause = cmp.Or(cause, report.OtherError, report.SwitchError, report.AdoptionError)
	}
	if !report.RoutesJudged || !report.RulesJudged {
		cause = cmp.Or(cause, report.OtherError)
	}
	return cmp.Or(cause, report.Left, "the last pass did not settle every route and rule")
}

func (c *Client) notePublished(attrs ...slog.Attr) {
	c.events.Emit("exit.published", "", append([]slog.Attr{
		slog.String("state", c.requested.resolution.State), slog.Int("mtu", c.tunBudget),
	}, attrs...)...)
}

// growTUN puts the committed MTU back where the device moved and still
// refused, since the next reload plans from it.
func (c *Client) growTUN(mtu int, steering *srv6.SteerTable) error {
	before := c.Mesh.MTU()
	err := c.Mesh.SetMTU(mtu, steering)
	if err == nil {
		return nil
	}
	if now := c.Mesh.MTU(); before != 0 && now != 0 && now != before {
		if backErr := c.restoreDeviceMTU(deviceBefore{steering: steering, mtu: c.tunBudget}); backErr != nil {
			return fmt.Errorf("%w, and the mtu of %d did not come back: %w", err, c.tunBudget, backErr)
		}
	}
	return err
}

// followExit finishes each publication a reload left waiting for the
// reconciler, lets go of the captured entries that leave, ends the choice a start
// without cap.exit found, and notes when nothing of an exit is left, until ctx
// ends. It finishes the turn it is in, and waits no longer for a reload that
// holds the lock, since the one that stopped the node still has its end to
// record.
func (c *Client) followExit(ctx context.Context) {
	for c.lockUntil(ctx) {
		read := c.readExit()
		c.endChoice(read)
		var drained <-chan struct{}
		var late <-chan time.Time
		// A pending reload planned its own move from the committed MTU.
		if c.pending == nil {
			c.publishExit(read)
			drained, late = c.drain.signals()
		}
		// The log tells of a request without cap.exit until that is settled, and a refused reload ends what the one before it was settled for.
		if c.followed(read) && !c.owesChoiceEnd() {
			// Only a new request can owe from here, and a stop that finds the lock taken hurries the sessions.
			read.changed = nil
		}
		c.reloadMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-read.replaced:
		case <-read.changed:
		case <-drained:
		case <-late:
		}
	}
}

// followed reports that read settles the request, that the tun follows it, that
// nothing of an exit is left to wait for and that no captured entry leaves, so
// that a later turn gives the tun nothing. The caller holds reloadMu.
func (c *Client) followed(read exitRead) bool {
	return (read.settles || read.emptied) && !c.steeringPending && !c.awaitsNone() && len(c.leaving) == 0
}

// publishDuring runs waits and publishes what the turns settle until it has
// returned, as followExit does, which cannot while a reload holds reloadMu. The
// caller holds reloadMu, so waits must not take it.
func (c *Client) publishDuring(waits func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		waits()
	}()
	for waiting := true; ; {
		read := c.readExit()
		c.publishExit(read)
		if !waiting {
			return
		}
		if c.followed(read) {
			// Nothing but the end of waits is left to wake for.
			read.changed = nil
		}
		drained, late := c.drain.signals()
		select {
		case <-done:
			// A turn can end beside waits, and the reload's answer tells of the one it settled.
			waiting = false
		case <-read.changed:
		case <-drained:
		case <-late:
		}
	}
}
