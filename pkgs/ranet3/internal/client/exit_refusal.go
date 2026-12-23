// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/srv6"
)

// Each request for an exit has a change of its own, which a pass of the
// reconciler applies in its own time. What the kernel sends into the tun until
// then, the client does not conclude. It knows a request as settled once it has
// read the report that applied its change, its routes, its rules and the kill
// switch where it needs one, with nothing left of a table that was refused,
// until the next request, stop or start and until it reads of a pass that
// failed. The tun refuses a default from before the request's table is handed
// over until then, and from a stop or a start on. 2 moves differ:
//
//   - Where a settled exit is left for direct egress, it carries on
//     (Client.carries). The next request, stop or start ends that.
//   - A request for what is already asked for, by another name or as a list too,
//     is no move, and the tun does what it did.

// change is the number of the request's table, 0 without one.
func (s exitSelection) change() uint64 {
	if s.table == nil {
		return 0
	}
	return s.table.ExitChange()
}

// off reports a node without cap.exit.
func (s exitSelection) off() bool { return s.resolution.State == "off" }

// leads reports an exit that takes the host's traffic through the tun.
func (s exitSelection) leads() bool {
	switch s.resolution.State {
	case "path", "list", "auto":
		return true
	}
	return false
}

// catches reports a request whose rules send the host's default into the tun.
// Those of a choice that is held do so too, though the tun then takes none.
func (s exitSelection) catches() bool { return s.table != nil && s.table.Mode() != nil }

// switched reports a request that needs the kill switch.
func (s exitSelection) switched() bool {
	if s.table == nil {
		return false
	}
	mode := s.table.Mode()
	return mode != nil && mode.Refuses()
}

// direct reports a request that leaves the host's traffic to the uplink.
func (s exitSelection) direct() bool {
	return !s.leads() && s.table != nil && !s.switched()
}

// planMove is planTUN for a request with a table of its own, and decides what
// the tun does with a default until that is settled. wait says that a report has
// to settle it. The caller holds reloadMu.
func (c *Client) planMove(old, next *config.Config, selected exitSelection, from int, wait bool) (tunPlan, error) {
	installed := c.Mesh.Steering()
	same := sameRequest(c.requested, selected)
	leaves := c.settled && c.requested.leads() && selected.direct()
	current := installed
	if wait && !same && !leaves {
		current = installed.WithRefusal()
	}
	plan, err := planTUN(old, next, selected, current, from, wait, c.Mesh.CheckMTU)
	switch {
	case err != nil:
		return tunPlan{}, err
	case !wait:
	case plan.steering.RefusesDefault():
		plan.refuse = true
	case leaves:
		plan.carries = c.requested.resolution.State
	default:
		plan.carries = c.carries
	}
	if !sameExitPath(installed, plan.steering) {
		// The sessions' searches leave the path the refusal ends.
		plan.tables, plan.segments = true, selected.local
	}
	return plan, nil
}

// refuseAhead begins the move the plan of run is for. The caller holds reloadMu
// and calls it ahead of the table's hand-over and of the device's move.
func (c *Client) refuseAhead(run *reloadRun) {
	run.handed, run.followed, run.carried = true, c.Mesh.Steering(), c.carries
	c.settled, c.carries = false, run.tun.carries
	c.led = c.led || run.table.selected.catches()
	c.exitLeft = c.exitLeft || c.led
	if run.tun.refuse {
		c.Mesh.SetSteering(run.followed.WithRefusal())
	}
}

// keepsTun reports that the tun does under run what it did before. The caller
// holds reloadMu.
func (c *Client) keepsTun(run *reloadRun) bool {
	return !run.tun.refuse && (run.tun.carries == "" || sameRequest(c.requested, run.table.selected))
}

// endRefusal has the previous request in place of the refused one of run. gone
// says that the kernel holds nothing of the refused table, and the tun then
// steers as before it. Not so for an exit the previous request was to replace
// and, where run changed the exit, for one that needs the kill switch, which the
// refused table's pass can have left broken, and where the tun has to be drained
// first of what the refused table sent it. There, and without gone, it refuses a
// default until a report settles the previous request. The caller holds reloadMu.
func (c *Client) endRefusal(run *reloadRun, gone bool) {
	if !run.handed {
		return
	}
	run.handed = false
	defer c.noteExit()
	switch same := sameRequest(c.requested, run.table.selected); {
	case gone && c.keepsTun(run):
		c.carries = run.carried
	case gone && (same || run.carried == "") && !c.requested.switched() && !c.drains():
		c.carries = run.carried
		c.Mesh.SetSteering(run.followed)
	default:
		c.steer(c.Mesh.Steering().WithRefusal())
		c.owe()
	}
}

// owe has followExit publish what was asked for, under no other exit until then.
func (c *Client) owe() {
	c.carries, c.steeringPending, c.refollows = "", true, true
	c.acceptExit(c.requested)
}

// restamp is endRefusal where the previous table is handed over again: under a
// stamp of its own, since the reconciler's last report can be older than the
// refused table. A tun that did not change under run waits for endBack.
func (c *Client) restamp(run *reloadRun) error {
	if !run.handed {
		return nil
	}
	defer c.noteExit()
	change, err := c.issueExit()
	if err == nil {
		previous := c.requested
		previous.table = new(previous.table.WithExitChange(change))
		c.acceptExit(previous)
	}
	if !c.keepsTun(run) {
		c.endRefusal(run, false)
	}
	return err
}

// endBack is endRefusal behind the way back, where failed says that the state
// before run is not known to be back. What the reconciler still has to answer
// ends it otherwise (conclude).
func (c *Client) endBack(run *reloadRun, failed bool) {
	if failed || run.back == nil {
		c.endRefusal(run, !failed && run.returned)
	}
}

// outdate has the reconciler report anew on the table it went back to by
// itself, since it answers a refusal ahead of that turn's report.
func (c *Client) outdate() {
	if outdate := c.reconcilerNow().Outdate; outdate != nil {
		outdate()
	}
}

// overtake keeps run, refused with err, as a reload that can have cost the
// previous request its table. The reconciler's queue holds one, so the table of
// run took the place of one no pass had taken yet, and the reconciler went back
// to the table before both. A table that was in force is lost too, where the
// table of run went in and that one could not be put back. The caller holds
// reloadMu.
func (c *Client) overtake(run *reloadRun, err error) {
	c.overtaken, c.costly = refusedReload(run, err), nil
	// followExit sleeps where the tun has nothing to follow.
	c.reread()
}

// handedAgain ends what overtaken is kept for. A status that names the table as
// lost keeps the refusal alone. The caller holds reloadMu.
func (c *Client) handedAgain() {
	if c.costly != nil && c.lateReload.Load() == c.costly {
		c.lateReload.Store(c.overtaken)
	}
	c.overtaken, c.costly = nil, nil
}

// noteLost has the status name the reload that cost the request of read its
// table, and returns that as a cause, empty where the reconciler can still have
// it. A report that counts comes from a turn behind the refusal, which had that
// table or never will. The caller holds reloadMu.
func (c *Client) noteLost(read exitRead) string {
	by := c.overtaken
	if by == nil || read.changed == nil || read.report.Outdated || read.report.Change == read.change || read.report.Blocked == read.change {
		return ""
	}
	if c.costly == nil {
		row := *by
		row.Error += ", and the cap.table asked for before it is not in, which the next reload hands over again"
		c.costly = &row
	}
	c.lateReload.Store(c.costly)
	return tableLost + by.Path + " took the place of its cap.table, which the next reload hands over again"
}

// handsAgain has a reload hand the reconciler its table even where the file
// changes nothing of it.
func (c *Client) handsAgain() bool { return c.tableApart || c.overtaken != nil }

// enableReconciler starts or stops the reconciler. The caller holds reloadMu.
func (c *Client) enableReconciler(wait context.Context, on bool) error {
	enable := c.reconcilerNow().Enable
	if enable == nil {
		return nil
	}
	if c.requested.table != nil {
		c.unsettle()
	}
	return enable(wait, on)
}

// unsettle has a stop or a start end what the last request was settled for. The
// caller holds reloadMu.
func (c *Client) unsettle() {
	c.settled = false
	c.steer(c.Mesh.Steering().WithRefusal())
	if held := c.pending; held != nil {
		// What is left of that reload goes on from here.
		run := held.run
		run.carried = ""
		for _, steering := range []**srv6.SteerTable{&run.tun.steering, &run.followed, &run.device.steering} {
			*steering = (*steering).WithRefusal()
		}
	}
	c.owe()
	c.noteExit()
}

// steer installs steering outside a reload, with the sessions' searches on it.
func (c *Client) steer(steering *srv6.SteerTable) {
	c.Mesh.SetSteering(steering)
	c.sessions.relink(c.config().Link.SessionMTU(), true, steering)
}
