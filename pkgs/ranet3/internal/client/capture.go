// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// The kernel leads the host's sends to a captured steer entry into the tun,
// and the tun picks the entry. Neither knows of the other, so the client keeps
// them in order by one numbered list of the entries, which the reconciler
// derives its rules from:
//
//   - An entry that comes is in the tun's table ahead of the list.
//   - One that goes stays with the tun as leaving, from ahead of the table
//     without it until a report shows its rules out and the tun is through with
//     what the kernel had sent it by then.

// leavingEntry is a captured entry that goes. change is the number of the list
// without it, zero until that is out.
type leavingEntry struct {
	policy srv6.Policy
	change uint64
}

func capturedEntry(policy srv6.Policy) kernel.CapturedEntry {
	return kernel.CapturedEntry{From: policy.From, To: policy.To}
}

// refuseCapturedHere refuses a captured steer entry this platform cannot lead,
// and on macOS every one of an exit, and one in a family this host forwards, as
// the host reads now. A family whose setting cannot be read is not refused.
func refuseCapturedHere(cfg *config.Config) error {
	var captured []kernel.CapturedEntry
	for _, entry := range cfg.Segments().Steer {
		if entry.Capture {
			captured = append(captured, kernel.CapturedEntry{From: entry.From.Prefix, To: entry.To.Prefix})
		}
	}
	if err := kernel.RefuseCaptured(captured); err != nil {
		return err
	}
	if !forwardedFollowsTheMode || len(captured) == 0 {
		return nil
	}
	if because := cfg.AnExit(); because != "" {
		return fmt.Errorf("config: this node is an exit (%s), and cap.segment steer to %s has capture, which is refused on an exit on macOS, where a route takes every socket by its destination alone, so what this host's services answer to sessions from outside would follow the entry: remove capture, or stop offering the exit", because, captured[0].To)
	}
	on := forwardedFamilies(hostForwarding())
	for _, entry := range captured {
		family := "IPv6"
		if entry.To.Addr().Is4() {
			family = "IPv4"
		}
		if slices.Contains(on, family) {
			return fmt.Errorf("config: cap.segment steer to %s has capture and this host forwards %s, and on macOS a forwarded packet follows the entry into the tun, which drops a source this node does not own: turn that forwarding off, or remove capture",
				entry.To, family)
		}
	}
	return nil
}

// capturedNow is kernel.Runtime.Captured.
func (c *Client) capturedNow() kernel.Captured {
	if list := c.captured.Load(); list != nil {
		return *list
	}
	return kernel.Captured{}
}

// capture brings the list to the captured entries the tun steers by now, none
// while steering is stopped. The caller holds reloadMu and has put the table in.
func (c *Client) capture() {
	last, next := c.capturedNow(), &kernel.Captured{}
	if c.Mesh.SteeringEnabled() {
		for _, policy := range c.Mesh.Steering().Policies() {
			if policy.Capture {
				next.Entries = append(next.Entries, capturedEntry(policy))
			}
		}
	}
	if slices.Equal(last.Entries, next.Entries) {
		return
	}
	next.Change = last.Change + 1
	for i := range c.leaving {
		if c.leaving[i].change == 0 {
			c.leaving[i].change = next.Change
		}
	}
	c.captured.Store(next)
	if wake := c.reconcilerNow().CaptureChanged; wake != nil {
		wake()
	}
	c.reread()
}

// leaveCaptured has the tun keep each entry of the list that next lacks or has
// without capture, which then goes ahead of that form of it. The caller holds
// reloadMu and calls it ahead of next.
func (c *Client) leaveCaptured(next *srv6.SteerTable) {
	listed := c.capturedNow().Entries
	if len(listed) == 0 {
		return
	}
	stays, leaving := next.Policies(), slices.Clone(c.leaving)
	for _, policy := range c.Mesh.Steering().Policies() {
		entry := capturedEntry(policy)
		same := func(other srv6.Policy) bool { return other.Capture && capturedEntry(other) == entry }
		if !policy.Capture || !slices.Contains(listed, entry) || slices.ContainsFunc(stays, same) {
			continue
		}
		// what the tun holds for an earlier one of the same selector takes the newer path
		leaving = slices.DeleteFunc(leaving, func(earlier leavingEntry) bool { return same(earlier.policy) })
		leaving = append(leaving, leavingEntry{policy: policy})
	}
	c.setLeaving(leaving)
}

// keepCaptured takes back what leaveCaptured did for a table that was refused.
// The caller holds reloadMu and has put the table before back in.
func (c *Client) keepCaptured() {
	c.forgetLeaving(func(entry leavingEntry) bool { return entry.change == 0 })
}

func (c *Client) forgetLeaving(gone func(leavingEntry) bool) {
	c.setLeaving(slices.DeleteFunc(slices.Clone(c.leaving), gone))
}

func (c *Client) setLeaving(leaving []leavingEntry) {
	if len(leaving) == 0 && len(c.leaving) == 0 {
		return
	}
	c.leaving = leaving
	policies := make([]srv6.Policy, 0, len(leaving))
	for _, entry := range leaving {
		policies = append(policies, entry.policy)
	}
	c.Mesh.SetLeaving(srv6.TableOf(policies))
}

// enableSteering starts or stops the steer entries. A stop answers ahead of the
// captured ones' end. The list of a start beside a reload that is pending waits
// for that to end (settle), since its table can still be refused. The caller
// holds reloadMu.
func (c *Client) enableSteering(on bool) {
	if !on {
		c.leaveCaptured(nil)
	}
	c.Mesh.SetSteeringEnabled(on)
	if !on || c.pending == nil {
		c.capture()
	}
}

// leftBy is the last change by which an entry left whose rules read shows to be
// out, zero where there is none. A stopped reconciler that took out all it had
// written holds no rule of any. The caller holds reloadMu.
func (c *Client) leftBy(read exitRead) uint64 {
	if read.report.Outdated {
		return 0
	}
	out := read.report.Captured
	if c.reconcilerNow().Reports == nil || read.report.Stopped && read.report.OtherError == "" {
		out = c.capturedNow().Change
	}
	var last uint64
	for _, entry := range c.leaving {
		if entry.change <= out {
			last = max(last, entry.change)
		}
	}
	return last
}

// drainLeaving lets go of the entries whose drain is over and has the tun
// drained for the next. It goes ahead of what the exit does with read, and
// neither ends a drain the other waits for. The caller holds reloadMu, and a
// reload still pending is its own.
func (c *Client) drainLeaving(read exitRead) {
	if c.drain == nil && len(c.leaving) == 0 {
		return
	}
	if c.stopBegun.Load() || c.ctx.Err() != nil {
		c.dropDrain()
		return
	}
	if c.drain != nil && c.drain.entries != 0 && c.drained() && !c.drain.exit {
		c.drain = nil
	}
	if c.drain != nil {
		if !c.drain.exit {
			c.drain.overdue("the tun still steers by a captured entry that is taken out")
		}
		return
	}
	if last := c.leftBy(read); last != 0 {
		c.beginDrain(false, last)
		// followExit can be asleep on what it read before.
		c.reread()
	}
}

// steerPolicies is the entries of table, those with capture as the tun, the
// reconciler's last pass and the host's main table have them now, and behind
// them each captured entry that leaves and is none of table's.
func (c *Client) steerPolicies(table *srv6.SteerTable, overlay []schema.Prefix) []control.SteerPolicy {
	policies, leaving, enabled := table.Policies(), c.Mesh.Leaving().Policies(), c.Mesh.SteeringEnabled()
	among := func(policies []srv6.Policy, entry srv6.Policy) bool {
		return slices.ContainsFunc(policies, func(policy srv6.Policy) bool {
			return policy.Capture && capturedEntry(policy) == capturedEntry(entry)
		})
	}
	var to []netip.Prefix
	for _, policy := range policies {
		if policy.Capture {
			to = append(to, policy.To)
		}
	}
	var states []kernel.CapturedState
	var main []kernel.MainRoutes
	var mainErr error
	if r := c.reconcilerNow(); enabled && len(to) != 0 {
		if r.Captured != nil {
			states = r.Captured()
		}
		if r.MainRoutes != nil {
			if main, mainErr = r.MainRoutes(to); errors.Is(mainErr, kernel.ErrUnsupported) {
				mainErr = nil
			}
		}
	}
	var out []control.SteerPolicy
	for _, policy := range policies {
		out = append(out, steerPolicyOf(policy))
		if !policy.Capture {
			continue
		}
		capture := &control.Capture{State: control.CaptureOn}
		out[len(out)-1].Capture = capture
		var over netip.Prefix
		if len(main) != 0 {
			over, capture.Longer, main = main[0].Over, main[0].Inside, main[1:]
		}
		at := slices.IndexFunc(states, func(state kernel.CapturedState) bool { return state.CapturedEntry == capturedEntry(policy) })
		// the tun asks for a route to the first segment alone
		sid, verdict := kernel.UnresolvedSegment(c.Mesh.Routes, nil, overlay, policy.Source, policy.Path[:1])
		switch {
		case !enabled && among(leaving, policy):
			capture.State = control.CaptureLeaving
		case !enabled:
			capture.State = control.CaptureStopped
		case at < 0:
			capture.State, capture.Reason = control.CaptureUnknown, "the reconciler is stopped or its last pass did not judge it"
		case states[at].Fault != "":
			capture.State, capture.Reason = control.CaptureOff, states[at].Fault
		case mainErr != nil:
			capture.State, capture.Reason = control.CaptureUnknown, mainErr.Error()
		case over.IsValid():
			capture.State, capture.Reason = control.CaptureOff, "the host's own route "+over.String()+" holds all of it"
		case sid.IsValid():
			capture.State, capture.Reason = control.CaptureRefused, sid.String()+", "+verdict
		}
	}
	for _, policy := range leaving {
		if !among(policies, policy) {
			row := steerPolicyOf(policy)
			row.Capture = &control.Capture{State: control.CaptureLeaving}
			out = append(out, row)
		}
	}
	return out
}
