// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/handoff"
)

// DebugHandoff reads the sessions, the attempts and what the table keeps at one moment, and has nothing for a node without direct sessions
func (c *Client) DebugHandoff() []control.HandoffNode {
	out, d, set := []control.HandoffNode{}, c.sessions.direct, c.sessions
	if d == nil {
		return out
	}
	rows := make(map[identity.Identity]*control.HandoffNode)
	row := func(node identity.Identity) *control.HandoffNode {
		if rows[node] == nil {
			rows[node] = &control.HandoffNode{Node: node.String()}
		}
		return rows[node]
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	for node, kept := range d.table.Kept(d.now()) {
		n := row(node)
		n.Destination, n.Wait, n.Delay = kept.Destination, control.Duration(kept.Wait), control.Duration(kept.Delay)
		n.Public.Attempts = kept.Public
	}
	for _, a := range d.attempts {
		n := row(a.Node)
		n.Attempts = append(n.Attempts, a.entry())
	}
	for path, live := range set.live {
		if live.direct == nil {
			continue
		}
		link, stat := live.direct.attempt.link, live.direct.neighbor.DirectStat()
		row(live.peer.Node()).Session = &control.HandoffSession{
			Path: path, Link: link.name, Address: link.address, Outer: live.direct.attempt.outer, Age: control.Duration(time.Since(live.adopted)), Down: live.direct.state == linkDown,
			Hosts: stat.Hosts, InUse: stat.InUse, Hold: control.Duration(stat.Hold), Left: control.Duration(stat.Left), Waiting: stat.Waiting,
		}
	}
	for _, n := range rows {
		slices.SortFunc(n.Attempts, func(a, b control.HandoffAttempt) int {
			return cmp.Or(cmp.Compare(a.Role, b.Role), cmp.Compare(a.Stage, b.Stage))
		})
		out = append(out, *n)
	}
	slices.SortFunc(out, func(a, b control.HandoffNode) int { return cmp.Compare(a.Node, b.Node) })
	return out
}

// entry is a as the view has it
// the set's mu is held
func (a *directAttempt) entry() control.HandoffAttempt {
	entry := control.HandoffAttempt{Role: ikeRole(a.asks), Own: a.own, Other: a.other, Link: a.link.name, Address: a.link.address, Outer: a.outer}
	if !a.began.IsZero() {
		age := control.Duration(time.Since(a.began))
		entry.Age = &age
	}
	over := a.why != notStopped
	select {
	case <-a.settled:
		over = true
	default:
	}
	switch {
	case over:
		entry.Stage = control.HandoffClosing
	case a.exchange == nil:
		entry.Stage = control.HandoffProof
	case a.Answer != handoff.Addresses:
		entry.Stage = control.HandoffRefusal
	case a.link == directLink{}:
		entry.Stage = control.HandoffQuestion
	default:
		entry.Stage = control.HandoffLink
	}
	return entry
}
