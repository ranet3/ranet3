// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// PathDebugHandoff is the path of the direct sessions with other nodes and the attempts at them
const PathDebugHandoff = PathDebug + "handoff"

func init() { debugRead(PathDebugHandoff, "handoff", HandoffSource.DebugHandoff) }

// the stages of a HandoffAttempt
const (
	// HandoffProof is the handshake of the exchange between two overlay addresses
	HandoffProof = "proof"
	// HandoffQuestion is the exchange from there until the two ends agree on a pair of addresses
	HandoffQuestion = "question"
	// HandoffLink is the handshake between that pair, on a link or not
	HandoffLink = "link"
	// HandoffRefusal is an exchange this node refuses, which is no attempt
	HandoffRefusal = "refusal"
	// HandoffClosing is an attempt that is over, whose exchange is not closed yet
	HandoffClosing = "closing"
)

// HandoffSource is a Source that makes direct sessions
type HandoffSource interface{ DebugHandoff() []HandoffNode }

// HandoffNode is another node with a direct session, an attempt, traffic of this host within the last minute or a wait, or with a failure, a lost address of this host or an attempt at a public address within the last hour
type HandoffNode struct {
	Node string `json:"node"`
	// Destination is the address of the node that traffic of this host last went to
	Destination netip.Addr `json:"destination,omitzero"`
	// Wait is how long this node still asks the other one nothing
	// a change of its network can end the wait after a failure, but not the one after a refusal or an exchange
	Wait Duration `json:"wait"`
	// Delay is how long the last failure has a node wait, which the next one doubles, and zero without one in the last hour
	// the node that dialed waits longer
	Delay    Duration         `json:"delay"`
	Public   HandoffPublic    `json:"public"`
	Attempts []HandoffAttempt `json:"attempts,omitempty"`
	Session  *HandoffSession  `json:"session,omitempty"`
}

type HandoffPublic struct {
	// Attempts counts those of the last hour at a public address since this daemon started, in either role
	Attempts int `json:"attempts"`
}

type HandoffAttempt struct {
	// Role is initiator at the node that asks
	Role  string `json:"role"`
	Stage string `json:"stage"`
	// Age is absent until this end sent something or the other one proved itself, and for a refusal
	Age *Duration `json:"age,omitempty"`
	// Own and Other are the overlay addresses of the exchange
	Own   netip.Addr `json:"own,omitzero"`
	Other netip.Addr `json:"other,omitzero"`
	// Link and Address are the interface and the address this end has in the pair, once there is one
	Link    string     `json:"link,omitempty"`
	Address netip.Addr `json:"address,omitzero"`
	// Outer is the address and port the other end has for this one where no link joins the two, and absent on a link
	Outer netip.AddrPort `json:"outer,omitzero"`
}

type HandoffSession struct {
	// Path is the session's in the other views
	Path    string     `json:"path"`
	Link    string     `json:"link"`
	Address netip.Addr `json:"address"`
	// Outer is as in HandoffAttempt
	Outer netip.AddrPort `json:"outer,omitzero"`
	Age   Duration       `json:"age"`
	// Down is whether the link is down and keeps the address
	Down bool `json:"down"`
	// Hosts counts the addresses of the node with a route over the session, and InUse those this node sends to by it
	Hosts int `json:"hosts"`
	InUse int `json:"in_use"`
	// Hold is how long the last loss of the link keeps those routes out of use, and Left what remains of it
	Hold Duration `json:"hold"`
	Left Duration `json:"left"`
	// Waiting is whether the link has yet to prove itself after a loss
	Waiting bool `json:"waiting"`
}

// Handoff asks for the direct sessions and the attempts
func (c *Client) Handoff() ([]HandoffNode, error) { return read[[]HandoffNode](c, PathDebugHandoff) }

// RenderHandoff writes a row for each session and attempt, and one for each other node
func RenderHandoff(w io.Writer, nodes []HandoffNode) {
	var rows [][]string
	for _, n := range nodes {
		row := func(state, link string, address netip.Addr, outer netip.AddrPort, age, hosts, hold string) {
			at := "-"
			if address.IsValid() {
				at = address.String()
			}
			if outer.IsValid() {
				at += " as " + outer.String()
			}
			wait := "-"
			if n.Wait > 0 {
				wait = shortDuration(time.Duration(n.Wait))
			}
			rows = append(rows, []string{n.Node, state, cmp.Or(link, "-"), at, age, hosts, hold, wait, strconv.Itoa(n.Public.Attempts)})
		}
		if s := n.Session; s != nil {
			state, hold := "session", "-"
			if s.Down {
				state = "session, link down"
			}
			if s.Left > 0 {
				hold = shortDuration(time.Duration(s.Left)) + " of " + shortDuration(time.Duration(s.Hold))
			}
			if s.Waiting {
				hold = strings.TrimPrefix(hold+", link not proved", "-, ")
			}
			row(state, s.Link, s.Address, s.Outer, shortDuration(time.Duration(s.Age)), fmt.Sprintf("%d of %d", s.InUse, s.Hosts), hold)
		}
		for _, a := range n.Attempts {
			age := "-"
			if a.Age != nil {
				age = shortDuration(time.Duration(*a.Age))
			}
			row(a.Role+", "+a.Stage, a.Link, a.Address, a.Outer, age, "-", "-")
		}
		if n.Session == nil && len(n.Attempts) == 0 {
			row("none", "", netip.Addr{}, netip.AddrPort{}, "-", "-", "-")
		}
	}
	table(w, []string{"Node", "State", "Link", "Address", "Age", "Hosts in use", "Hold", "Asks again in", "Public in 1h"}, rows)
}
