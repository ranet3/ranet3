// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"fmt"
	"math"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/schema"
)

// CapturedEntry is the selector of a cap.segment steer entry with capture, From
// the zero prefix where the entry names none
type CapturedEntry struct{ From, To netip.Prefix }

// SteerTable is the table that holds the tun's defaults for captured entries,
// two past cap.table's own, or why this table can have none. cap.table.sourced
// derives the one between.
func (t Table) SteerTable() (schema.TableID, error) {
	t = t.Normalized()
	mesh := uint32(t.ID)
	if mesh > math.MaxUint32-2 || mesh+2 >= reservedTable && mesh+2 <= lastByteTable {
		return 0, fmt.Errorf("kernel: cap.table id %d leaves no table for a steer entry with capture, which takes the second one past it", mesh)
	}
	if t.Sourced != nil && uint32(t.Sourced.ID) == mesh+2 {
		return 0, fmt.Errorf("kernel: cap.table.sourced id %d is the table a steer entry with capture takes, the second one past cap.table id %d", t.Sourced.ID, mesh)
	}
	return schema.TableID(mesh + 2), nil
}

// capturedRules is one family's rules from 5421 to 5428. They lead what the
// host itself sends to the To of a captured entry into the table that holds the
// tun's defaults, from the entry's From, or without one from each prefix of host
// and from no source yet. The tun then picks the entry. 5410 answers ahead of
// them, so a route of main longer than /0 goes first.
//
// On an exit they lead only what ownFlowRules does, and nothing without the
// range of the host's new flows.
func capturedRules(family Family, host []netip.Prefix, exit exitView) []Rule {
	if slices.Contains(exit.uncaptured, family) || exit.anExit && exit.ports == (Ports{}) {
		return nil
	}
	ports := exit.ports
	if !exit.anExit {
		ports = Ports{}
	}
	var out []Rule
	for _, entry := range exit.captured {
		if familyOf(entry.To.Addr()) != family {
			continue
		}
		if out == nil {
			out = []Rule{{Family: family, Priority: priorityCapturedEnd, action: actionNop}}
		}
		lead := hostLead{family: family, to: schema.PrefixFrom(entry.To), table: exit.steer,
			past: priorityCapturedPast, sourced: priorityCapturedOwn, foreign: priorityCapturedForeign, unsourced: priorityCapturedUnsourced, end: priorityCapturedEnd}
		sources := host
		if entry.From.IsValid() {
			sources = []netip.Prefix{entry.From}
		}
		for _, rule := range lead.rules(sources, !entry.From.IsValid(), ports) {
			// two entries to one destination share its gotos, and a source both name
			if !slices.Contains(out, rule) {
				out = append(out, rule)
			}
		}
	}
	return out
}

// isCapturedRule reports whether rule stands at a priority of capturedRules
func isCapturedRule(rule Rule) bool {
	return rule.Priority >= priorityCapturedPast && rule.Priority <= priorityCapturedEnd
}
