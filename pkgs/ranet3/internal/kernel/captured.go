// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/schema"
)

// CapturedEntry is the selector of a cap.segment steer entry with capture, From
// the zero prefix where the entry names none
type CapturedEntry struct{ From, To netip.Prefix }

// Captured holds the captured entries the tun steers, less those it is letting
// go, and the number of the last change of them, which begins at 1
type Captured struct {
	Change  uint64
	Entries []CapturedEntry
}

// CapturedState is one captured entry after the last pass that judged it. Fault
// says why the kernel leads none of its packets into the tun, empty where it
// leads them.
type CapturedState struct {
	CapturedEntry
	Fault string
}

// MainRoutes is the part of a prefix that the host's own routes longer than /0
// answer for, main's on linux (5410), ahead of a captured entry to it. Over is
// the longest of them that holds the whole prefix, zero where none does, and
// Inside counts those that hold a smaller part. Main's default is Over where it
// refuses what it takes.
type MainRoutes struct {
	Over   netip.Prefix
	Inside int
}

// routeTable is a routing table beside the mesh's, of which Routes lists the
// routes of this reconciler alone
type routeTable interface {
	auditor
	Routes() ([]Route, error)
	AddRoute(Route) error
	DelRoute(Route) error
}

// tabler is a platform with routing tables, which only linux is
type tabler interface {
	inTable(schema.TableID) routeTable
}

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

// captures reports whether the rules of a family lead a captured entry. On an
// exit none does without the range of the host's new flows.
func (v exitView) captures(family Family) bool {
	return !slices.Contains(v.uncaptured, family) && (!v.anExit || v.ports != (Ports{})) && slices.ContainsFunc(v.captured, func(entry CapturedEntry) bool {
		return familyOf(entry.To.Addr()) == family
	})
}

// capturedRules is one family's rules from 5411 to 5418. They lead what the
// host itself sends to the To of a captured entry into the table that holds the
// tun's defaults, from the entry's From, or without one from each prefix of host
// and from no source yet. The tun then picks the entry. 5410 answers ahead of
// them, so a route of main longer than /0 goes first.
//
// On an exit they lead only what ownFlowRules does, and nothing without the
// range of the host's new flows.
func capturedRules(family Family, host []netip.Prefix, exit exitView) []Rule {
	if !exit.captures(family) {
		return nil
	}
	ports := exit.ports
	if !exit.anExit {
		ports = Ports{}
	}
	out := []Rule{{Family: family, Priority: priorityCapturedEnd, action: actionNop}}
	for _, entry := range exit.captured {
		if familyOf(entry.To.Addr()) != family {
			continue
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

// CaptureChanged wakes the loop for a pass over Runtime.Captured as it answers now
func (r *Reconciler) CaptureChanged() { r.wakeReload() }

// steerRoutes is the table of captured entries, nil where there can be none
func (r *Reconciler) steerRoutes() routeTable {
	if tables, ok := r.plat.(tabler); ok && r.steer == nil {
		if id, err := r.table.SteerTable(); err == nil {
			r.steer = tables.inTable(id)
		}
	}
	return r.steer
}

// steeredIn is the default a captured entry of family takes
func steeredIn(family Family) Route {
	at := slices.IndexFunc(steeredDestinations[:], func(destination netip.Prefix) bool { return familyOf(destination.Addr()) == family })
	return Route{Destination: steeredDestinations[at], Metric: routeMetric(steeredDestinations[at], false)}
}

// looksUp reports whether rule leads family into the table of captured entries
func looksUp(rule Rule, family Family) bool {
	return rule.Family == family && isCapturedRule(rule) && rule.action == actionLookup
}

// looksSteerUp reports whether a rule of rules leads family into the table of
// captured entries
func looksSteerUp(rules []Rule, family Family) bool {
	return slices.ContainsFunc(rules, func(rule Rule) bool { return looksUp(rule, family) })
}

// bringSteer adds the default of each family exit captures an entry in, ahead
// of the rules that look it up. A family the table may not lead into the tun
// joins exit.uncaptured, so no rule looks it up: one whose default does not
// stand, and both while another writer has a route there, which could take the
// packets elsewhere. It lists the table only while an entry is captured, a rule
// of v looks it up or a default of ours was in it last, and steered then holds
// the defaults an earlier process left as well. A listing that fails leaves the
// last one's answer. A lookup that found the table empty goes ahead of the
// default, since the entry an earlier process wrote it for can be gone, and it
// led nothing.
func (r *Reconciler) bringSteer(v *ruleView, exit *exitView) error {
	concerned := func(family Family) bool {
		return exit.captures(family) || slices.Contains(r.steered, family) || looksSteerUp(v.rules, family)
	}
	if !concerned(FamilyIPv4) && !concerned(FamilyIPv6) {
		r.steerOthers = nil
		return nil
	}
	table := r.steerRoutes()
	if table == nil {
		return nil
	}
	var errs []error
	var others []string
	held, listErr := table.Routes()
	if listErr == nil && (exit.captures(FamilyIPv4) || exit.captures(FamilyIPv6)) {
		others, listErr = table.foreignWriters()
	}
	if listErr != nil {
		errs = append(errs, fmt.Errorf("list the routes of captured steer entries: %w", listErr))
	} else {
		if len(others) != 0 && !slices.Equal(others, r.steerOthers) {
			slog.Warn("kernel captures no steer entry while the table of their defaults holds routes of another writer",
				"table", uint32(exit.steer), "protocols", strings.Join(others, ", "),
				"fix", "take those routes out, or give cap.table an id whose second one past it no other writer uses")
		}
		r.steered, r.steerOthers = nil, others
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		route := steeredIn(family)
		stands := listErr == nil && slices.Contains(held, route)
		if listErr == nil && !stands && len(others) == 0 && exit.captures(family) &&
			v.prune(func(rule Rule) bool { return !looksUp(rule, family) }) {
			err := table.AddRoute(route)
			// another writer holds the key, which the state of the entries tells
			if stands = err == nil; !stands && !errors.Is(err, errRouteSkipped) {
				errs = append(errs, fmt.Errorf("add the route %s of captured steer entries: %w", route, err))
			}
			r.changed = r.changed || stands
		}
		if stands {
			r.steered = append(r.steered, family)
		}
		if exit.captures(family) && (len(r.steerOthers) != 0 || !slices.Contains(r.steered, family)) {
			exit.uncaptured = append(exit.uncaptured, family)
		}
	}
	return errors.Join(errs...)
}

// dropSteer deletes the default of each family that exit captures no entry in
// and no rule of rules looks up any more
func (r *Reconciler) dropSteer(rules []Rule, exit exitView) error {
	var errs []error
	r.steered = slices.DeleteFunc(slices.Clone(r.steered), func(family Family) bool {
		if exit.captures(family) || looksSteerUp(rules, family) {
			return false
		}
		if err := r.steer.DelRoute(steeredIn(family)); err != nil {
			errs = append(errs, fmt.Errorf("delete the route %s of captured steer entries: %w", steeredIn(family), err))
			return false
		}
		r.changed = true
		return true
	})
	return errors.Join(errs...)
}

// capturedLeft reports whether v holds a lookup of a captured entry that
// derived does not, or cannot tell. A goto or a nop that stays leads nothing.
func capturedLeft(v *ruleView, derived []Rule) bool {
	left := func(rule Rule) bool { return looksUp(rule, rule.Family) && !slices.Contains(derived, rule) }
	return v.broken || slices.ContainsFunc(v.rules, left)
}

// capturedStates judges each of entries by the rules in v, for this node's own
// prefixes and the pass's errors for the table and the ports. The pass logs why
// a rule or a default is missing.
func (r *Reconciler) capturedStates(entries []CapturedEntry, v *ruleView, own []netip.Prefix, exit exitView, tableErr, portsErr error) []CapturedState {
	var out []CapturedState
	for _, entry := range entries {
		family := familyOf(entry.To.Addr())
		alone := exit
		alone.captured = []CapturedEntry{entry}
		state := CapturedState{CapturedEntry: entry}
		lacks := func(rule Rule) bool { return !v.has(rule) }
		switch {
		case tableErr != nil:
			state.Fault = tableErr.Error()
		case slices.Contains(r.unaddressed(r.tun), family):
			state.Fault = fmt.Sprintf("the tun holds no %s address of the overlay", family)
		case exit.anExit && exit.ports == (Ports{}):
			state.Fault = "the range of the host's new flows is not known"
			if portsErr != nil {
				state.Fault = portsErr.Error()
			}
		case len(r.steerOthers) != 0:
			state.Fault = fmt.Sprintf("table %d holds routes of another writer, %s", exit.steer, strings.Join(r.steerOthers, ", "))
		case v.broken || !alone.captures(family) || slices.ContainsFunc(capturedRules(family, exit.host(family, r.rt.Overlay, own), alone), lacks):
			state.Fault = "the kernel lacks a rule or the default of it, and the log tells why"
		}
		out = append(out, state)
	}
	return out
}

// tellCaptured has the pass's status tell states, and emits kernel.capture for
// each that the last pass to judge the entry did not find
func (r *Reconciler) tellCaptured(states []CapturedState) {
	r.routePass.Captured = states
	for _, state := range states {
		if slices.Contains(r.captureTold, state) {
			continue
		}
		attrs := []slog.Attr{slog.String("to", state.To.String()), slog.Bool("captured", state.Fault == "")}
		if state.From.IsValid() {
			attrs = append(attrs, slog.String("from", state.From.String()))
		}
		if state.Fault != "" {
			attrs = append(attrs, slog.String("reason", state.Fault))
		}
		r.rt.Events.Emit("kernel.capture", "", attrs...)
	}
	r.captureTold = states
}
