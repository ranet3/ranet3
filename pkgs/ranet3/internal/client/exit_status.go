// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// exitView is the requested exit as a read or a waiting command sees it. A
// reload holds reloadMu through its waits, so neither takes that lock.
type exitView struct {
	// cfg is the configuration requested was read from. The one in force is ahead
	// of it from where a reload stores one until it notes the request of it
	cfg       *config.Config
	requested exitSelection
	record    exitRecord
	// owed says that the tun does not follow requested yet, a larger MTU apart
	owed bool
	mtu  int
	// steersFor is the state of the exit the tun steers to while it refuses no default
	steersFor string
	// goesOn is the name of the exit that goes on under a request for direct egress, and else empty
	goesOn string
	// exitLeft is the client's own, and not set on a node without cap.table, whose stop withdraws nothing
	exitLeft bool
	// superseded closes once a later view stands in place of this one
	superseded chan struct{}
}

// noteExit requires reloadMu, or a client nothing else reads yet.
func (c *Client) noteExit() {
	view := &exitView{cfg: c.config(), requested: c.requested, record: c.record, owed: c.steeringPending && !c.owesGrowth(), mtu: c.tunBudget,
		steersFor: cmp.Or(c.carries, c.requested.resolution.State), exitLeft: c.exitLeft && c.requested.table != nil, superseded: make(chan struct{})}
	if c.carries != "" {
		view.goesOn = c.carriedAs
	}
	if old := c.exitNow.Swap(view); old != nil {
		close(old.superseded)
	}
}

func (c *Client) exitView() *exitView {
	if view := c.exitNow.Load(); view != nil {
		return view
	}
	return &exitView{cfg: c.config()}
}

func (v *exitView) change() uint64 { return v.requested.change() }

// exitReading is one reading of the requested exit and of what the node does
// with it, so that a command's state and its text tell of the same.
type exitReading struct {
	view *exitView
	// report is the reconciler's last, read ahead of what it is held against. Its
	// Switch is deleted where an earlier turn deleted it, and told is the turn's
	// own word. turned closes once a later one stands, nil without a reconciler
	report           kernel.ExitReport
	told             kernel.ExitSwitch
	applied          uint64
	turned, finished <-chan struct{}
	steering         *srv6.SteerTable
	stopped          string
	// switchLeft says that report is of no pass and holds SwitchLeft's error alone
	switchLeft bool
}

// SwitchLeft takes each answer to the deletion of a kill switch that an earlier
// instance may have left on a node with no reconciler. An error stands in for
// the switch's state in every view of the exit until a nil one.
func (c *Client) SwitchLeft(err error) {
	const gone = "off"
	state, was := gone, gone
	var left *string
	var attrs []slog.Attr
	if err != nil {
		state, left = string(kernel.ExitSwitchDeletionFailed), new(err.Error())
		attrs = append(attrs, slog.String("err", *left))
	}
	if c.switchLeft.Swap(left) != nil {
		was = string(kernel.ExitSwitchDeletionFailed)
	}
	if state != was {
		c.events.Emit("kernel.fallback", "", append(attrs, slog.String("state", state), slog.String("was", was))...)
	}
}

func (c *Client) seeExit() exitReading {
	seen := exitReading{view: c.exitView()}
	if reports := c.reconcilerNow().Reports; reports != nil {
		seen.report, seen.applied, seen.turned, seen.finished = reports()
	} else if left := c.switchLeft.Load(); left != nil {
		seen.report.Switch, seen.report.SwitchError, seen.switchLeft = kernel.ExitSwitchDeletionFailed, *left, true
	}
	if seen.told = seen.report.Switch; seen.report.StillDeleted {
		seen.report.Switch = kernel.ExitSwitchDeleted
	}
	seen.steering = c.Mesh.Steering()
	switch {
	case c.downSince.Load() != nil:
		seen.stopped = control.ExitStoppedDown
	case !c.subsystemRunning(control.SubsystemReconciler):
		seen.stopped = control.ExitStoppedDisabled
	}
	return seen
}

func (s exitReading) steered() bool {
	return sameSteeringDefault(s.steering, s.view.requested.steering)
}

// inPlace reports that the tun steers to the requested exit and that the report
// has its routes, its rules and the switch as it asks for it. An error of
// another step of that pass does not count.
func (s exitReading) inPlace() bool {
	return s.stopped == "" && s.steered() && !s.report.Outdated && s.report.InPlace(s.view.change(), s.view.requested.switched())
}

// Exits is the exit list's read
func (c *Client) Exits() control.ExitList {
	seen, routes := c.seeExit(), c.Routes()
	return control.ExitList{Exit: c.requestedStatus(seen, routes), Paths: seen.view.paths(), Defaults: control.Defaults(routes)}
}

func (v *exitView) paths() []control.ExitPath {
	out := []control.ExitPath{}
	if file := v.cfg.Cap.Exit; file != nil {
		for _, name := range slices.Sorted(maps.Keys(file.Paths)) {
			out = append(out, control.ExitPath{Name: name, SIDs: addresses(file.Paths[name])})
		}
	}
	return out
}

// DebugExit is the exit view, see control.ExitDebug
func (c *Client) DebugExit() control.ExitDebug {
	seen := c.seeExit()
	view, report := seen.view, seen.report
	info := control.ExitDebug{
		Exit: c.requestedStatus(seen, c.Routes()), Paths: view.paths(),
		Change: view.change(), Applied: seen.applied, Owed: view.owed, MTU: view.mtu, Waiting: c.waitingMTU(),
	}
	if view.record.readErr != nil {
		info.RecordError = view.record.readErr.Error()
	}
	if seen.turned != nil {
		info.Report = &control.ExitReport{
			Change: report.Change, Outdated: report.Outdated, Stopped: report.Stopped, Judged: report.Judged,
			Asked: report.Asked, Switch: string(seen.told), SwitchError: report.SwitchError,
			RouteError: report.RouteError, RoutePending: report.RoutePending, RuleError: report.RuleError,
			OtherError: report.OtherError, Doubt: report.Doubt, Left: report.Left, StillDeleted: report.StillDeleted,
			Leads:   control.ExitLeads{IPv4: string(report.Leads.IPv4), IPv6: string(report.Leads.IPv6)},
			Blocked: report.Blocked, AdoptionError: report.AdoptionError,
		}
	}
	return info
}

func (c *Client) waitingMTU() *control.MTUWaiting {
	growth := c.tunWaits.Load()
	if growth == nil {
		return nil
	}
	return &control.MTUWaiting{MTU: growth.mtu, Error: growth.refusal}
}

// requestedExit is the exit as the status and the list show it, beside the
// mesh's routes.
func (c *Client) requestedExit(routes []control.Route) control.ExitStatus {
	return c.requestedStatus(c.seeExit(), routes)
}

func (c *Client) requestedStatus(seen exitReading, routes []control.Route) control.ExitStatus {
	view, report, steering := seen.view, seen.report, seen.steering
	file := view.cfg.Cap.Exit
	resolution, record := view.requested.resolution, view.record
	out := control.ExitStatus{Requested: requestedChoice(resolution, record.saved), Held: resolution.Reason,
		Record: record.outcome, RecordCause: record.cause, Stopped: seen.stopped}
	if file != nil {
		out.Paths = len(file.Paths)
		if file.Default != nil {
			out.Default = *file.Default
		}
		out.Fallback = cmp.Or(deref(file.Fallback), string(kernel.FallbackNone))
		out.Sourced = sourcedNow(view.cfg, view.requested, c.reconcilerNow())
		switch {
		case record.saved != nil || record.readErr != nil:
			out.By, out.At = control.ExitByChoice, record.at
		case file.Default != nil:
			out.By = control.ExitByDefault
		}
		if view.cfg.AnExit() != "" {
			out.Own = c.ownExit(report, Sysctl)
		}
	}
	for _, route := range control.Defaults(routes) {
		if learned(route) {
			out.Defaults++
		}
	}

	steered, verified := seen.steered(), seen.inPlace()
	out.Switch = string(report.Switch)
	unread := report.Leads.Any(kernel.ExitLeadUnread)
	// Auto steers the tun as a request for no exit does, so a report that has that
	// one in place ends the auto that went on, also ahead of publishExit.
	auto := view.steersFor == control.ExitKindAuto && (!verified || !view.requested.unasked())
	out.Applied = appliedChoice(steering, file, view.goesOn, auto || report.Leads.Any(kernel.ExitLeadTUN) || unread && out.Requested.Kind == control.ExitKindAuto)
	if named := out.Requested.Kind == control.ExitKindPath || out.Requested.Kind == control.ExitKindList; steered && named && out.Held == "" {
		out.Applied = out.Requested
	}
	withdrawn := report.Stopped && !report.Outdated
	if out.Stopped != "" && withdrawn && report.OtherError == "" {
		if report.SwitchError != "" {
			// the exit is out, and a switch or a rule of another run may still refuse the traffic
			out.Pending = &control.ExitPending{Step: "kill switch", Error: report.SwitchError}
			return out
		}
		out.Traffic = control.ExitTrafficUplink
		return out
	}
	if out.Stopped != "" && file == nil && !view.exitLeft && report.SwitchError == "" {
		// what the stop has yet to withdraw is of no exit, so nothing keeps the traffic from the uplink
		out.Traffic, out.Switch = control.ExitTrafficUplink, ""
		return out
	}
	out.Verified = verified
	out.Uncarried = c.uncarried(out.Applied, steering.Default(), report.Leads, routes, view.cfg.Overlay)
	unsettled := unread && out.Uncarried == "" && !steering.RefusesDefault() && out.Applied.Kind != control.ExitKindOff
	ipv4, ipv6 := trafficOf(out, report, report.Leads.IPv4, view.exitLeft), trafficOf(out, report, report.Leads.IPv6, view.exitLeft)
	switch {
	case unsettled:
	case ipv4 == ipv6:
		out.Traffic = ipv4
	case ipv4 == control.ExitTrafficExit:
		out.Traffic = ipv4
		out.LeftOut = &control.ExitLeftOut{Family: string(kernel.FamilyIPv6), Traffic: ipv6, Reason: unled(report.Leads.IPv6, "IPv6 ")}
	case ipv6 == control.ExitTrafficExit:
		out.Traffic = ipv6
		out.LeftOut = &control.ExitLeftOut{Family: string(kernel.FamilyIPv4), Traffic: ipv4, Reason: unled(report.Leads.IPv4, "IPv4 ")}
	}
	switch {
	case seen.switchLeft:
		// no reconciler runs, so nothing else is left to do, whether the node is up or down
		out.Pending = &control.ExitPending{Step: "kill switch", Error: report.SwitchError}
	case out.Stopped != "":
		out.Pending = &control.ExitPending{Step: "withdrawal"}
		if withdrawn {
			out.Pending.Error = report.OtherError
		}
	case file == nil && steered && !view.owed:
		// a node without the block has nothing left to wait for but its switch
		if report.Switch != "" && report.Switch != kernel.ExitSwitchDeleted {
			out.Pending = &control.ExitPending{Step: "kill switch", Error: cmp.Or(report.SwitchError, out.Switch)}
		}
	case !out.Verified:
		out.Pending = c.waitsFor(seen)
	case file != nil:
		out.Fault = report.OtherError
	}
	// a node that is an exit itself takes no exit the mesh selects, from an overlay address either
	if out.Verified && out.Requested.Kind == control.ExitKindNone && out.Traffic == control.ExitTrafficUplink && out.Own == nil {
		out.Mesh = meshExits(routes, view.requested.table.Assigned(view.cfg.Routes().Announced()), view.cfg.Overlay)
	}
	return out
}

// ownExit is which part of its own traffic a node that is an exit itself sends over the exit it takes, by the range of ports the
// report's pass read, main's routes as the network watch last read them and the host's settings as sysctl reads them
func (c *Client) ownExit(report kernel.ExitReport, sysctl func(string) string) *control.ExitOwn {
	network := c.networkState()
	own := &control.ExitOwn{Ports: report.Ports.String(), Longer: control.ExitLonger{IPv4: network.IPv4.Longer, IPv6: network.IPv6.Longer}}
	// Linux checks by the larger of the two (IN_DEV_RPFILTER), and 2 is the loose check
	own.Strict = max(sysctl("net/ipv4/conf/all/rp_filter"), sysctl("net/ipv4/conf/"+c.Mesh.Name+"/rp_filter")) == "1"
	return own
}

// meshExits is the exit the mesh's own default leads to in each family, from the
// first overlay address of that family in own, the addresses assigned to this
// node, which can lie outside the overlay too. Of a family the mesh covers in
// parts, as by two halves, it is the exit of one part.
// The kernel takes no IPv4 route of a source, so an IPv4 default for sources
// alone leads there only beside one for every source, behind which the mesh's
// own table honors it. Without that the uplink keeps this traffic.
func meshExits(routes []control.Route, own []netip.Prefix, overlay []schema.Prefix) []control.ExitMesh {
	var out []control.ExitMesh
	for _, family := range []kernel.Family{kernel.FamilyIPv4, kernel.FamilyIPv6} {
		at := slices.IndexFunc(own, func(prefix netip.Prefix) bool {
			address := prefix.Addr()
			return address.Is4() == (family == kernel.FamilyIPv4) && schema.InsideOverlay(netip.PrefixFrom(address, address.BitLen()), overlay)
		})
		if at < 0 {
			continue
		}
		source, exit := own[at].Addr(), control.ExitMesh{Family: string(family)}
		var best control.Route
		enters := !source.Is4()
		for _, route := range routes {
			if !learned(route) || route.Destination.Addr().Is4() != source.Is4() || !schema.CapturesTheMachine(route.Destination, overlay) ||
				route.From.IsValid() && !route.From.Contains(source) {
				continue
			}
			enters = enters || !route.From.IsValid()
			// the destination is looked up ahead of the source
			if best.Via == "" || cmp.Or(cmp.Compare(route.Destination.Bits(), best.Destination.Bits()), cmp.Compare(route.From.Bits(), best.From.Bits())) > 0 {
				best = route
			}
		}
		if enters {
			exit.Router, exit.Via = best.RouterID, best.Via
		}
		out = append(out, exit)
	}
	return out
}

// trafficOf is where the host's internet traffic of the family of lead goes by
// report and by what the tun does with it, empty where report does not settle
// that. A route of another program at the exit's key can take the traffic too,
// and so can a rule that did not go or that the last pass did not come to.
// Without cap.exit no route leads to an exit. left says that no report has shown
// all of one gone there. Until then a kill switch or a rule of an earlier run can
// still refuse the traffic, so only a report with the switch deleted and no rule
// that failed settles it.
func trafficOf(exit control.ExitStatus, report kernel.ExitReport, lead kernel.ExitLead, left bool) string {
	off := exit.Applied.Kind == control.ExitKindOff
	carries := !off && exit.Applied.Kind != control.ExitKindNone && exit.Uncarried == ""
	switch {
	case carries && lead == kernel.ExitLeadTUN:
		return control.ExitTrafficExit
	case lead == kernel.ExitLeadTUN, report.Switch == kernel.ExitSwitchHolding, report.Switch == kernel.ExitSwitchPassing:
		return control.ExitTrafficRefused
	case !off && (report.RoutePending != "" || !report.RulesJudged), (!off || left) && report.RuleError != "":
		return ""
	case report.Switch == kernel.ExitSwitchDeleted, off && !left && report.Switch == "":
		return control.ExitTrafficUplink
	}
	return ""
}

func learned(route control.Route) bool { return route.Via != "" && !route.Originated }

func requestedChoice(resolution exitchoice.Resolution, saved *exitchoice.Choice) control.ExitChoice {
	switch resolution.State {
	case "":
		return control.ExitChoice{Kind: control.ExitKindOff}
	case "held":
		if saved == nil {
			return control.ExitChoice{Kind: control.ExitKindUnknown}
		}
		return control.ExitChoice{Kind: saved.Kind, Name: saved.Name, SIDs: saved.SIDs}
	}
	return control.ExitChoice{Kind: resolution.State, Name: resolution.Name, SIDs: resolution.SIDs}
}

// appliedChoice names what steering does with a packet no entry selects. The
// segments of a path that the file has changed since are a list. A tun that
// follows the mesh is auto only where the host's traffic is meant to reach it.
// Of the paths with the same segments, goesOn is named ahead of the others.
func appliedChoice(steering *srv6.SteerTable, file *exitchoice.File, goesOn string, reached bool) control.ExitChoice {
	path := steering.Default()
	switch {
	case path != nil && file != nil:
		for _, name := range slices.Insert(slices.Sorted(maps.Keys(file.Paths)), 0, goesOn) {
			if sids := addresses(file.Paths[name]); slices.Equal(sids, path.Path) {
				return control.ExitChoice{Kind: control.ExitKindPath, Name: name, SIDs: sids}
			}
		}
		fallthrough
	case path != nil:
		return control.ExitChoice{Kind: control.ExitKindList, SIDs: path.Path}
	case steering.RefusesDefault():
		return control.ExitChoice{Kind: control.ExitKindNone}
	case reached:
		return control.ExitChoice{Kind: control.ExitKindAuto}
	case file == nil:
		return control.ExitChoice{Kind: control.ExitKindOff}
	}
	return control.ExitChoice{Kind: control.ExitKindNone}
}

// waitsFor names the first step of the requested exit that is not done, with its
// cause where one is known.
func (c *Client) waitsFor(seen exitReading) *control.ExitPending {
	view, report := seen.view, seen.report
	change, switched := view.change(), view.requested.switched()
	late := c.lateReload.Load()
	reloading := late != nil && (late.State == control.ReloadPending || late.State == control.ReloadRestoring)
	waits := c.exitWaits.Load()
	if !report.Outdated && report.Settles(change, switched) {
		switch {
		case view.owed && !reloading:
			// the tun follows such a report whatever else failed
			pending := &control.ExitPending{Step: "tun"}
			if waits != nil && waits.change == change && waits.drain {
				pending.Error = waits.cause
			}
			return pending
		case report.Doubt:
			return &control.ExitPending{Step: "reconciler", Error: report.OtherError}
		case !report.InPlace(change, switched):
			return &control.ExitPending{Step: "kill switch", Error: cmp.Or(report.SwitchError, string(report.Switch))}
		}
		// Only a reload or a command moves the tun off an exit that is in, and a pending reload alone is told apart.
		if reloading {
			return &control.ExitPending{Step: "reload"}
		}
		return &control.ExitPending{Step: "reload or command"}
	}
	cause := exitCause(exitRead{change: change, report: report}, switched)
	if unstood, ok := strings.CutPrefix(cause, switchUnstood); ok {
		return &control.ExitPending{Step: "kill switch", Error: unstood}
	}
	pending := &control.ExitPending{Step: "reconciler's next pass", Error: cause}
	switch {
	case cause == "" && reloading:
		pending.Step = "reload"
	case cause == "" && waits != nil && waits.change == change && strings.HasPrefix(waits.cause, tableLost):
		pending.Step, pending.Error = "next reload", waits.cause
	case cause == "" && !report.Outdated && (report.Change > change || report.Change == 0 && report.Judged):
		// The pass is over, and what handed its table over is not, as a reload that still waits for the filter. The first of its two tables
		// carries no change.
		pending.Step = "reload or command"
	case cause == "":
	case report.Blocked == change:
		pending.Step = "table"
	case report.RouteError != "" || report.RoutePending != "":
		pending.Step = "routes"
	case report.RuleError != "":
		pending.Step = "rules"
	}
	return pending
}

// uncarried is why the exit the tun steers to carries no family, empty where it
// carries one, where the tun steers to none and where the kernel's rules could
// not be read. path is the tun's, and leads the report's.
func (c *Client) uncarried(exit control.ExitChoice, path *srv6.Policy, leads kernel.ExitLeads, routes []control.Route, overlay []schema.Prefix) string {
	switch exit.Kind {
	case control.ExitKindAuto:
		if !slices.ContainsFunc(routes, func(route control.Route) bool {
			return learned(route) && schema.CapturesTheMachine(route.Destination, overlay)
		}) {
			return "the mesh gives this node no default route"
		}
	case control.ExitKindPath, control.ExitKindList:
		if sid, verdict := kernel.UnresolvedSegment(c.Mesh.Routes, c.Mesh.Segments().Holds, overlay, path.Source, path.Path); sid.IsValid() {
			return sid.String() + ", " + verdict
		}
	default:
		return ""
	}
	switch {
	case leads.Any(kernel.ExitLeadTUN), leads.Any(kernel.ExitLeadUnread):
		return ""
	case leads.IPv4 == leads.IPv6:
		return unled(leads.IPv4, "")
	}
	return unled(leads.IPv4, "IPv4 ") + ", and " + unled(leads.IPv6, "IPv6 ")
}

// unled names the step that keeps the traffic of a family out of the tun. family
// is its name with a space behind it, or empty for both.
func unled(lead kernel.ExitLead, family string) string {
	switch lead {
	case kernel.ExitLeadNoAddress:
		return "the tun holds no " + family + "overlay address"
	case kernel.ExitLeadNoRule:
		return "no rule leads the host's " + family + "traffic to its default route"
	}
	return "no " + family + "default route into the tun is installed"
}

func addresses(sids []schema.Addr) []netip.Addr {
	out := make([]netip.Addr, len(sids))
	for i, sid := range sids {
		out[i] = sid.Addr
	}
	return out
}

func deref(text *string) string {
	if text == nil {
		return ""
	}
	return *text
}
