// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"maps"
	"slices"
	"strings"
	"sync/atomic"
)

// ExitSwitch is the outcome of the switch step. Its zero value is unknown.
type ExitSwitch string

// ExitReport describes the table in force after a turn settles.
// Blocked and AdoptionError belong to a different table that could not be adopted.
type ExitReport struct {
	Change        uint64
	Outdated      bool // An enable, a disable or Outdate came after its turn began.
	Stopped       bool
	Judged        bool
	RoutesJudged  bool
	RulesJudged   bool
	AskedKnown    bool
	Asked         bool
	Switch        ExitSwitch
	RoutePending  string // First reason route evaluation is incomplete, even if RouteError is set.
	RouteError    string
	RuleError     string
	OtherError    string
	SwitchError   string
	Left          string // Why something of a table refused with ErrUnrestored may still be there.
	Blocked       uint64
	AdoptionError string
	Leads         ExitLeads
	Ports         Ports // The range of the host's new flows, read under an exit on a node that is one itself.
	// Captured is the change of Runtime.Captured the turn read, zero where it
	// may have left a rule or a route of an entry that is not in it.
	Captured uint64
	// StillDeleted says that this turn did not come to delete the switch, and
	// that an earlier one did, with no pass asking for it since.
	StillDeleted bool
	// Doubt says that OtherError leaves the change itself in doubt: the tun's
	// addresses, by which a pass tells the families of an exit, are not read or
	// not as asked, or the peers of a refused or withdrawn table can still be
	// let in.
	Doubt bool
	// Foreign says that this reconciler's own switch is deleted, and that
	// SwitchError tells alone of a switch or a rule of another run, which no
	// pass or stop deletes.
	Foreign bool

	run uint64 // The run state as the turn began.
}

// ExitLead is whether the host's own sends of one family that hold no source
// yet reach the tun, by the routes and rules as the last listings and the writes
// after them left them. Its zero value says that no default route of the family
// into the tun is installed, or on macOS one under interface scope alone.
type ExitLead string

const (
	ExitLeadTUN ExitLead = "into the tun"
	// ExitLeadNoAddress is a default route of a family the tun holds no overlay
	// address of, which the exit leaves out.
	ExitLeadNoAddress ExitLead = "no overlay address"
	ExitLeadNoRule    ExitLead = "no rule"
	ExitLeadUnread    ExitLead = "rules not read"
)

// ExitLeads is the lead of each family.
type ExitLeads struct{ IPv4, IPv6 ExitLead }

// Any reports whether a family's lead is lead.
func (l ExitLeads) Any(lead ExitLead) bool { return l.IPv4 == lead || l.IPv6 == lead }

func (r *Reconciler) exitLeads() ExitLeads {
	met, _ := r.defaultsMet(maps.Keys(r.installed))
	reached := met
	if fib, ok := r.plat.(interface{ unscoped(Route) bool }); ok {
		reached, _ = r.defaultsMet(slices.Values(slices.DeleteFunc(slices.Collect(maps.Keys(r.installed)), func(route Route) bool { return !fib.unscoped(route) })))
	}
	stands := func(family Family, protocol uint8) bool {
		return slices.ContainsFunc(r.standing, func(rule Rule) bool {
			return rule.Family == family && rule.Priority == priorityCatchAll && rule.IIF == linuxLoopback && rule.action == actionLookup && rule.Table == r.table.ID && rule.flow.Proto == protocol
		})
	}
	leads := func(family Family) bool { return stands(family, 0) }
	if r.ownFlows() {
		leads = func(family Family) bool { return stands(family, protocolTCP) && stands(family, protocolUDP) }
	}
	of := func(family Family) ExitLead {
		switch {
		case !met[family]:
			return ""
		case r.rules == nil && reached[family]:
			return ExitLeadTUN
		case r.rules != nil && r.standing == nil:
			return ExitLeadUnread
		case r.rules != nil && leads(family):
			return ExitLeadTUN
		case r.exitStatus != nil && slices.Contains(r.exitStatus.Unaddressed, family):
			return ExitLeadNoAddress
		case r.rules != nil:
			return ExitLeadNoRule
		}
		return ""
	}
	return ExitLeads{IPv4: of(FamilyIPv4), IPv6: of(FamilyIPv6)}
}

func exitFailure(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	if text == "" {
		return "operation failed without an error message"
	}
	return strings.Clone(text)
}

// Ruled says that the pass left the rules of change and no other of the
// reconciler's, whatever became of its routes. It says nothing on a platform
// without rules.
func (r ExitReport) Ruled(change uint64) bool {
	return change != 0 && r.Change == change && r.Blocked != change &&
		!r.Stopped && r.Judged && r.RulesJudged && r.RuleError == ""
}

// Applied counts a judged route and rule pass even when it needed no writes.
func (r ExitReport) Applied(change uint64) bool {
	return r.Ruled(change) && r.RoutesJudged && r.RoutePending == "" && r.RouteError == ""
}

// Settles adds to Applied that a table refused with ErrUnrestored left nothing
// beside the one in force, and that the switch stands where the caller asks for
// it. An OtherError alone does not count against it.
func (r ExitReport) Settles(change uint64, asked bool) bool {
	return r.Applied(change) && r.Left == "" && (!asked || r.Stands())
}

// Stands says that the table in force asked for the switch, and that the pass
// read all of it back as written.
func (r ExitReport) Stands() bool {
	return r.AskedKnown && r.Asked && r.SwitchError == "" &&
		(r.Switch == ExitSwitchHolding || r.Switch == ExitSwitchPassing)
}

// InPlace requires the caller's independent switch request for change. It adds
// to Settles that the switch is gone where none is asked for, and that the
// report leaves nothing of the change in doubt.
func (r ExitReport) InPlace(change uint64, asked bool) bool {
	if !r.Settles(change, asked) || !r.AskedKnown || r.Asked != asked ||
		r.Doubt || r.SwitchError != "" {
		return false
	}
	if (r.Blocked == 0) != (r.AdoptionError == "") {
		return false
	}
	return asked || r.Switch == ExitSwitchDeleted
}

// Verified adds to InPlace that no other step of the turn failed.
func (r ExitReport) Verified(change uint64, asked bool) bool {
	return r.InPlace(change, asked) && r.OtherError == ""
}

// runState says in its low bit that the reconciler is stopped and counts in the
// others, so that a turn reads both at once.
type runState struct{ word atomic.Uint64 }

func runs(word uint64) bool { return word&1 == 0 }

func (s *runState) Load() bool { return runs(s.word.Load()) }

// Store counts even where on changes nothing.
func (s *runState) Store(on bool) {
	for {
		word := s.word.Load()
		next := (word | 1) + 1
		if !on {
			next++
		}
		if s.word.CompareAndSwap(word, next) {
			return
		}
	}
}

type exitSnapshot struct {
	report      ExitReport
	lastApplied uint64
	changed     chan struct{}
}

// ExitReports returns the latest settled turn and the last change applied,
// which survives a failed retry. Read again when changed closes.
// Run closes finished even if no turn ran.
func (r *Reconciler) ExitReports() (report ExitReport, lastApplied uint64, changed, finished <-chan struct{}) {
	s := r.exitReports.Load()
	report = s.report
	report.Outdated, report.run = report.run != r.enabled.word.Load(), 0
	return report, s.lastApplied, s.changed, r.finished
}

// Outdate has a new turn report on the table in force. A caller asks for it
// where the last report can be older than a table that was refused.
func (r *Reconciler) Outdate() {
	r.enabled.word.Add(2)
	r.wakeReload()
}

// stoppedReport is a stopped reconciler's, whose withdrawal answered err. A
// switch or a rule of another run that may still refuse the host's traffic is the
// state of the switch there and no error, so no retry is due for it.
func (r *Reconciler) stoppedReport(err error) ExitReport {
	report := ExitReport{Stopped: true, OtherError: exitFailure(err), SwitchError: r.refusalsLeft}
	if report.SwitchError != "" {
		report.Switch = ExitSwitchDeletionFailed
	}
	return report
}

// Only the loop publishes, after confirmation or restoration.
func (r *Reconciler) publishExit(report ExitReport) {
	report.Leads = r.exitLeads()
	report.StillDeleted = report.Switch != ExitSwitchDeleted && !report.Stopped && r.fallbackClear && r.refusalsLeft == ""
	report.Foreign = report.Switch == ExitSwitchDeletionFailed && r.refusalForeign
	previous := r.exitReports.Load()
	next := &exitSnapshot{
		report:      report,
		lastApplied: previous.lastApplied,
		changed:     make(chan struct{}),
	}
	if report.Applied(report.Change) {
		next.lastApplied = report.Change
	}
	r.exitReports.Store(next)
	close(previous.changed)
}
