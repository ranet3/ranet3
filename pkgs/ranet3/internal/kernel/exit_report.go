// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import "strings"

// ExitSwitch is the outcome of the switch step. Its zero value is unknown.
type ExitSwitch string

// ExitReport describes the table in force after a turn settles.
// Blocked and AdoptionError belong to a different table that could not be adopted.
type ExitReport struct {
	Change        uint64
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
	Blocked       uint64
	AdoptionError string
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

// Applied counts a judged route and rule pass even when it needed no writes.
func (r ExitReport) Applied(change uint64) bool {
	return change != 0 && r.Change == change && r.Blocked != change &&
		!r.Stopped && r.Judged && r.RoutesJudged && r.RulesJudged &&
		r.RoutePending == "" && r.RouteError == "" && r.RuleError == ""
}

// Verified requires the caller's independent switch request for change.
func (r ExitReport) Verified(change uint64, asked bool) bool {
	if !r.Applied(change) || !r.AskedKnown || r.Asked != asked ||
		r.OtherError != "" || r.SwitchError != "" {
		return false
	}
	if (r.Blocked == 0) != (r.AdoptionError == "") {
		return false
	}
	if asked {
		return r.Switch == ExitSwitchHolding || r.Switch == ExitSwitchPassing
	}
	return r.Switch == ExitSwitchDeleted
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
	return s.report, s.lastApplied, s.changed, r.finished
}

// Only the loop publishes, after confirmation or restoration.
func (r *Reconciler) publishExit(report ExitReport) {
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
