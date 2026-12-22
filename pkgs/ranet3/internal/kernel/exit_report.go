// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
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

	run uint64 // The run state as the turn began.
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

// Verified requires the caller's independent switch request for change.
func (r ExitReport) Verified(change uint64, asked bool) bool {
	if !r.Settles(change, asked) || !r.AskedKnown || r.Asked != asked ||
		r.OtherError != "" || r.SwitchError != "" {
		return false
	}
	if (r.Blocked == 0) != (r.AdoptionError == "") {
		return false
	}
	return asked || r.Switch == ExitSwitchDeleted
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
	r.signalReload()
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
