// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"testing"
)

func TestExitTurnRetryfields(t *testing.T) {
	check := func(name string, report ExitReport, want bool) {
		t.Run(name+"/unstamped", func(t *testing.T) {
			turnRetryfieldsCheck(t, report, 0, want)
		})
		t.Run(name+"/stamped", func(t *testing.T) {
			turnRetryfieldsCheck(t, report, 1, want)
		})
	}

	clean := ExitReport{Judged: true, RoutesJudged: true, RulesJudged: true, AskedKnown: true}
	check("clean", clean, false)

	missingPass := clean
	missingPass.Judged = false
	check("missing pass judgment", missingPass, true)

	missingRoutes := clean
	missingRoutes.RoutesJudged = false
	check("missing route judgment", missingRoutes, true)

	missingRules := clean
	missingRules.RulesJudged = false
	check("missing rule judgment", missingRules, true)

	pending := clean
	pending.RoutePending = "route pending"
	check("pending route with all judgments", pending, true)

	route := clean
	route.RouteError = "route failed"
	check("route error", route, true)

	rule := clean
	rule.RuleError = "rule failed"
	check("rule error", rule, true)

	sw := clean
	sw.SwitchError = "switch failed"
	check("switch error", sw, true)

	for state, want := range map[ExitSwitch]bool{
		ExitSwitchHolding: false, ExitSwitchPassing: false,
		ExitSwitchNotHolding: true, ExitSwitchNotAttempted: true, ExitSwitchDeleted: true, "": true,
	} {
		asked := clean
		asked.Asked, asked.Switch = true, state
		check("asked for a switch that reads "+cmp.Or(string(state), "nothing"), asked, want)
	}
	unasked := clean
	unasked.Switch = ExitSwitchNotAttempted
	check("no request with a switch not attempted", unasked, false)

	other := clean
	other.OtherError = "cleanup failed"
	check("other error", other, true)

	left := clean
	left.Left = "addresses not read"
	check("something of a refused table left", left, true)

	check("clean stopped", ExitReport{Stopped: true}, false)
	check("failed stopped", ExitReport{Stopped: true, OtherError: "withdrawal failed"}, true)
	check("stopped beside a rule of another run", ExitReport{Stopped: true, Switch: ExitSwitchDeletionFailed, SwitchError: "still refused"}, false)
}

func turnRetryfieldsCheck(t *testing.T, report ExitReport, change uint64, want bool) {
	t.Helper()
	report.Change = change
	if got := passNeedsRetry(report); got != want {
		t.Errorf("passNeedsRetry(%+v) = %t, want %t", report, got, want)
	}
}
