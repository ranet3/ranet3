// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"testing"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestExitReportSequence(t *testing.T) {
	type outcome int
	const (
		unapplied outcome = iota
		appliedOnly
		verifiedOff
		verifiedOn
	)

	pbt.Check(t, func(ht *hegel.T) {
		r, _, _ := harness(t, Table{})
		first, second := uint64(1), ^uint64(0)
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			first, second = second, first
		}
		var last uint64
		step := 0
		publish := func(report ExitReport, want outcome, asked bool) {
			step++
			wantApplied := want != unapplied
			if wantApplied {
				last = report.Change
			}
			r.fallbackClear = hegel.Draw(ht, hegel.Booleans())
			r.publishExit(report)
			got, id, _, _ := r.ExitReports()
			report.StillDeleted = report.Switch != "deleted" && !report.Stopped && r.fallbackClear
			if got != report || id != last {
				ht.Fatalf("step %d got %+v and last applied %d, want %+v and %d", step, got, id, report, last)
			}
			if got.Applied(report.Change) != wantApplied {
				ht.Fatalf("step %d want applied %t for %+v", step, wantApplied, report)
			}
			wantVerified := want == verifiedOff
			if asked {
				wantVerified = want == verifiedOn
			}
			if got.Verified(report.Change, asked) != wantVerified {
				ht.Fatalf("step %d asked %t, want verified %t for %+v", step, asked, wantVerified, report)
			}
			for _, other := range []uint64{first, second, last, report.Blocked} {
				if other != report.Change && (got.Applied(other) || got.Verified(other, asked)) {
					ht.Fatalf("step %d accepted change %d for %+v", step, other, report)
				}
			}
		}

		holding := ExitReport{
			Change: first, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Asked: true, Switch: "holding",
		}
		route := holding
		route.RouteError = "route"
		passing := holding
		passing.Switch = "passing"
		lost := holding
		lost.Switch = "not holding"
		deleted := holding
		deleted.Change, deleted.Asked, deleted.Switch = second, false, "deleted"
		pending := deleted
		pending.RoutePending = "missing tun listing"
		damaged := deleted
		damaged.SwitchError = "switch"
		zero := deleted
		zero.Change = 0

		publish(route, unapplied, true)
		publish(holding, verifiedOn, true)
		publish(route, unapplied, true)
		publish(holding, verifiedOn, true)
		publish(lost, appliedOnly, true)
		publish(passing, verifiedOn, true)
		publish(pending, unapplied, false)
		publish(deleted, verifiedOff, true)
		publish(deleted, verifiedOff, false)
		uncleared := deleted
		results := []ExitSwitch{"", "not attempted", "deletion failed", "kept for a newer table", "holding", "passing"}
		uncleared.Switch = results[hegel.Draw(ht, pbt.Spanning(0, len(results)-1))]
		publish(uncleared, appliedOnly, false)
		publish(deleted, verifiedOff, false)
		publish(holding, verifiedOn, false)

		proposal := deleted
		proposal.Blocked, proposal.AdoptionError = second, "adoption"
		publish(proposal, unapplied, false)
		publish(damaged, appliedOnly, false)
		proposal.Blocked = hegel.Draw(ht, hegel.SampledFrom([]uint64{first, 2}))
		publish(proposal, verifiedOff, false)
		publish(zero, unapplied, false)

		unjudged, noRoutes, noRules := holding, holding, holding
		unjudged.Judged = false
		noRoutes.RoutesJudged = false
		noRules.RulesJudged = false
		rule, stopped, other := holding, holding, holding
		rule.RuleError = "rule"
		stopped.Stopped = true
		other.OtherError = "other"
		unknown, missing, orphan := deleted, deleted, deleted
		unknown.AskedKnown = false
		missing.Blocked = 2
		orphan.AdoptionError = "adoption"

		turns := []struct {
			report ExitReport
			want   outcome
		}{
			{holding, verifiedOn}, {passing, verifiedOn}, {deleted, verifiedOff},
			{unjudged, unapplied}, {noRoutes, unapplied}, {noRules, unapplied},
			{route, unapplied}, {rule, unapplied}, {stopped, unapplied}, {pending, unapplied},
			{lost, appliedOnly}, {other, appliedOnly}, {damaged, appliedOnly},
			{unknown, appliedOnly}, {missing, appliedOnly}, {orphan, appliedOnly},
		}
		// Change 2 is reserved for a blocked proposal.
		changes := []uint64{first, second, 3}
		for range hegel.Draw(ht, pbt.Spanning(3, 8)) {
			turn := turns[hegel.Draw(ht, pbt.Spanning(0, len(turns)-1))]
			turn.report.Change = hegel.Draw(ht, hegel.SampledFrom(changes))
			asked := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
			publish(turn.report, turn.want, asked)
		}
	})
}
