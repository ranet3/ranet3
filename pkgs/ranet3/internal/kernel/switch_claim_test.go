// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// Whichever read of the mark fails in the first pass of a start that asks for no switch, that pass deletes no chain of a killed run's
// switch while a rule of it stands, since a later start takes a switch by the mark of its chains alone. So where this process ends
// behind that pass without a stop, the next start takes the chains and the rules.
func TestStartPastAFailedReadOfTheMarkLeavesNoRuleWithoutTheChains(t *testing.T) {
	unread := errors.New("the read of the mark fails for the test")
	for _, c := range []struct {
		name string
		mode *ExitMode
		// down has the start find the down set of a stop beside the switch
		down bool
	}{
		{name: "direct egress", mode: &ExitMode{Fallback: FallbackUplink}},
		{name: "no exit"},
		{name: "direct egress out of the down set", mode: &ExitMode{Fallback: FallbackUplink}, down: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			for n := 1; ; n++ {
				r, k := managedHarness(t, c.mode, false)
				if c.down {
					for _, rule := range r.downSet() {
						k.rules[rule] = true
					}
				}
				k.failClaim, k.mends, k.spared = unread, 1, n-1
				report, _ := r.reconcileTurn()
				r.letSwitchGo()
				if k.failClaim != nil {
					if n < 4 {
						t.Errorf("the pass read the mark %d times, want it read ahead of the rules as well", n-1)
					}
					return
				}
				if left := k.switchRulesHeld(); len(left) != 0 && k.fallback == nil {
					t.Errorf("the pass whose read %d failed deleted the chains beside the rules %v and reports the switch %q, want the chains kept", n, left, report.Switch)
				}
				// this process ends there without a stop, and the next start finds what stands
				k.managed = false
				next := newReconciler(r.table, r.rt, r.table.Assigned(nil), netstack.NewRouteTable(), k)
				if err := passOf(next); err != nil {
					t.Errorf("the next start behind the failed read %d: %v", n, err)
				}
				if left := k.switchRulesHeld(); k.fallback != nil || len(left) != 0 {
					t.Errorf("the next start behind the failed read %d left the chains %v and the rules %v, want neither", n, k.fallback != nil, left)
				}
			}
		})
	}
}

// Of a switch half deleted by hand the next start that asks for none takes the chains without their rules, and leaves the rules without
// their chains, which go on refusing the host. So the commands of a warning delete the rules first (tellUnread).
func TestStartTakesChainsWithoutRulesAndNoRulesWithoutChains(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool { return isSwitchRule(rule) })
	if err := passOf(r); err != nil || k.fallback != nil {
		t.Errorf("the start beside the chains alone returned %v and left the chains %t, want them gone", err, k.fallback != nil)
	}
	r, k = managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	k.fallback = nil
	if err := passOf(r); err != nil || k.stands() != len(standingSwitch) {
		t.Errorf("the start beside the rules alone returned %v and left %d of them, want all %d", err, k.stands(), len(standingSwitch))
	}
}

// warnsOfLeft is the warning with the commands for a switch that a pass leaves
const warnsOfLeft = "kernel could not delete a kill switch an earlier instance may have left"

// A start that asks for no switch and whose every claim fails leaves the host refused by a killed run's switch, so its report names the
// switch with the cause, and from the second failed pass on one warning for each cause gives the commands for the rules and for the chains
// behind them. Where the first of those alone ran, the next start still takes the chains, as it takes no rule without them. The first claim
// that comes good takes both.
func TestStartWhoseEveryClaimFailsSaysWhyOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		mode *ExitMode
		// unlisted has the rules not list either
		unlisted bool
		commands string
	}{
		{name: "direct egress", mode: &ExitMode{Fallback: FallbackUplink}, commands: ruleCommands},
		{name: "no exit", commands: ruleCommands},
		{name: "direct egress with no listing of the rules", mode: &ExitMode{Fallback: FallbackUplink}, unlisted: true, commands: unlistedRules(DefaultProtocol)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, c.mode, false)
			said := logged(t)
			if c.unlisted {
				k.failRules = errUnlisted
			}
			for n, cause := range []error{errors.New("the first cause for the test"), errors.New("the second cause for the test")} {
				k.failClaim = cause
				for pass := range 3 {
					report, err := r.reconcileTurn()
					r.letSwitchGo()
					if !errors.Is(err, cause) {
						t.Errorf("pass %d behind %q returned %v, want that cause", pass, cause, err)
					}
					if k.fallback == nil || k.stands() != len(standingSwitch) {
						t.Fatalf("pass %d behind %q left the chains %t and %d of the rules, want the switch whole", pass, cause, k.fallback != nil, k.stands())
					}
					if !strings.Contains(report.SwitchError, cause.Error()) || !strings.Contains(report.SwitchError, fakeTableForm.where) {
						t.Errorf("pass %d behind %q reports the switch %q with the error %q, want the error to name the switch and the cause", pass, cause, report.Switch, report.SwitchError)
					}
					if report.Switch != "" {
						t.Errorf("pass %d behind %q reports the switch %q, want no word of a delete it did not try", pass, cause, report.Switch)
					}
					want := n + 1
					if n == 0 && pass == 0 {
						want = 0
					}
					if got := strings.Count(said.String(), warnsOfLeft); got != want {
						t.Errorf("pass %d behind %q left %d warnings of the switch, want %d:\n%s", pass, cause, got, want, said)
					}
				}
				if want := c.commands + ", and then " + fakeTableForm.fix; strings.Count(said.String(), want) != n+1 {
					t.Errorf("the warning behind %q does not give the commands %q, the rules ahead of the chains:\n%s", cause, want, said)
				}
			}
			k.failClaim, k.failRules = nil, nil
			report, err := r.reconcileTurn()
			r.letSwitchGo()
			if err != nil || report.Switch != ExitSwitchDeleted || report.SwitchError != "" {
				t.Errorf("the pass whose claim comes good returned %v and reports the switch %q with the error %q, want it deleted", err, report.Switch, report.SwitchError)
			}
			if k.fallback != nil || k.stands() != 0 {
				t.Errorf("the pass whose claim comes good left the chains %t and %d of the rules, want neither", k.fallback != nil, k.stands())
			}
			if got := strings.Count(said.String(), warnsOfLeft); got != 2 {
				t.Errorf("the switch was warned of %d times, want once for each of the two causes:\n%s", got, said)
			}
		})
	}
}

// The first pass whose claim fails logs the cause and reports it at once, and gives no command, since the retry behind it mends a read that
// failed once. The commands come with the retry that fails as well.
func TestFirstFailedClaimIsToldAheadOfTheCommands(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
		said, cause := captureKernelLogs(t), errors.New("the claim fails for the test")
		k.failClaim = cause
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		for warned := range 2 {
			if warned == 1 {
				time.Sleep(3 * minRetryInterval / 2)
			}
			synctest.Wait()
			failed := 0
			for line := range strings.Lines(said.String()) {
				if strings.Contains(line, "kernel reconcile failed, retrying") && strings.Contains(line, cause.Error()) {
					failed++
				}
			}
			if failed != warned+1 {
				t.Errorf("the log names the cause of %d failed passes, want %d:\n%s", failed, warned+1, said)
			}
			if got := strings.Count(said.String(), warnsOfLeft); got != warned {
				t.Errorf("%d failed passes left %d warnings with commands, want %d:\n%s", warned+1, got, warned, said)
			}
			if report, _, _, _ := r.ExitReports(); !strings.Contains(report.SwitchError, cause.Error()) {
				t.Errorf("failed pass %d reports the error %q, want the cause in it", warned+1, report.SwitchError)
			}
		}
		k.failClaim = nil
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the stop behind them returned %v", err)
		}
	})(t)
}

// A claim that comes good ends the row of failed passes. One on each side of it warns of nothing, and a cause the log has warned of is
// warned of again behind two more. The rules do not list, so the pass of that claim leaves the switch standing.
func TestGoodClaimEndsTheRowOfFailedPasses(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	said, cause := logged(t), errors.New("the claim fails for the test")
	k.failRules = errUnlisted
	for pass, step := range []struct {
		fails  bool
		warned int
	}{{true, 0}, {false, 0}, {true, 0}, {true, 1}, {true, 1}, {false, 1}, {true, 1}, {true, 2}, {true, 2}} {
		k.failClaim = nil
		if step.fails {
			k.failClaim = cause
		}
		err := passOf(r)
		r.letSwitchGo()
		if errors.Is(err, cause) != step.fails {
			t.Errorf("pass %d returned %v, want the claim's cause %t", pass, err, step.fails)
		}
		if k.fallback == nil || k.stands() != len(standingSwitch) {
			t.Fatalf("pass %d left the chains %t and %d of the rules, want the switch whole", pass, k.fallback != nil, k.stands())
		}
		if got := strings.Count(said.String(), warnsOfLeft); got != step.warned {
			t.Errorf("pass %d left %d warnings of the switch, want %d:\n%s", pass, got, step.warned, said)
		}
	}
}
