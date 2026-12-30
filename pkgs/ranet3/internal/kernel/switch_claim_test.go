// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"testing"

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
