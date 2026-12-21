// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestExitStepBlind(t *testing.T) {
	exit := exitView{on: true, fallback: true, unaddressed: []Family{FamilyIPv4, FamilyIPv6}}
	want := derivedRules(DefaultTable, nil, nil, exit)
	var blind, ordinary []Rule
	for _, rule := range want {
		switch rule.Priority {
		case priorityMeshEnd, priorityUnderlayPastMesh, priorityRefused:
			blind = append(blind, rule)
		default:
			ordinary = append(ordinary, rule)
		}
	}
	n := len(ordinary) - 1
	held, missing := ordinary[:n], ordinary[n:]

	for _, judged := range []bool{true, false} {
		t.Run(fmt.Sprintf("judged=%t", judged), func(t *testing.T) {
			r, k := viewStepHarness(t, held...)
			r.table = r.table.WithMode(&ExitMode{Fallback: FallbackNone})
			last := derivedRules(DefaultTable, nil, nil, exitView{})
			r.derived.Store(&last)
			r.routePass.HeldUnknown = true
			k.failReadAt = 1
			v := r.enterRules(passNetwork{})
			const failure = "list rules: rule dump failed"
			if k.reads != 1 || !v.broken || len(v.errs) != 1 || v.errs[0].Error() != failure {
				t.Fatalf("entry got %d reads, broken %v, errors %v", k.reads, v.broken, v.errs)
			}
			if len(k.writes) != 0 {
				t.Fatalf("entry wrote %v before refuseBlind", k.writes)
			}
			first := v.errs[0]

			r.refuseBlind(v)
			if k.reads != 1 || !v.broken || len(v.rules) != 0 {
				t.Fatalf("blind adds supplied a listing with %d reads, broken %v, view %v", k.reads, v.broken, v.rules)
			}
			if v.failed || v.added != 0 || r.changed || k.dels != 0 {
				t.Fatalf("blind adds got failed %v, added %d, changed %v, deletes %d", v.failed, v.added, r.changed, k.dels)
			}
			blindStepRules(t, "blind attempts", k.writes, blind)
			blindStepRules(t, "landed blind adds", v.blind, blind)
			landed := slices.Concat(held, blind)
			blindStepRules(t, "kernel before reread", k.ordered, landed)

			current := exitView{}
			var adds, retry []Rule
			standing := landed
			owed := []string{"install " + missing[0].String()}
			if judged {
				current, adds, standing = exit, missing, want
				owed = nil
			} else {
				retry = missing
			}
			complete, err := r.applyRules(v, nil, current, judged)
			if k.reads != 2 || v.broken {
				t.Fatalf("after blind adds got %d reads, broken %v, want 2, false", k.reads, v.broken)
			}
			if r.routePass.HeldUnknown || r.routePass.Held != 0 {
				t.Fatalf("successful reread left unknown %v, held %d", r.routePass.HeldUnknown, r.routePass.Held)
			}
			if len(v.errs) != 1 || v.errs[0] != first || !errors.Is(err, first) || err.Error() != failure {
				t.Fatalf("reread lost or changed the first listing error, returned %v, recorded %v", err, v.errs)
			}
			if complete != judged {
				t.Fatalf("applyRules after reread returned complete %v, want %v", complete, judged)
			}
			blindStepRules(t, "all write attempts", k.writes, slices.Concat(blind, adds))
			blindStepRules(t, "kernel after reread", k.ordered, standing)
			blindStepRules(t, "recovered view", v.rules, standing)
			blindStepRules(t, "standing after reread", r.standing, standing)
			if k.dels != 0 || v.failed || v.added != len(adds) || r.changed != judged {
				t.Fatalf("reread got %d deletes, failed %v, added %d, changed %v", k.dels, v.failed, v.added, r.changed)
			}
			if !slices.Equal(r.routePass.Owed, owed) {
				t.Fatalf("reread owes %v, want %v", r.routePass.Owed, owed)
			}
			set := r.derived.Load()
			if judged {
				if set == nil {
					t.Fatal("judged pass lost the derived set")
				}
				blindStepRules(t, "judged set", *set, want)
			} else if set != &last {
				t.Fatal("unjudged pass replaced the last derived set")
			}

			k.failReadAt = 0
			viewStepRetry(t, r, k, exit, retry, slices.Concat(k.ordered, retry))
		})
	}
}

func blindStepRules(t *testing.T, what string, got, want []Rule) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s got %v, want %v", what, got, want)
	}
	for _, rule := range want {
		if !slices.Contains(got, rule) {
			t.Fatalf("%s missing %v in %v", what, rule, got)
		}
	}
}
