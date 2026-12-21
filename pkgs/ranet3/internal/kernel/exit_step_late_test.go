// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"testing"
)

type lateStepKernel struct {
	*recordingKernel
	beforeFailure, afterFailure [][]Rule
}

func (p *lateStepKernel) Rules() ([]Rule, error) {
	rules, err := p.recordingKernel.Rules()
	if err == nil {
		if len(p.met) == 0 {
			p.beforeFailure = append(p.beforeFailure, slices.Clone(rules))
		} else {
			p.afterFailure = append(p.afterFailure, slices.Clone(rules))
		}
	}
	return rules, err
}

func TestExitStepLate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		released bool
	}{
		{"owe", true},
		{"release", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := downHarness(t)
			p := &lateStepKernel{recordingKernel: k}
			r.use(p)
			running := derivedRules(r.table.ID, r.rt.Overlay, nil, exitView{})
			late := inStep(running, stepLate, r.refuses())
			i := slices.IndexFunc(late, func(rule Rule) bool {
				return rule.Priority == priorityMesh && rule.Family == FamilyIPv4
			})
			if i < 0 || !slices.ContainsFunc(late[i+1:], func(rule Rule) bool {
				return rule.Priority == priorityMesh && rule.Family == FamilyIPv6
			}) {
				t.Fatalf("want an IPv4 mesh lookup followed by an IPv6 mesh lookup, got %v", late)
			}
			missing := late[i]
			added := slices.Concat(late[:i], late[i+1:])
			ready := slices.DeleteFunc(slices.Clone(running), func(rule Rule) bool {
				return slices.Contains(late, rule)
			})
			down := downRules(downOverlay)
			for _, rule := range down {
				k.rules[rule] = true
			}
			var v *ruleView
			if tc.released {
				r.released = true
				for _, rule := range ready {
					k.rules[rule] = true
				}
				v = r.enterRules(passNetwork{})
				if v.staging || !r.released || len(v.errs) != 0 || !sameRules(v.rules, slices.Concat(down, ready)) {
					t.Fatalf("owe entry has staging %t, released %t, rules %v, errors %v", v.staging, r.released, v.rules, v.errs)
				}
			} else {
				v = stageStepReady(t, r)
			}

			p.beforeFailure = nil
			fault := errors.New("mesh lookup refused")
			k.failAddRule[missing] = fault
			done, err := r.applyRules(v, nil, exitView{}, true)
			if !done {
				t.Errorf("completed down deletions and a failed late add returned false")
			}
			if !errors.Is(err, fault) {
				t.Errorf("late add lost its original error, got %v", err)
			}
			if n := k.met["add rule "+missing.String()]; n != 1 {
				t.Errorf("add of %s failed %d times, want once", missing, n)
			}
			if tc.released {
				if len(p.beforeFailure) != 0 {
					t.Errorf("owe reread rules before the failed add, got %v", p.beforeFailure)
				}
			} else if len(p.beforeFailure) != 1 || !sameRules(p.beforeFailure[0], slices.Concat(down, ready)) {
				t.Errorf("commit reread = %v, want the prerequisites and both down pairs", p.beforeFailure)
			}
			atFailure := slices.Concat(ready, late[:i])
			if len(p.afterFailure) != 1 || !sameRules(p.afterFailure[0], atFailure) {
				t.Errorf("reread after failed add = %v, want %v", p.afterFailure, atFailure)
			}
			if !r.released || !v.failed || v.broken {
				t.Errorf("after late add released = %t, failed = %t, broken = %t", r.released, v.failed, v.broken)
			}
			want := slices.Concat(ready, added)
			if !sameRules(v.rules, want) || !k.holds(want) {
				t.Errorf("late add left view %v and kernel %v, want all but %s", v.rules, k.rules, missing)
			}
			writes := k.taken()
			before := len(writes)
			if !tc.released {
				writes = slices.DeleteFunc(writes, func(w kernelWrite) bool {
					return w.op == "add rule" && slices.Contains(ready, w.rule)
				})
			}
			debtStepWrites(t, writes, down, added)

			delete(k.failAddRule, missing)
			v = r.enterRules(passNetwork{})
			done, err = r.applyRules(v, nil, exitView{}, true)
			if !done || err != nil || v.failed || v.broken || !r.released {
				t.Errorf("retry returned (%t, %v), failed %t, broken %t, released %t", done, err, v.failed, v.broken, r.released)
			}
			if !sameRules(v.rules, running) || !k.holds(running) {
				t.Errorf("retry left view %v and kernel %v, want %v", v.rules, k.rules, running)
			}
			debtStepWrites(t, k.taken()[before:], nil, []Rule{missing})
		})
	}
}
