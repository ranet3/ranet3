// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"testing"
)

func TestExitStepDebt(t *testing.T) {
	down := downRules(downOverlay)
	refusal, lookup := down[0], down[1]
	pair, other := down[:2], down[2:]
	onlyRefusal, onlyLookup := []Rule{refusal}, []Rule{lookup}
	exceptLookup := slices.Concat(onlyRefusal, other)

	for _, c := range []struct {
		name            string
		stage, released bool
		down            []Rule
		fail            Rule
		complete        bool
		deleted, left   []Rule
	}{
		{name: "release/blocked lookup", stage: true, down: down, fail: refusal, deleted: other, left: pair},
		{name: "release/failed lookup", stage: true, down: down, fail: lookup, complete: true, deleted: exceptLookup, left: onlyLookup},
		{name: "owe/blocked lookup", released: true, down: down, fail: refusal, deleted: other, left: pair},
		{name: "owe/failed lookup", released: true, down: down, fail: lookup, complete: true, deleted: exceptLookup, left: onlyLookup},
		{name: "whole/blocked lookup", down: pair, fail: refusal, left: pair},
		{name: "whole/failed refusal alone", down: onlyRefusal, fail: refusal, complete: true, left: onlyRefusal},
		{name: "whole/failed lone lookup", down: onlyLookup, fail: lookup, complete: true, left: onlyLookup},
		{name: "whole/lone lookup", down: onlyLookup, complete: true, deleted: onlyLookup},
		{name: "whole/pair", down: pair, complete: true, deleted: pair},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := downHarness(t)
			running := derivedRules(r.table.ID, r.rt.Overlay, nil, exitView{})
			r.released = c.released
			var late []Rule
			for _, rule := range running {
				if (c.stage || c.released) && rule.Priority == priorityMesh {
					late = append(late, rule)
				} else if !c.stage {
					k.rules[rule] = true
				}
			}
			if (c.stage || c.released) && len(late) == 0 {
				t.Fatal("no late mesh lookup to install")
			}
			for _, rule := range c.down {
				k.rules[rule] = true
			}
			var fault error
			if c.fail != (Rule{}) {
				fault = errors.New("down rule delete failed")
				k.failDel = map[Rule]error{c.fail: fault}
			}

			network := passNetwork{}
			v := r.enterRules(network)
			if v.staging != c.stage || r.released != c.released || v.failed || v.broken {
				t.Fatalf("entry staging = %t, released = %t, errors = %v", v.staging, r.released, v.errs)
			}
			if c.stage {
				want := r.desired(r.src.Snapshot(), network)
				if done, err := r.applyRoutes(want, nil, nil, v); !done || err != nil {
					t.Fatalf("overlay routes complete = %t, error = %v", done, err)
				}
			}

			wantLists := k.ruleLists
			complete, err := r.applyRules(v, nil, exitView{}, true)
			if complete != c.complete || !errors.Is(err, fault) {
				t.Errorf("applyRules returned (%t, %v), want (%t, %v)", complete, err, c.complete, fault)
			}
			if c.stage {
				wantLists++
			}
			if fault != nil {
				wantLists++
				if n := k.met["delete rule "+c.fail.String()]; n != 1 {
					t.Errorf("delete of %s failed %d times, want once", c.fail, n)
				}
			}
			if !r.released || v.broken || k.ruleLists != wantLists {
				t.Errorf("released = %t, broken = %t, rule listings = %d, want true, false, %d", r.released, v.broken, k.ruleLists, wantLists)
			}
			want := slices.Concat(running, c.left)
			if !sameRules(v.rules, want) || !k.holds(want) {
				t.Errorf("view holds %v and kernel holds %v, want %v", v.rules, k.rules, want)
			}
			writes := k.taken()
			before := len(writes)
			if c.stage {
				writes = slices.DeleteFunc(writes, func(w kernelWrite) bool {
					return w.op == "add rule" && w.rule.Priority != priorityMesh
				})
			}
			debtStepWrites(t, writes, c.deleted, late)

			k.failDel = nil
			v = r.enterRules(network)
			complete, err = r.applyRules(v, nil, exitView{}, true)
			if !complete || err != nil || v.broken || !sameRules(v.rules, running) || !k.holds(running) {
				t.Errorf("retry returned (%t, %v), view holds %v and kernel holds %v, want the running rules alone", complete, err, v.rules, k.rules)
			}
			debtStepWrites(t, k.taken()[before:], c.left, nil)
		})
	}
}

func debtStepWrites(t *testing.T, got []kernelWrite, deleted, added []Rule) {
	t.Helper()
	var want []kernelWrite
	for _, rule := range deleted {
		want = append(want, kernelWrite{op: "delete rule", rule: rule})
	}
	for _, rule := range added {
		want = append(want, kernelWrite{op: "add rule", rule: rule})
	}
	if !slices.Equal(got, want) {
		t.Errorf("successful writes = %+v, want %+v", got, want)
	}
}
