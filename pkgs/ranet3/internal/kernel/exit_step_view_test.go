// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

type viewStepKernel struct {
	*wildcardRules
	writes []Rule
}

func (k *viewStepKernel) AddRule(rule Rule) error {
	k.writes = append(k.writes, rule)
	if err := k.failAddRule[rule]; err != nil {
		return err
	}
	return k.wildcardRules.AddRule(rule)
}

func (k *viewStepKernel) DelRule(rule Rule) error {
	k.writes = append(k.writes, rule)
	return k.wildcardRules.DelRule(rule)
}

func viewStepHarness(t *testing.T, held ...Rule) (*Reconciler, *viewStepKernel) {
	t.Helper()
	r, _, fake := harness(t, Table{ID: DefaultTable})
	k := &viewStepKernel{wildcardRules: &wildcardRules{fakeKernel: fake, ordered: slices.Clone(held)}}
	for _, rule := range held {
		k.rules[rule] = true
	}
	r.use(k)
	r.changed = false
	return r, k
}

type viewStepResult struct {
	complete, changed, broken bool
	reads, deletes            int
	writes, held              []Rule
	failure                   string
}

// viewStepApply runs the rule step on v, compares what it leaves with want and returns its error, which the view does not keep
func viewStepApply(t *testing.T, r *Reconciler, k *viewStepKernel, v *ruleView, exit exitView, judged bool, want viewStepResult) error {
	t.Helper()
	complete, err := r.applyRules(v, nil, exit, judged)
	if complete != want.complete || (err == nil) != (want.failure == "") || err != nil && err.Error() != want.failure {
		t.Fatalf("applyRules returned (%v, %v), want (%v, %q)", complete, err, want.complete, want.failure)
	}
	if k.reads != want.reads || k.dels != want.deletes || !slices.Equal(k.writes, want.writes) || !slices.Equal(k.ordered, want.held) {
		t.Fatalf("got %d reads, %d deletes, writes %v, held %v, want %d, %d, %v, %v", k.reads, k.dels, k.writes, k.ordered, want.reads, want.deletes, want.writes, want.held)
	}
	standing := want.held
	if want.broken {
		standing = nil
	}
	if r.changed != want.changed || r.routePass.HeldUnknown != want.broken || !slices.Equal(r.standing, standing) {
		t.Fatalf("changed %v, unknown %v, standing %v, want %v, %v, %v", r.changed, r.routePass.HeldUnknown, r.standing, want.changed, want.broken, standing)
	}
	if v != nil {
		if v.broken != want.broken || !v.broken && !slices.Equal(v.rules, want.held) {
			t.Fatalf("broken %v, view %v, want %v, %v", v.broken, v.rules, want.broken, want.held)
		}
		if len(v.errs) != 0 {
			t.Fatalf("the view kept %v beside the returned error %v", v.errs, err)
		}
	}
	return err
}

func viewStepRetry(t *testing.T, r *Reconciler, k *viewStepKernel, exit exitView, adds, held []Rule) {
	t.Helper()
	k.reads, k.dels, k.writes = 0, 0, nil
	r.changed = false
	viewStepApply(t, r, k, r.enterRules(passNetwork{}), exit, true, viewStepResult{
		complete: true, changed: len(adds) != 0, reads: 1, writes: adds, held: held,
	})
	if len(r.routePass.Owed) != 0 {
		t.Fatalf("retry still owes %v", r.routePass.Owed)
	}
}

func TestExitStepView(t *testing.T) {
	off := exitView{}
	refusing := exitView{on: true, fallback: true, unaddressed: []Family{FamilyIPv4, FamilyIPv6}}
	want := derivedRules(DefaultTable, nil, nil, off)

	t.Run("absent view", func(t *testing.T) {
		r, k := viewStepHarness(t)
		bare := struct{ platform }{k}
		for _, tc := range []struct {
			name     string
			plat     platform
			bound    ruler
			complete bool
		}{
			{"optional", bare, nil, true},
			{"nil platform", nil, nil, false},
			{"missing view", k, k, false},
			{"unbound ruler", k, nil, false},
			{"stray ruler", bare, k, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r.use(tc.plat)
				r.rules = tc.bound
				var v *ruleView
				if r.rules == nil {
					v = r.enterRules(passNetwork{})
				}
				if v != nil {
					t.Fatal("got a view without a bound ruler")
				}
				for _, judged := range []bool{true, false} {
					viewStepApply(t, r, k, v, off, judged, viewStepResult{complete: tc.complete})
				}
			})
		}
		r.use(k)
		viewStepRetry(t, r, k, off, want, want)
	})

	for _, missing := range []int{0, 1} {
		t.Run(fmt.Sprintf("unjudged missing=%d", missing), func(t *testing.T) {
			last := derivedRules(DefaultTable, nil, nil, refusing)
			held := last[:len(last)-missing]
			r, k := viewStepHarness(t, held...)
			r.derived.Store(&last)
			viewStepApply(t, r, k, r.enterRules(passNetwork{}), off, false, viewStepResult{reads: 1, held: held})
			if r.derived.Load() != &last || len(r.routePass.Owed) != missing {
				t.Fatalf("unjudged pass lost the last set or its debts, owed %v", r.routePass.Owed)
			}
			viewStepRetry(t, r, k, refusing, last[len(held):], last)
		})
	}

	const listFailure = "list rules: rule dump failed"
	t.Run("entry listing recovers", func(t *testing.T) {
		r, k := viewStepHarness(t)
		k.failReadAt = 1
		v := r.enterRules(passNetwork{})
		if !v.broken || len(v.errs) != 1 {
			t.Fatalf("entry broken %v, errors %v", v.broken, v.errs)
		}
		first := v.errs[0]
		err := viewStepApply(t, r, k, v, off, true, viewStepResult{
			complete: true, changed: true, reads: 2, writes: want, held: want, failure: listFailure,
		})
		if !errors.Is(err, first) {
			t.Fatalf("reread lost the original listing error %v", first)
		}
		k.failReadAt = 0
		viewStepRetry(t, r, k, off, nil, want)
	})

	for _, blind := range []bool{false, true} {
		run := func(t *testing.T, failed Rule) {
			r, k := viewStepHarness(t)
			var mode *ExitMode
			exit := off
			if blind {
				mode = &ExitMode{Fallback: FallbackNone}
				exit = refusing
			}
			r.table = r.table.WithMode(mode)
			r.standing = slices.Clone(want)
			r.derived.Store(&want)
			k.failReadAt = 1
			v := r.enterRules(passNetwork{})
			if !v.broken || len(v.errs) != 1 {
				t.Fatalf("entry broken %v, errors %v", v.broken, v.errs)
			}
			first := v.errs[0]
			var writes, landed, missing []Rule
			for _, rule := range derivedRules(DefaultTable, nil, nil, exit) {
				if blind && (rule.Priority == priorityMeshEnd || rule.Priority == priorityUnderlayPastMesh || rule.Priority == priorityRefused) {
					writes = append(writes, rule)
					if rule != failed {
						landed = append(landed, rule)
						continue
					}
				}
				missing = append(missing, rule)
			}
			busy := errors.New("rule busy")
			failure := listFailure
			nerrs := 2
			if failed != (Rule{}) {
				k.failAddRule[failed] = busy
				failure += fmt.Sprintf("\nadd rule %s: %v", failed, busy)
				nerrs++
			}
			r.refuseBlind(v)
			if k.reads != 1 || !v.broken || v.failed {
				t.Fatalf("after refuseBlind got %d reads, broken %v, failed %v, want 1, true, false", k.reads, v.broken, v.failed)
			}
			if !slices.Equal(k.writes, writes) || !slices.Equal(v.blind, landed) {
				t.Fatalf("refuseBlind attempted %v, landed %v, want %v, %v", k.writes, v.blind, writes, landed)
			}
			if blind {
				for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
					refusal := Rule{Family: family, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
					if got, want := v.stands(refusal), refusal != failed; got != want {
						t.Fatalf("blind refusal %v stood %v, want %v, landed %v", refusal, got, want, landed)
					}
				}
			}
			k.failReadAt = 2
			err := viewStepApply(t, r, k, v, exit, true, viewStepResult{
				broken: true, reads: 2, writes: writes, held: landed, failure: failure + "\n" + listFailure,
			})
			causes := err.(interface{ Unwrap() []error }).Unwrap()
			if r.derived.Load() != &want || len(causes) != nerrs || causes[0] != first || causes[nerrs-1] == first || !slices.Equal(v.blind, landed) {
				t.Fatalf("unresolved view derived rules or changed errors %v or blind writes %v", causes, v.blind)
			}
			if failed != (Rule{}) {
				if !errors.Is(causes[1], busy) {
					t.Fatalf("failed blind add lost its cause in %v", causes)
				}
				delete(k.failAddRule, failed)
			}
			k.failReadAt = 0
			viewStepRetry(t, r, k, exit, missing, slices.Concat(landed, missing))
		}
		t.Run(fmt.Sprintf("unresolved listing blind=%t", blind), func(t *testing.T) {
			run(t, Rule{})
		})
		if blind {
			t.Run("unresolved listing failed blind refusal", func(t *testing.T) {
				run(t, Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable})
			})
		}
	}

	t.Run("duplicate wanted rule", func(t *testing.T) {
		held := append(slices.Clone(want), want[0])
		r, k := viewStepHarness(t, held...)
		viewStepApply(t, r, k, r.enterRules(passNetwork{}), off, true, viewStepResult{
			complete: true, reads: 1, held: held,
		})
	})

	refusal, lookup := pairOf(prefixes(prefix("192.0.2.0/25"))[0])
	for _, tc := range []struct {
		name string
		back Rule
	}{
		{"ordinary convergence", Rule{}},
		{"lookup on prune reread", lookup},
		{"refusal on prune reread", refusal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale := Rule{Family: FamilyIPv4, Table: DefaultTable, Priority: 5500}
			r, k := viewStepHarness(t, append([]Rule{stale}, want[1:]...)...)
			v := r.enterRules(passNetwork{})
			held := slices.Clone(want[1:])
			if tc.back != (Rule{}) {
				k.ordered = append(k.ordered, tc.back)
				k.rules[tc.back] = true
				held = append(held, tc.back)
			}
			held = append(held, want[0])
			viewStepApply(t, r, k, v, off, true, viewStepResult{
				complete: tc.back == (Rule{}), changed: true, reads: 2, deletes: 1,
				writes: []Rule{stale, want[0]}, held: held,
			})
			if tc.back == lookup && (r.routePass.Held != 0 || len(r.routePass.Owed) != 0) {
				t.Fatalf("lone lookup counted as held or owed, got %d and %v", r.routePass.Held, r.routePass.Owed)
			}
			if tc.back != (Rule{}) {
				if err := k.wildcardRules.DelRule(tc.back); err != nil {
					t.Fatal(err)
				}
			}
			viewStepRetry(t, r, k, off, nil, slices.Concat(want[1:], want[:1]))
		})
	}

	for _, broken := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed add broken=%t", broken), func(t *testing.T) {
			r, k := viewStepHarness(t)
			busy := errors.New("rule busy")
			k.failAddRule[want[1]] = busy
			attempts, held, retry := want, slices.Concat(want[:1], want[2:]), want[1:2]
			failure := fmt.Sprintf("add rule %s: %v", want[1], busy)
			if broken {
				k.failReadAt = 2
				attempts, held, retry = want[:2], want[:1], want[1:]
				failure += "\n" + listFailure
			}
			v := r.enterRules(passNetwork{})
			err := viewStepApply(t, r, k, v, off, true, viewStepResult{
				complete: !broken, changed: true, broken: broken, reads: 2,
				writes: attempts, held: held, failure: failure,
			})
			if !v.failed || !errors.Is(err, busy) {
				t.Fatalf("failed add lost its cause in %v", err)
			}
			delete(k.failAddRule, want[1])
			k.failReadAt = 0
			viewStepRetry(t, r, k, off, retry, slices.Concat(held, retry))
		})
	}
}
