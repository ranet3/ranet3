// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

type stageStepReread struct {
	*recordingKernel
	fail           error
	missing, extra Rule
	seen           bool
}

func (p *stageStepReread) Rules() ([]Rule, error) {
	if !p.seen && p.rules[main5410(FamilyIPv6)] {
		p.seen = true
		if p.fail != nil {
			return nil, p.fail
		}
		if p.missing != (Rule{}) {
			delete(p.rules, p.missing)
		}
		if p.extra != (Rule{}) {
			p.rules[p.extra] = true
		}
	}
	return p.recordingKernel.Rules()
}

func stageStepStart(t *testing.T) (*Reconciler, *recordingKernel) {
	t.Helper()
	r, k := downHarness(t)
	for _, rule := range downRules(downOverlay) {
		k.rules[rule] = true
	}
	return r, k
}

func stageStepHolds() []Route {
	return []Route{downOverlayHold, {Destination: downOverlay[1].Prefix, Metric: holdMetric, Unreachable: true}}
}

func stageStepReady(t *testing.T, r *Reconciler) *ruleView {
	t.Helper()
	v := r.enterRules(passNetwork{})
	if r.released || !v.staging || len(v.errs) != 0 {
		t.Fatalf("release entry has released %v, staging %v, errors %v", r.released, v.staging, v.errs)
	}
	if done, err := r.applyRoutes(stageStepHolds(), nil, nil, v); !done || err != nil {
		t.Fatalf("overlay holds returned %v, %v", done, err)
	}
	return v
}

func stageStepRelease(t *testing.T, r *Reconciler, k *recordingKernel, extra Rule) {
	t.Helper()
	p := &stageStepReread{recordingKernel: k, extra: extra}
	r.use(p)
	v := stageStepReady(t, r)
	before := len(k.taken())
	done, err := r.applyRules(v, nil, exitView{}, true)
	want := derivedRules(r.table.ID, r.rt.Overlay, nil, exitView{})
	wantDone := extra == (Rule{})
	if !wantDone {
		want = append(want, extra)
	}
	if !p.seen || !r.released || !k.holds(want) || !sameRules(v.rules, want) {
		t.Fatalf("reread %v, released %v, rules %v, view %v, want %v", p.seen, r.released, k.rules, v.rules, want)
	}
	var dropped []Rule
	for _, w := range k.taken()[before:] {
		if w.op == "delete rule" {
			dropped = append(dropped, w.rule)
		}
	}
	if !slices.Equal(dropped, downRules(downOverlay)) {
		t.Fatalf("release deleted %v, want the down pairs in order", dropped)
	}
	if done != wantDone || err != nil {
		t.Fatalf("release returned %v, %v, want %v, nil", done, err, wantDone)
	}
}

func TestExitStepStage(t *testing.T) {
	t.Run("missing hold", func(t *testing.T) {
		r, k := stageStepStart(t)
		busy := errors.New("hold refused")
		k.failAdd[downOverlayHold] = busy
		v := r.enterRules(passNetwork{})
		if done, err := r.applyRoutes(stageStepHolds(), nil, nil, v); !done || !errors.Is(err, busy) || k.has(downOverlayHold) {
			t.Fatalf("failed hold returned %v, %v, routes %v", done, err, k.routes)
		}
		done, err := r.applyRules(v, nil, exitView{}, true)
		want := slices.DeleteFunc(slices.Concat(downRules(downOverlay), v.staged), func(rule Rule) bool { return rule == downOverlayRule })
		if done || err != nil || r.released || !k.holds(want) {
			t.Fatalf("missing hold returned %v, %v, released %v, rules %v, want only %v", done, err, r.released, k.rules, want)
		}
		delete(k.failAdd, downOverlayHold)
		stageStepRelease(t, r, k, Rule{})
	})

	t.Run("repair retires last refusal", func(t *testing.T) {
		r, k := downHarness(t)
		refusal, _ := pairOf(downOverlay[0])
		k.rules[refusal] = true
		busy := errors.New("refusal still busy")
		k.failDel = map[Rule]error{refusal: busy}
		v := r.enterRules(passNetwork{carved: SchemaPrefixes(downOverlay)})
		if !v.staging || len(v.held) != 0 || !v.has(refusal) || !errors.Is(errors.Join(v.errs...), busy) {
			t.Fatalf("entry left %v, held %v, errors %v", v.rules, v.held, v.errs)
		}
		k.failDel = nil
		throws := []Route{{Destination: downOverlay[0].Prefix, Throw: true}, {Destination: downOverlay[1].Prefix, Throw: true}}
		if done, err := r.applyRoutes(throws, nil, nil, v); !done || err != nil {
			t.Fatalf("carved overlay returned %v, %v", done, err)
		}
		before := len(k.taken())
		done, err := r.applyRules(v, nil, exitView{}, true)
		writes := k.taken()[before:]
		if !slices.Contains(writes, kernelWrite{op: "delete rule", rule: refusal}) || v.broken || !k.holds(v.staged) || !sameRules(v.rules, v.staged) {
			t.Fatalf("repair wrote %v, rules %v, view %v, want only %v", writes, k.rules, v.rules, v.staged)
		}
		if done || !errors.Is(err, busy) || r.released {
			t.Fatalf("withheld stage after repair returned %v, %v, released %v", done, err, r.released)
		}
	})

	busy := errors.New("release refused")
	for _, tc := range []struct {
		name      string
		add, list error
		missing   Rule
	}{
		{name: "failed add", add: busy},
		{name: "failed reread", list: busy},
		{name: "missing prerequisite", missing: main5410(FamilyIPv6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := stageStepStart(t)
			p := &stageStepReread{recordingKernel: k, fail: tc.list, missing: tc.missing}
			r.use(p)
			if tc.add != nil {
				k.failAddRule[main5410(FamilyIPv6)] = tc.add
			}
			v := stageStepReady(t, r)
			done, err := r.applyRules(v, nil, exitView{}, true)
			if tc.missing != (Rule{}) {
				if err == nil || err.Error() != "the rules reread after the release's adds lack "+tc.missing.String() {
					t.Fatalf("missing prerequisite returned %v", err)
				}
			} else if !errors.Is(err, busy) {
				t.Fatalf("lost release failure in %v", err)
			}
			writes := k.taken()
			main := main5410(FamilyIPv4)
			put := slices.Index(writes, kernelWrite{op: "add rule", rule: main})
			back := slices.Index(writes, kernelWrite{op: "delete rule", rule: main})
			want := slices.Concat(downRules(downOverlay), v.staged)
			if put < 0 || back <= put || p.seen != (tc.add == nil) || v.broken || !k.holds(want) || !sameRules(v.rules, want) {
				t.Fatalf("take-back wrote %v, reread %v, rules %v, view %v, want %v", writes, p.seen, k.rules, v.rules, want)
			}
			if done || r.released {
				t.Fatalf("take-back returned %v, %v, released %v", done, err, r.released)
			}
			delete(k.failAddRule, main5410(FamilyIPv6))
			stageStepRelease(t, r, k, Rule{})
		})
	}

	t.Run("release", func(t *testing.T) {
		r, k := stageStepStart(t)
		stageStepRelease(t, r, k, Rule{})
	})

	t.Run("extra rule on release reread", func(t *testing.T) {
		r, k := stageStepStart(t)
		extra := Rule{Family: FamilyIPv4, Priority: priorityCatchAll, IIF: linuxLoopback, Table: r.table.ID}
		stageStepRelease(t, r, k, extra)
		v := r.enterRules(passNetwork{})
		before := len(k.taken())
		done, err := r.applyRules(v, nil, exitView{}, true)
		writes := k.taken()[before:]
		if !done || err != nil || !slices.Equal(writes, []kernelWrite{{op: "delete rule", rule: extra}}) || !k.holds(derivedRules(r.table.ID, r.rt.Overlay, nil, exitView{})) {
			t.Fatalf("pruning the extra rule returned %v, %v, writes %v, rules %v", done, err, writes, k.rules)
		}
	})

	for _, tc := range []struct {
		name     string
		route    Route
		deleting bool
	}{
		{"blocked add", Route{Destination: prefix("192.0.2.0/26"), Throw: true}, false},
		{"blocked delete", downOverlayHold, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := stageStepStart(t)
			k.rules[downOverlayRule] = true
			var desired []Route
			if tc.deleting {
				k.routes[tc.route] = true
			} else {
				desired = []Route{tc.route}
			}
			v := r.enterRules(passNetwork{})
			if !v.staging || !v.has(downOverlayRule) || len(v.errs) != 0 {
				t.Fatalf("entry left rules %v, errors %v", v.rules, v.errs)
			}
			busy := errors.New("overlay lookup still busy")
			k.failDel = map[Rule]error{downOverlayRule: busy}
			done, err := r.applyRoutes(desired, nil, nil, v)
			wait := fmt.Sprintf("route %s waits for the next pass, since the lookup of %s at 5110 could not be taken out ahead of it", tc.route, downOverlayRule.To.Prefix)
			if done || err == nil || err.Error() != wait {
				t.Fatalf("blocked route returned %v, %v, want false and %q", done, err, wait)
			}
			if v.broken || !v.has(downOverlayRule) || !k.rules[downOverlayRule] || !errors.Is(errors.Join(v.errs...), busy) {
				t.Fatalf("failed lookup delete left rules %v, errors %v", v.rules, v.errs)
			}
			if adds, dels := k.counts(); adds != 0 || dels != 0 || k.has(tc.route) != tc.deleting || r.installed[tc.route] != tc.deleting {
				t.Fatalf("blocked route had %d adds and %d deletes, routes %v, installed %v", adds, dels, k.routes, r.installed)
			}
			k.failDel = nil
			v = r.enterRules(passNetwork{})
			done, err = r.applyRoutes(desired, nil, nil, v)
			if !done || err != nil || len(v.errs) != 0 || v.has(downOverlayRule) || k.rules[downOverlayRule] {
				t.Fatalf("retry returned %v, %v, rules %v, errors %v", done, err, v.rules, v.errs)
			}
			if adds, dels := k.counts(); adds+dels != 1 || k.has(tc.route) == tc.deleting || r.installed[tc.route] == tc.deleting {
				t.Fatalf("retry had %d adds and %d deletes, routes %v, installed %v", adds, dels, k.routes, r.installed)
			}
		})
	}
}
