// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"maps"
	"testing"
)

// Either child succeeds alone, even at 1x when the original selection failed.
func edgePairRuns(t *testing.T, first, second, base, head string) plan {
	t.Helper()
	script := func(together string) string {
		return groupLog + `n=10
if [ "$3" = -test.benchtime=1x ]; then n=1; fi
print_result() { printf '%s\t%s\t100 ns/op\t0 allocs/op\n' "$1" "$n"; }
case "$2" in
    '-test.bench=` + exactPattern(first) + `') print_result '` + first + `' ;;
    '-test.bench=` + exactPattern(second) + `') print_result '` + second + `' ;;
    *) ` + together + `
        ;;
esac`
	}
	p := scriptedRuns(t, script(base), script(head))
	p.sampleTime, p.samples = groupTime, 3
	return p
}

func checkEdgeCalls(t *testing.T, p plan, v *Verdict, probe string, compared []string, headChecks ...string) {
	t.Helper()
	if v.Compared != len(compared) {
		t.Errorf("compared %d cases, want %d", v.Compared, len(compared))
	}
	for _, c := range v.Cases {
		pairs := 0
		if c.State == stateCompared {
			pairs = p.samples
		}
		if c.Pairs != pairs {
			t.Errorf("%s has %d pairs, want %d", c.Name, c.Pairs, pairs)
		}
	}
	base, head := []string{probe + " 1x 1"}, []string{probe + " 1x 1"}
	for _, pattern := range compared {
		base = append(base, pattern+" 37ms 1")
		for range p.samples {
			base = append(base, pattern+" 10x 1")
			head = append(head, pattern+" 10x 1")
		}
	}
	for _, pattern := range headChecks {
		head = append(head, pattern+" 37ms 1")
	}
	checkGroupCalls(t, p.base, base...)
	checkGroupCalls(t, p.head, head...)
}

func TestExplicitChildrenKeepRepeatedHeadFailure(t *testing.T) {
	const (
		start = "echo BenchmarkBoth\n"
		both  = start + "print_result BenchmarkBoth/x\nprint_result BenchmarkBoth/y\n"
		fail  = "echo '--- FAIL: BenchmarkBoth'\n"
		end   = "echo FAIL\nexit 1\n"
		x     = "^BenchmarkBoth$/^x$"
		y     = "^BenchmarkBoth$/^y$"
	)
	for _, c := range []struct {
		name, head, verdict string
		status              int
	}{
		{"single failure", both + fail, verdictFail, 1},
		{"repeated failures", both + fail + fail, verdictFail, 1},
		{"fresh occurrence", both + fail + start + fail, verdictFail, 1},
		{"children in second occurrence", start + both + fail, verdictFail, 1},
		{"disjoint sibling explains parent", both + "echo '--- FAIL: BenchmarkBoth/other'\n" + fail, verdictPass, 0},
		{"disjoint name", both + "echo '--- FAIL: BenchmarkBothElse'\n", verdictPass, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			names := []string{"BenchmarkBoth/x", "BenchmarkBoth/y"}
			p := edgePairRuns(t, names[0], names[1], both, c.head+end)
			cases, err := p.collectPackage("p", names, "")
			if err != nil {
				t.Fatal(err)
			}
			s := samplesOf(cases...)
			s.SamplesPerArm, s.SampleTime = p.samples, p.sampleTime.String()
			got, v := statesOf(s), verdictOf(t, s)
			want := map[caseName]string{
				{"p", "BenchmarkBoth/x"}: "compared, small set",
				{"p", "BenchmarkBoth/y"}: "compared, small set",
			}
			if c.verdict == verdictFail {
				want[caseName{"p", "BenchmarkBoth"}] = "failed at head, small set"
			}
			if !maps.Equal(got, want) || v.Verdict != c.verdict || exitCode(v.Verdict) != c.status {
				t.Errorf("got %v and %s, want %v and %s with exit %d", got, v.Verdict, want, c.verdict, c.status)
			}
			checkEdgeCalls(t, p, v, x+"|"+y, []string{x, y})
		})
	}
}

func TestRootSkipCannotCompleteInvalidBaseGroup(t *testing.T) {
	const (
		start  = "echo BenchmarkA\n"
		child  = "echo '--- SKIP: BenchmarkA/y'\n"
		parent = "echo '--- SKIP: BenchmarkA'\n"
		fail   = "echo '--- FAIL: BenchmarkA'\necho FAIL\nexit 1\n"
	)
	for _, c := range []struct {
		name, base, head, verdict string
		status                    int
	}{
		{"repeated skip", child + child, child + parent, verdictIncomplete, 2},
		{"repeated skip without parent skip", child + child, child, verdictIncomplete, 2},
		{"unfinished member", child + "echo BenchmarkA/z\n", child + parent, verdictIncomplete, 2},
		{"shared skip", child, child + parent, verdictWarning, 0},
		{"direct root", "", parent, verdictWarning, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scriptedRuns(t, groupLog+start+c.base+fail, groupLog+start+c.head)
			p.rootOnly = map[caseName]bool{{"p", "BenchmarkA"}: true}
			got, v := groupOutcome(t, p)
			root := got[caseName{"p", "BenchmarkA"}]
			valid := root == "failed at base, affected"
			if c.verdict == verdictIncomplete {
				valid = root == "missing, affected" || root == "missing at head, affected"
			}
			n := 1
			if c.base != "" {
				n++
				if got[caseName{"p", "BenchmarkA/y"}] != "needs root, affected" {
					t.Errorf("lost the observed root-only skip in %v", got)
				}
			}
			if !valid || len(got) != n || v.Verdict != c.verdict || exitCode(v.Verdict) != c.status {
				t.Errorf("got %v and %s, want %d cases and %s with exit %d", got, v.Verdict, n, c.verdict, c.status)
			}
			checkEdgeCalls(t, p, v, ".", nil)
		})
	}
}

func TestPropagatedFailureKeepsPreventedChild(t *testing.T) {
	for _, c := range []struct {
		name, parent, pattern, outer string
	}{
		{"top level", "BenchmarkA", "^BenchmarkA$", ""},
		{"nested without outer failure", "BenchmarkA/x", "^BenchmarkA$/^x$", ""},
		{"nested with outer failure", "BenchmarkA/x", "^BenchmarkA$/^x$", "echo '--- FAIL: BenchmarkA'\n"},
	} {
		y, z := c.parent+"/y", c.parent+"/z"
		py, pz := c.pattern+"/^y$", c.pattern+"/^z$"
		seen := "echo " + c.parent + "\nprint_result " + y + "\n"
		if c.parent != "BenchmarkA" {
			seen = "echo BenchmarkA\n" + seen
		}
		base := seen + "echo '--- FAIL: " + c.parent + "'\n" + c.outer + "echo FAIL\nexit 1\n"
		head := seen + "print_result " + z + "\n"
		for _, state := range []string{stateCompared, stateFixtureChanged} {
			t.Run(c.name+"/"+state, func(t *testing.T) {
				p := edgePairRuns(t, y, z, base, head)
				compared := []string{py}
				checks := []string{pz, py + "|" + pz}
				if state == stateFixtureChanged {
					changeGroupFixture(t, p)
					compared = nil
					checks = append(checks, py)
				}
				got, v := groupOutcome(t, p)
				want := map[caseName]string{
					{"p", c.parent}: "failed at base, affected",
					{"p", y}:        state + ", affected",
					{"p", z}:        "failed at base, affected",
				}
				if !maps.Equal(got, want) || v.Verdict != verdictWarning || exitCode(v.Verdict) != 0 {
					t.Errorf("got %v and %s, want %v and warning with exit 0", got, v.Verdict, want)
				}
				checkEdgeCalls(t, p, v, ".", compared, checks...)
			})
		}
	}
}
