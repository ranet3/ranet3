// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func groupOutcome(t *testing.T, p plan) (map[caseName]string, *Verdict) {
	t.Helper()
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	s.SamplesPerArm, s.SampleTime = p.samples, p.sampleTime.String()
	return statesOf(s), verdictOf(t, s)
}

func TestHeadFailureAfterChildResult(t *testing.T) {
	const (
		good   = groupStart + groupY
		parent = "echo '--- FAIL: BenchmarkA/x.1'\n"
		child  = "echo '--- FAIL: BenchmarkA/x.1/y+1'\n"
		end    = "echo FAIL\nexit 1\n"
	)
	for _, c := range []struct {
		name, head, parent, child, verdict string
		status                             int
	}{
		{"clean probe", good, "", "compared, affected", verdictPass, 0},
		{"child explains parent", groupStart + child + groupFail, "", "failed at head, affected", verdictFail, 1},
		{"parent alone fails", good + groupFail, "failed at head, affected", "compared, affected", verdictFail, 1},
		{"child fails after parent", good + parent + child + end, "failed at head, affected", "failed at head, affected", verdictFail, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := jointRuns(t, groupOther+good, groupOther+c.head, "exit 3")
			got, v := groupOutcome(t, p)
			x, y := got[caseName{"p", "BenchmarkA/x.1"}], got[caseName{"p", "BenchmarkA/x.1/y+1"}]
			// A failure of y after x ended cannot explain the failure of x.
			if x != c.parent || v.Verdict != c.verdict || exitCode(v.Verdict) != c.status {
				t.Errorf("got %v and %s, want parent %q and %s with exit %d", got, v.Verdict, c.parent, c.verdict, c.status)
			}
			if y != c.child || got[caseName{"p", "BenchmarkB"}] != "compared, affected" {
				t.Errorf("got %v, want child %q and BenchmarkB compared", got, c.child)
			}
		})
	}
}

func TestInterruptedStartAfterPropagatedFailure(t *testing.T) {
	const (
		start      = "echo BenchmarkA/x\n"
		propagated = start + "echo '--- FAIL: BenchmarkA/x/y'\necho '--- FAIL: BenchmarkA/x'\n"
		head       = "printf 'BenchmarkA/x/y\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
	)
	for _, c := range []struct {
		name, next, parent, verdict string
		status                      int
	}{
		{"propagated only", "", "", verdictWarning, 0},
		{"interrupted second start", start, "missing at head, affected", verdictIncomplete, 2},
		{"both failures explained", propagated, "", verdictWarning, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scriptedRuns(t, groupLog+propagated+c.next+"exit 1\n", groupLog+head)
			p.sampleTime = groupTime
			got, v := groupOutcome(t, p)
			want := map[caseName]string{
				{"p", "BenchmarkA/x/y"}: "failed at base, affected",
			}
			if c.parent != "" {
				want[caseName{"p", "BenchmarkA/x"}] = c.parent
			}
			if !maps.Equal(got, want) || v.Compared != 0 || v.Verdict != c.verdict || exitCode(v.Verdict) != c.status {
				t.Errorf("got %v and %s, want %v and %s with exit %d", got, v.Verdict, want, c.verdict, c.status)
			}
			checkGroupCalls(t, p.base, ". 1x 1")
			checkGroupCalls(t, p.head, ". 1x 1", "^BenchmarkA$/^x$/^y$ 37ms 1")
		})
	}
}

func TestRootSkipDoesNotSupplyMissingChild(t *testing.T) {
	const (
		y      = "echo '--- SKIP: BenchmarkA/x.1/y'\n"
		z      = "echo '--- SKIP: BenchmarkA/x.1/z'\n"
		parent = "echo '--- SKIP: BenchmarkA/x.1'\n"
		base   = groupStart + y + z + groupFail
	)
	for _, c := range []struct {
		name, afterY, z, verdict string
		status                   int
	}{
		{"both observed", z + parent, "needs root, affected", verdictWarning, 0},
		{"absent without parent skip", "", "missing at head, affected", verdictIncomplete, 2},
		{"absent with parent skip", parent, "missing at head, affected", verdictIncomplete, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scriptedRuns(t, groupLog+base, groupLog+groupStart+y+c.afterY)
			p.rootOnly = map[caseName]bool{{"p", "BenchmarkA"}: true}
			got, v := groupOutcome(t, p)
			want := map[caseName]string{
				{"p", "BenchmarkA/x.1"}:   "failed at base, affected",
				{"p", "BenchmarkA/x.1/y"}: "needs root, affected",
				{"p", "BenchmarkA/x.1/z"}: c.z,
			}
			if !maps.Equal(got, want) || v.Compared != 0 || v.Verdict != c.verdict || exitCode(v.Verdict) != c.status {
				t.Errorf("got %v and %s, want %v and %s with exit %d", got, v.Verdict, want, c.verdict, c.status)
			}
			checkGroupCalls(t, p.base, ". 1x 1")
			checkGroupCalls(t, p.head, ". 1x 1")
		})
	}
}

func changeGroupFixture(t *testing.T, p plan) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(p.head.src.dir, "p", "extra_test.go"), []byte("package p\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestJointResultWithoutIterationCount(t *testing.T) {
	const (
		good      = groupY + groupZ
		members   = groupStart + good
		truncated = "printf 'BenchmarkOther\\t\\n'\n"
		metrics   = "BenchmarkOther\t\t100 ns/op\t0 allocs/op"
		plausible = "BenchmarkOther\t\t10\t100 ns/op\t0 allocs/op"
	)
	t.Run("empty count is refused", func(t *testing.T) {
		// A valid extra result would also leave the joint check incomplete.
		for _, row := range []string{metrics, plausible} {
			out, err := parseOutput([]byte(row+"\n"), 1)
			if err == nil || !slices.Equal(out.refused, []string{"BenchmarkOther"}) ||
				len(out.results) != 0 || len(out.skipped) != 0 {
				t.Errorf("%q gave %+v and %v, want only a refusal of BenchmarkOther", row, out, err)
			}
		}
	})
	for _, c := range []struct {
		name, extra, parent, verdict string
		status                       int
	}{
		{"complete", "", stateFailedAtBase, verdictWarning, 0},
		{"diagnostic without tab", "echo 'BenchmarkOther setup complete'\n", stateFailedAtBase, verdictWarning, 0},
		{"tab without count", truncated, stateMissing, verdictIncomplete, 2},
		{"metrics without count", "echo '" + metrics + "'\n", stateMissing, verdictIncomplete, 2},
		{"plausible count after empty field", "echo '" + plausible + "'\n", stateMissing, verdictIncomplete, 2},
		{"failure after truncated row", truncated + groupFail, stateFailedAtBoth, verdictFail, 1},
		{"failure after empty count", "echo '" + metrics + "'\necho '--- FAIL: BenchmarkA/x.1'\n", stateFailedAtBoth, verdictFail, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := jointRuns(t, members+groupFail, members, good+c.extra)
			changeGroupFixture(t, p)
			got, v := groupOutcome(t, p)
			want := map[caseName]string{
				{"p", "BenchmarkA/x.1"}:      c.parent + ", affected",
				{"p", "BenchmarkA/x.1/y+1"}:  "fixture changed, affected",
				{"p", "BenchmarkA/x.1/z(2)"}: "fixture changed, affected",
			}
			if !maps.Equal(got, want) || v.Compared != 0 || v.Verdict != c.verdict || exitCode(v.Verdict) != c.status {
				t.Errorf("got %v and %s, want %v and %s with exit %d", got, v.Verdict, want, c.verdict, c.status)
			}
			checkGroupCalls(t, p.base, ". 1x 1")
			checkGroupCalls(t, p.head, ". 1x 1", patternY+" 37ms 1", patternZ+" 37ms 1", patternYZ+" 37ms 1")
		})
	}
}

func TestJointCheckKeepsNewAndPreventedCasesDistinct(t *testing.T) {
	const (
		base = groupStart + groupY
		head = base + groupZ + groupOther
	)
	for _, c := range []struct {
		name, end, y, z, verdict string
	}{
		{"new child", "", stateCompared, stateNew, verdictPass},
		{"parent failure prevented child", groupFail, stateCompared, stateFailedAtBase, verdictWarning},
		{"new child with changed fixture", "", stateFixtureChanged, stateNew, verdictWarning},
		{"parent failure prevented child with changed fixture", groupFail, stateFixtureChanged, stateFailedAtBase, verdictWarning},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := jointRuns(t, base+c.end, head, groupY+groupZ)
			want := map[caseName]string{
				{"p", "BenchmarkA/x.1/y+1"}:  c.y + ", affected",
				{"p", "BenchmarkA/x.1/z(2)"}: c.z + ", affected",
				{"p", "BenchmarkB"}:          "new at head, affected",
			}
			baseCalls := []string{". 1x 1"}
			headCalls := []string{". 1x 1", patternZ + " 37ms 1", "^BenchmarkB$ 37ms 1"}
			if c.end == groupFail {
				want[caseName{"p", "BenchmarkA/x.1"}] = "failed at base, affected"
				headCalls = append(headCalls, patternYZ+" 37ms 1")
			}
			compared := 0
			if c.y == stateFixtureChanged {
				changeGroupFixture(t, p)
				headCalls = append(headCalls, patternY+" 37ms 1")
			} else {
				compared = 1
				baseCalls = append(baseCalls, patternY+" 37ms 1")
				for range p.samples {
					baseCalls = append(baseCalls, patternY+" 10x 1")
					headCalls = append(headCalls, patternY+" 10x 1")
				}
			}
			got, v := groupOutcome(t, p)
			if !maps.Equal(got, want) || v.Compared != compared || v.Verdict != c.verdict || exitCode(v.Verdict) != 0 {
				t.Errorf("got %v and %s with %d compared, want %v and %s with %d compared", got, v.Verdict, v.Compared, want, c.verdict, compared)
			}
			checkGroupCalls(t, p.base, baseCalls...)
			checkGroupCalls(t, p.head, headCalls...)
		})
	}
}
