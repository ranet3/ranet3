// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import "testing"

func TestRepeatedRootOnlyBaseGroup(t *testing.T) {
	const (
		start    = "echo BenchmarkA/x\n"
		skip     = "echo '--- SKIP: BenchmarkA/x'\n"
		skipY    = "echo '--- SKIP: BenchmarkA/x/y'\n"
		skipSide = "echo '--- SKIP: BenchmarkA/side'\n"
		fail     = "echo '--- FAIL: BenchmarkA/x'\n"
		end      = "echo FAIL\nexit 1\n"
		repeated = start + skip + start + skipY + skipY
		group    = start + skipY + fail + skipSide
		head     = start + skipY + skip + skipSide
		leftOut  = "needs root, affected"
	)
	for _, c := range []struct {
		name, base, head, child string
		cases                   int
		verdict                 string
		status                  int
	}{
		{"sibling before parent failure", repeated + skipSide + fail, head, leftOut, 3, verdictIncomplete, 2},
		{"sibling after parent failure", repeated + fail + skipSide, head, leftOut, 3, verdictIncomplete, 2},
		{"direct leaf", start + fail + skipSide, start + skip + skipSide, "", 2, verdictWarning, 0},
		{"shared child", group, head, leftOut, 3, verdictWarning, 0},
		{"child after parent skip at head", group, start + skip + skipY + skipSide, leftOut, 3, verdictIncomplete, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scriptedRuns(t, groupLog+c.base+end, groupLog+c.head)
			p.rootOnly = map[caseName]bool{{"p", "BenchmarkA"}: true}
			got, v := groupOutcome(t, p)
			parent := got[caseName{"p", "BenchmarkA/x"}]
			if c.verdict == verdictIncomplete {
				if parent != "missing, affected" && parent != "missing at head, affected" {
					t.Errorf("parent %q, want missing or missing at head in the affected package", parent)
				}
			} else if parent != "failed at base, affected" {
				t.Errorf("parent %q, want failed at base, affected", parent)
			}
			if got[caseName{"p", "BenchmarkA/x/y"}] != c.child || got[caseName{"p", "BenchmarkA/side"}] != leftOut ||
				len(got) != c.cases || len(v.Cases) != c.cases {
				t.Errorf("got %v and %d judgments, want %d cases with y %q and side %q", got, len(v.Cases), c.cases, c.child, leftOut)
			}
			if status := exitCode(v.Verdict); v.Verdict != c.verdict || status != c.status {
				t.Errorf("got %s with exit %d, want %s with exit %d", v.Verdict, status, c.verdict, c.status)
			}
			checkEdgeCalls(t, p, v, ".", nil)
		})
	}
}
