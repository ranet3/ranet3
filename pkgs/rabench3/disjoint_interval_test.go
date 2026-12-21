// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"maps"
	"testing"
)

const (
	bothSelected = "BenchmarkBoth\n" +
		"BenchmarkBoth/x\t1\t100 ns/op\t0 allocs/op\n" +
		"BenchmarkBoth/y\t1\t100 ns/op\t0 allocs/op\n"
	bothOther    = "BenchmarkBoth\nBenchmarkBoth/other\t1\t100 ns/op\t0 allocs/op\n"
	outsideStart = "BenchmarkOutside\n"
	bothFail     = "--- FAIL: BenchmarkBoth\n"
)

func TestExplicitChildrenBeforeFailedParent(t *testing.T) {
	t.Run("disjoint", func(t *testing.T) {
		checkExplicitInterval(t, bothSelected+outsideStart+bothOther+bothFail, false)
	})
	t.Run("relevant", func(t *testing.T) {
		checkExplicitInterval(t, bothSelected+bothFail+outsideStart+bothOther, true)
	})
}

func TestExplicitChildrenAfterFailedParent(t *testing.T) {
	t.Run("disjoint", func(t *testing.T) {
		checkExplicitInterval(t, bothOther+bothFail+outsideStart+bothSelected, false)
	})
	t.Run("relevant", func(t *testing.T) {
		checkExplicitInterval(t, bothOther+outsideStart+bothSelected+bothFail, true)
	})
}

func checkExplicitInterval(t *testing.T, probe string, wantParent bool) {
	t.Helper()
	const (
		parent = "BenchmarkBoth"
		other  = "BenchmarkBoth/other"
		x      = "^BenchmarkBoth$/^x$"
		y      = "^BenchmarkBoth$/^y$"
	)
	names := []string{"BenchmarkBoth/x", "BenchmarkBoth/y"}
	head := probe + "FAIL\n"
	out, err := parseOutput([]byte(head), 1)
	if err != nil {
		t.Fatal(err)
	}
	r := newReport(out, nil)
	if r.lines["BenchmarkOutside"].start == 0 || len(r.occurrences[parent]) != 2 {
		t.Errorf("want two occurrences of %s separated by BenchmarkOutside, got %v", parent, r.occurrences)
	}
	if !r.ownFailures[parent] || !r.failedAt(parent) {
		t.Errorf("want an independent failure of %s, got %v", parent, r.ownFailures)
	}
	for _, name := range names {
		if !r.has(name) || r.failedAt(name) {
			t.Errorf("want a successful result for %s", name)
		}
		if got := r.failedParent(parent, name); got != wantParent {
			t.Errorf("failedParent(%q, %q) = %t, want %t", parent, name, got, wantParent)
		}
	}
	if !wantParent && (!r.has(other) || !r.failedParent(parent, other)) {
		t.Errorf("want %s in the failed occurrence of %s", other, parent)
	}

	p := edgePairRuns(t, names[0], names[1], "printf '%s' '"+bothSelected+"'", "printf '%s' '"+head+"'\nexit 1")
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
	verdict, status := verdictPass, 0
	if wantParent {
		want[caseName{"p", parent}] = "failed at head, small set"
		verdict, status = verdictFail, 1
	}
	if !maps.Equal(got, want) || v.Verdict != verdict || exitCode(v.Verdict) != status {
		t.Errorf("got %v and %s, want %v and %s with exit %d", got, v.Verdict, want, verdict, status)
	}
	checkEdgeCalls(t, p, v, x+"|"+y, []string{x, y})
}
