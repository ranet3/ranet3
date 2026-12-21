// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// a verbose run at 1x prints each name alone before its result, and a failure or a skip of a case and of the benchmark it
// runs under, beside lines a benchmark prints itself that start with Benchmark but have no tab after it
const verboseOutput = `goos: linux
goarch: amd64
pkg: ranet3.com/pkgs/ranet3/internal/babel
cpu: AMD EPYC 7763 64-Core Processor
BenchmarkReceiveHello
BenchmarkReceiveHello/neighbors=1
    run_bench_test.go:175: the table holds 8192 prefixes, want 16384
--- FAIL: BenchmarkReceiveHello/neighbors=1
BenchmarkReceiveHello/neighbors=8
BenchmarkFake 1 5 ns/op (raw stdout inside benchmark)
Benchmark setup complete
BenchmarkReceiveHello/neighbors=8-4     	       1	  27727332 ns/op	      80 B/op	       3 allocs/op
--- FAIL: BenchmarkReceiveHello
BenchmarkEmitDump/prefixes=16384-4       	       1	 451881174 ns/op	      1116 refused/op	136113432 B/op	  402520 allocs/op
BenchmarkDispatchToPeers/readers=1/peers=1-4 	 100	 50.5 ns/op	 0.25 dropped%	 0 B/op	 0 allocs/op
BenchmarkFallbackRouteGet
--- SKIP: BenchmarkFallbackRouteGet
    fallback_bench_linux_test.go:312: the table's arms need root on linux
Benchmarking
Benchmarking...
FAIL
`

func TestOutputReadsResultsFailuresAndSkips(t *testing.T) {
	out, err := parseOutput([]byte(verboseOutput), 4)
	if err != nil {
		t.Fatal(err)
	}
	want := output{
		results: []result{
			{"BenchmarkReceiveHello/neighbors=8", 1, map[string]float64{"ns/op": 27727332, "B/op": 80, "allocs/op": 3}},
			{"BenchmarkEmitDump/prefixes=16384", 1, map[string]float64{"ns/op": 451881174, "refused/op": 1116, "B/op": 136113432, "allocs/op": 402520}},
			{"BenchmarkDispatchToPeers/readers=1/peers=1", 100, map[string]float64{"ns/op": 50.5, "dropped%": 0.25, "B/op": 0, "allocs/op": 0}},
		},
		lines: map[string]probeLines{
			"BenchmarkReceiveHello":                      {5, 13},
			"BenchmarkReceiveHello/neighbors=1":          {6, 8},
			"BenchmarkReceiveHello/neighbors=8":          {9, 12},
			"BenchmarkEmitDump/prefixes=16384":           {0, 14},
			"BenchmarkDispatchToPeers/readers=1/peers=1": {0, 15},
			"BenchmarkFallbackRouteGet":                  {16, 17},
		},
		failed:  []string{"BenchmarkReceiveHello/neighbors=1", "BenchmarkReceiveHello"},
		skipped: []string{"BenchmarkFallbackRouteGet"},
	}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("got %+v, want %+v", out, want)
	}
}

// a benchmark prints Benchmarking alone on a line before, in, between and after its subcases. No case and no verdict changes
func TestPrintedWordStartsNoCase(t *testing.T) {
	const (
		compared = stateCompared + ", full set"
		leftOut  = stateLeftOut + ", full set"
		missing  = stateMissing + ", full set"
		atBase   = stateFailedAtBase + ", full set"
		atHead   = stateFailedAtHead + ", full set"
		atBoth   = stateFailedAtBoth + ", full set"
	)
	root := map[caseName]bool{{"p", "BenchmarkA"}: true}
	for name, c := range map[string]struct {
		faults  map[string]string
		root    map[caseName]bool
		want    map[string]string
		verdict string
	}{
		"x fails at base":          {map[string]string{"x": "base"}, nil, map[string]string{"A/x": atBase, "A/y": compared, "Z": compared}, verdictWarning},
		"y fails at base":          {map[string]string{"y": "base"}, nil, map[string]string{"A/x": compared, "A/y": atBase, "Z": compared}, verdictWarning},
		"A fails at base":          {map[string]string{"A": "base"}, nil, map[string]string{"A": atBase, "A/x": atBase, "A/y": atBase, "Z": compared}, verdictWarning},
		"x and A fail at base":     {map[string]string{"x": "base", "A": "base"}, nil, map[string]string{"A/x": atBase, "A/y": atBase, "Z": compared}, verdictWarning},
		"x fails at head":          {map[string]string{"x": "head"}, nil, map[string]string{"A/x": atHead, "A/y": compared, "Z": compared}, verdictFail},
		"y fails at head":          {map[string]string{"y": "head"}, nil, map[string]string{"A/x": compared, "A/y": atHead, "Z": compared}, verdictFail},
		"x fails at both":          {map[string]string{"x": "both"}, nil, map[string]string{"A/x": atBoth, "A/y": compared, "Z": compared}, verdictFail},
		"x at base, y at head":     {map[string]string{"x": "base", "y": "head"}, nil, map[string]string{"A/x": atBase, "A/y": atHead, "Z": compared}, verdictFail},
		"x at base, A at head":     {map[string]string{"x": "base", "A": "head"}, nil, map[string]string{"A": atHead, "A/x": atBoth, "A/y": atHead, "Z": compared}, verdictFail},
		"root, x fails at base":    {map[string]string{"x": "base"}, root, map[string]string{"A/x": atBase, "A/y": leftOut, "Z": compared}, verdictWarning},
		"root, x fails at head":    {map[string]string{"x": "head"}, root, map[string]string{"A/x": atHead, "A/y": leftOut, "Z": compared}, verdictFail},
		"root, skips, A at base":   {map[string]string{"x": "skip", "y": "skip", "A": "base"}, root, map[string]string{"A": atBase, "A/x": leftOut, "A/y": leftOut, "Z": compared}, verdictWarning},
		"x exits at base":          {map[string]string{"x": "base exit"}, nil, map[string]string{"A/x": atBase, "A/y": atBase, "Z": atBase}, verdictWarning},
		"x exits at head":          {map[string]string{"x": "head exit"}, nil, map[string]string{"A/x": atHead, "A/y": atHead, "Z": atHead}, verdictFail},
		"unreadable line at base":  {map[string]string{"x": "base line"}, nil, map[string]string{"A": missing, "A/x": missing, "A/y": missing, "Q": missing, "Z": missing}, verdictIncomplete},
		"nothing fails or is left": {nil, nil, map[string]string{"A/x": compared, "A/y": compared, "Z": compared}, verdictPass},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			file := fmt.Sprintf(`package p

import (
	"fmt"
	"os"
	"testing"
)

var faults = %#v

func at(b *testing.B, place string) {
	fmt.Print("Benchmarking\nBenchmarking...\n")
	side := []string{1: "base", 2: "head"}[Work(0)]
	switch faults[place] {
	case side, "both":
		b.Fatal("broken")
	case side + " exit":
		os.Exit(3)
	case side + " line":
		fmt.Println("BenchmarkQ\tmany")
	case "skip":
		b.Skip("needs root")
	}
}

func BenchmarkA(b *testing.B) {
	for _, name := range []string{"x", "y"} {
		at(b, "")
		b.Run(name, func(b *testing.B) {
			at(b, name)
			for b.Loop() {
				Work(1)
			}
		})
	}
	at(b, "A")
}

func BenchmarkZ(b *testing.B) {
	for b.Loop() {
		Work(1)
	}
}
`, c.faults)
			want := map[caseName]string{}
			for name, state := range c.want {
				want[caseName{"p", "Benchmark" + name}] = state
			}
			s, v := comparePackage(t, file, file, c.root)
			if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != c.verdict {
				t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, c.verdict)
			}
		})
	}
}

// a 1x run at 4 GOMAXPROCS, whose result lines alone carry the suffix: x-4 fails its first run and y-4 skips beside x and y,
// which report their results. Beside a failing x-4, x skips in D, fails its first run in E and runs a case of its own in F,
// and in H, x-4 runs alone
const suffixedOutput = `BenchmarkA
BenchmarkA/x
BenchmarkA/x-4         	       1	       100 ns/op	       0 B/op	       0 allocs/op
BenchmarkA/x-4
    a_test.go:9: broken
--- FAIL: BenchmarkA/x-4
--- FAIL: BenchmarkA
BenchmarkB
BenchmarkB/y
BenchmarkB/y-4         	       1	       100 ns/op	       0 B/op	       0 allocs/op
BenchmarkB/y-4
--- SKIP: BenchmarkB/y-4
    b_test.go:9: needs root
BenchmarkD
BenchmarkD/x
    d_test.go:9: needs root
--- SKIP: BenchmarkD/x
BenchmarkD/x-4
    d_test.go:10: broken
--- FAIL: BenchmarkD/x-4
--- FAIL: BenchmarkD
BenchmarkE
BenchmarkE/x
    e_test.go:9: broken
--- FAIL: BenchmarkE/x
BenchmarkE/x-4
    e_test.go:10: broken
--- FAIL: BenchmarkE/x-4
--- FAIL: BenchmarkE
BenchmarkF
BenchmarkF/x
BenchmarkF/x/y
BenchmarkF/x/y-4       	       1	       100 ns/op	       0 B/op	       0 allocs/op
BenchmarkF/x-4
    f_test.go:10: broken
--- FAIL: BenchmarkF/x-4
--- FAIL: BenchmarkF
BenchmarkH
BenchmarkH/x-4
    h_test.go:9: broken
--- FAIL: BenchmarkH/x-4
--- FAIL: BenchmarkH
FAIL
`

func TestCaseIsToldFromItsSiblingNamedWithTheSuffix(t *testing.T) {
	out, err := parseOutput([]byte(suffixedOutput), 4)
	if err != nil {
		t.Fatal(err)
	}
	r := newReport(out, nil)
	for name, want := range map[string]struct{ failed, ran, skipped bool }{
		"BenchmarkA/x":   {false, true, false},
		"BenchmarkA/x-4": {true, false, false},
		"BenchmarkB/y":   {false, true, false},
		"BenchmarkB/y-4": {false, true, true},
		"BenchmarkD/x":   {false, true, true},
		"BenchmarkD/x-4": {true, false, false},
		"BenchmarkE/x":   {true, false, false},
		"BenchmarkE/x-4": {true, false, false},
		"BenchmarkF/x/y": {false, true, false},
		"BenchmarkF/x-4": {true, false, false},
		"BenchmarkH/x-4": {true, false, false},
	} {
		if got := (struct{ failed, ran, skipped bool }{r.failedAt(name), r.ran(name), under(r.skipped, name)}); got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
	// every failure line names the case that printed it, and no case the run does not hold
	want := []string{"BenchmarkA/x", "BenchmarkA/x-4", "BenchmarkB/y", "BenchmarkB/y-4",
		"BenchmarkD/x", "BenchmarkD/x-4", "BenchmarkE/x", "BenchmarkE/x-4", "BenchmarkF/x-4", "BenchmarkF/x/y", "BenchmarkH/x-4"}
	if got := r.names(); !slices.Equal(got, want) {
		t.Errorf("the cases are %q, want %q", got, want)
	}
}

// a benchmark that skips past its first run prints no skip line, and a result line of no iterations, as a run at 2x does
func TestResultOfNoIterationsIsASkip(t *testing.T) {
	text := "BenchmarkS\n    s_test.go:12: past the first run\n" +
		"BenchmarkS-4   \t       0\t               NaN ns/op\t       0 B/op\t       0 allocs/op\n"
	out, err := parseOutput([]byte(text), 4)
	if err != nil {
		t.Fatal(err)
	}
	if want := (output{lines: map[string]probeLines{"BenchmarkS": {1, 3}}, skipped: []string{"BenchmarkS"}}); !reflect.DeepEqual(out, want) {
		t.Errorf("got %+v, want %+v", out, want)
	}
}

// a line in the shape of a result line is refused where it does not parse, with an error that quotes it
func TestOutputRefusesResultItCannotRead(t *testing.T) {
	for _, line := range []string{
		"BenchmarkX   \t     ten\t1 ns/op",
		"BenchmarkX-4 \t      -1\t1 ns/op",
		"BenchmarkX\t10\t1 ns/op\t2",
		"BenchmarkX\t10\t-1 ns/op",
		"BenchmarkX\t10\tNaN ns/op",
		"BenchmarkX\t10\t1 ns/op\t2 ns/op",
		"BenchmarkX\t10\t1 ns/op\t2 `x`",
		"BenchmarkX\t" + string(rune(0xa0)),
	} {
		if _, err := parseOutput([]byte(line+"\n"), 1); err == nil || !strings.Contains(err.Error(), strconv.Quote(line)) {
			t.Errorf("%q: got %v, want an error that quotes the line", line, err)
		}
	}
}

func TestStartedChildKeepsItsOwnNameOnUnreadableProbe(t *testing.T) {
	out, err := parseOutput([]byte("BenchmarkA\nBenchmarkA/x-4\n--- FAIL: BenchmarkA\n"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if got := newReport(out, nil).names(); !slices.Equal(got, []string{"BenchmarkA"}) {
		t.Errorf("the completed probe named %v", got)
	}
	out.unreadable = true
	r := newReport(out, nil)
	if got := r.names(); !slices.Equal(got, []string{"BenchmarkA", "BenchmarkA/x-4"}) || r.failedAt("BenchmarkA/x-4") || !r.failedAt("BenchmarkA") {
		t.Errorf("the unreadable probe named %v, parent failure %v, child failure %v", got, r.failedAt("BenchmarkA"), r.failedAt("BenchmarkA/x-4"))
	}
}

const failingProbe = `package p

import (
	"os"
	"testing"
)

func fails(b *testing.B) { b.Fatal("broken") }

func BenchmarkA(b *testing.B) {
`

func TestUnreadableProbeKeepsLaterPrefixAfterObscuredStart(t *testing.T) {
	const head = `package p

import "testing"

func BenchmarkA(b *testing.B) {
	b.Run("x/y", func(b *testing.B) { for b.Loop() { Work(1) } })
}
`
	for status, state := range []string{stateMissing, stateMissingAtHead} {
		want := map[caseName]string{
			{"p", "BenchmarkA/x/y"}: "failed at base, full set",
			{"p", "BenchmarkA/x"}:   state + ", full set",
		}
		base := failingProbe + fmt.Sprintf(`	os.Stdout.WriteString("setup ")
	b.Run("x/y", fails)
	b.Run("x", func(b *testing.B) { os.Exit(%d) })
}
`, status)
		s, v := comparePackage(t, base, head, nil)
		if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictIncomplete || exitCode(v.Verdict) != 2 {
			t.Errorf("base exit %d gave %v and %s", status, got, v.Verdict)
		}
	}
}

func TestUnreadableProbeAttributesPrefixFailures(t *testing.T) {
	for _, c := range []struct {
		name, runs string
		own        bool
	}{
		{"siblings", `b.Run("x/y", fails)
	b.Run("x", fails)`, true},
		{"nested", `b.Run("x", func(b *testing.B) { b.Run("y", fails) })`, false},
		{"obscured parent", `os.Stdout.WriteString("setup ")
	b.Run("x", func(b *testing.B) { b.Run("y", fails) })`, false},
	} {
		built := buildSet(t, t.TempDir(), buildSettings{}, map[string]string{
			"go.mod":              "module fixture\n\ngo 1.27\n",
			"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
			"p/p.go":              "package p\n",
			"p/p_test.go":         failingProbe + "\t" + c.runs + "\n\tos.Exit(1)\n}\n",
		})
		base, err := loadSet("base", built, baseCommit)
		if err != nil {
			t.Fatal(err)
		}
		head, err := loadSet("head", built, headCommit)
		if err != nil {
			t.Fatal(err)
		}
		s, err := collect(plan{set: "full", base: base, head: head, runner: newRunner(t.Context(), 4, io.Discard), samples: 3, sampleTime: time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		want := map[caseName]string{{"p", "BenchmarkA/x/y"}: "failed with same binary, full set"}
		if c.own {
			want[caseName{"p", "BenchmarkA/x"}] = "failed with same binary, full set"
		}
		v := verdictOf(t, s)
		if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictWarning || exitCode(v.Verdict) != 0 {
			t.Errorf("%s gave %v and %s", c.name, got, v.Verdict)
		}
	}
}

func TestProbeFailureOrderWithMissingStarts(t *testing.T) {
	const start = "BenchmarkA/x\n"
	const prefix = "--- FAIL: BenchmarkA/x\n"
	const child = "--- FAIL: BenchmarkA/x/y\n"
	for _, c := range []struct {
		text            string
		unreadable, own bool
	}{
		{start + child, true, false},
		{start + child + prefix, true, false},
		{child + start + prefix, true, true},
		{prefix + child, true, true},
		{child + prefix, true, false},
		{prefix + child, false, true},
		{child + prefix, false, false},
	} {
		out, err := parseOutput([]byte(c.text), 4)
		if err != nil {
			t.Fatal(err)
		}
		out.unreadable = c.unreadable
		r := newReport(out, nil)
		want := []string{"BenchmarkA/x/y"}
		if c.own {
			want = []string{"BenchmarkA/x", "BenchmarkA/x/y"}
		}
		if got := r.names(); !slices.Equal(got, want) || r.failedAt("BenchmarkA/x") != c.own || !r.failedAt("BenchmarkA/x/y") {
			t.Errorf("%q unreadable %t gave %v, prefix failure %t", c.text, c.unreadable, got, r.failedAt("BenchmarkA/x"))
		}
	}
}

func TestFailurePropagationRespectsGroupBoundaries(t *testing.T) {
	const (
		start  = "BenchmarkA/x\n"
		child  = "--- FAIL: BenchmarkA/x/y\n"
		parent = "--- FAIL: BenchmarkA/x\n"
		side   = "BenchmarkA/xx\n"
	)
	for _, c := range []struct {
		name, text string
		own        bool
	}{
		{"nested", start + child + parent, false},
		{"no starts", child + parent, false},
		{"outside start", start + side + child + parent, true},
		{"outside skip", start + "--- SKIP: BenchmarkA/xx\n" + child + parent, true},
		{"outside result", child + "BenchmarkA/xx-4\t1\t100 ns/op\n" + parent, true},
		{"child crosses boundary", start + "BenchmarkA/x/y\n" + side + child + parent, true},
		{"fresh parent", start + child + start + parent, true},
		{"earlier independent failure", start + parent + start + child + parent, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := parseOutput([]byte(c.text), 4)
			if err != nil {
				t.Fatal(err)
			}
			r := newReport(out, nil)
			names := r.names()
			if slices.Contains(names, "BenchmarkA/x") != c.own || r.failedAt("BenchmarkA/x") != c.own ||
				!slices.Contains(names, "BenchmarkA/x/y") || !r.failedAt("BenchmarkA/x/y") {
				t.Errorf("got %v with parent failure %t", names, r.failedAt("BenchmarkA/x"))
			}
		})
	}
}

func TestChildCrossesBoundaryWithoutParentStart(t *testing.T) {
	const text = "BenchmarkA/x/y\nBenchmarkA/xx\n--- FAIL: BenchmarkA/x/y\n--- FAIL: BenchmarkA/x\n"
	checkIndependentFailures(t, text, "BenchmarkA/x", "BenchmarkA/x/y")
}

func TestOutsideFailureSeparatesChildAndParent(t *testing.T) {
	const text = "--- FAIL: BenchmarkA/x/y\n--- FAIL: BenchmarkA/xx\n--- FAIL: BenchmarkA/x\n"
	checkIndependentFailures(t, text, "BenchmarkA/x", "BenchmarkA/x/y", "BenchmarkA/xx")
}

func checkIndependentFailures(t *testing.T, text string, want ...string) {
	t.Helper()
	out, err := parseOutput([]byte(text), 4)
	if err != nil {
		t.Fatal(err)
	}
	r := newReport(out, nil)
	if got := r.names(); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, name := range want {
		if !r.ownFailures[name] || !r.failedAt(name) {
			t.Errorf("%s: own failure %t, failed %t", name, r.ownFailures[name], r.failedAt(name))
		}
	}
}

func TestRefusedResultsKeepTheirProbeNames(t *testing.T) {
	text := "BenchmarkA/x-4-4\t1\tNaN ns/op\nBenchmarkA/z-4\t1\tInf ns/op\n"
	out, err := parseOutput([]byte(text), 4)
	if err == nil || !slices.Equal(out.refused, []string{"BenchmarkA/x-4", "BenchmarkA/z"}) {
		t.Errorf("the refused results named %v, %v", out.refused, err)
	}
}

// a line the driver cannot read, or a start a crash left open, can hold a name the samples refuse. It becomes no case, and
// the comparison still does not pass
func TestNameTheSamplesRefuseIsNoCase(t *testing.T) {
	long := "BenchmarkX/" + strings.Repeat("y", maxNameBytes)
	x, a := caseName{"p", "BenchmarkX"}, caseName{"p", "BenchmarkA"}
	missing := map[caseName]string{x: stateMissing}
	for name, c := range map[string]struct {
		printed        string
		atBase, atHead map[caseName]string
		base, head     string
	}{
		"unreadable word":      {"printf 'Benchmark:\\tmany\\n'", missing, missing, verdictIncomplete, verdictIncomplete},
		"unreadable long name": {"printf '" + long + "\\tmany\\n'", missing, missing, verdictIncomplete, verdictIncomplete},
		"open start of a long name": {"echo " + long + "\nexit 3",
			map[caseName]string{x: stateFailedAtBase}, map[caseName]string{x: stateFailedAtHead}, verdictWarning, verdictFail},
		"open start in a group": {"echo BenchmarkA\necho 'BenchmarkA/x|y'\nexit 3",
			map[caseName]string{x: stateFailedAtBase, a: stateMissingAtHead}, map[caseName]string{x: stateFailedAtHead, a: stateFailedAtHead},
			verdictIncomplete, verdictFail},
	} {
		for _, side := range []struct {
			name, base, head string
			want             map[caseName]string
			verdict          string
		}{
			{"base", goodResult + "\n" + c.printed, goodResult, c.atBase, c.base},
			{"head", goodResult, goodResult + "\n" + c.printed, c.atHead, c.head},
		} {
			t.Run(name+" at "+side.name, func(t *testing.T) {
				want := map[caseName]string{}
				for name, state := range side.want {
					want[name] = state + ", affected"
				}
				if got, v := groupOutcome(t, scriptedRuns(t, side.base, side.head)); !maps.Equal(got, want) || v.Verdict != side.verdict {
					t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, side.verdict)
				}
			})
		}
	}
}

// longLine is past 1 MiB, more than a bufio.Scanner reads as one line unless its buffer is larger
const longLine = 3 << 19

// a line of any length a benchmark prints is read past, and one in the shape of a result line is refused
func TestLongLineHidesNothing(t *testing.T) {
	long := strings.Repeat("x", longLine)
	out, err := parseOutput([]byte(long+"\nBenchmarkA\t1\t100 ns/op\n--- FAIL: BenchmarkB\n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.results) != 1 || out.results[0].name != "BenchmarkA" || !slices.Equal(out.failed, []string{"BenchmarkB"}) {
		t.Errorf("got %+v", out)
	}
	if _, err := parseOutput([]byte("BenchmarkA\t1\t"+long+"\n"), 1); err == nil {
		t.Error("a long line in the shape of a result line was read")
	}
}

func TestExactPatternEscapesEachLevel(t *testing.T) {
	got := exactPattern("BenchmarkHubReceivesESP/a_mux's_SPI_under_ECT(0)/x.y")
	want := `^BenchmarkHubReceivesESP$/^a_mux's_SPI_under_ECT\(0\)$/^x\.y$`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if strings.Count(got, "/") != 2 {
		t.Errorf("%s splits into the wrong levels", got)
	}
}
