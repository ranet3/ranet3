// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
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
		failed:  []string{"BenchmarkReceiveHello/neighbors=1", "BenchmarkReceiveHello"},
		skipped: []string{"BenchmarkFallbackRouteGet"},
	}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("got %+v, want %+v", out, want)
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
	if want := (output{skipped: []string{"BenchmarkS"}}); !reflect.DeepEqual(out, want) {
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
