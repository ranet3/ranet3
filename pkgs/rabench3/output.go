// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// result is one result line of a test binary run with -test.bench
// the testing package leaves ns/op out where the time is zero, and prints one below its last digit as zero
type result struct {
	name       string
	iterations int
	metrics    map[string]float64
}

// output holds the results, failures and skips one run of a test binary with -test.bench -test.v reported
type output struct {
	results []result
	// skipped and failed name each benchmark the run reported as skipped or failed, its parents included
	skipped, failed []string
}

// parseOutput reads the output of a test binary run with -test.bench and -test.v at procs GOMAXPROCS
// the testing package names a benchmark with a -procs suffix wherever procs is not 1 on its result line, which is read
// without it, and on the failure line of a run past the first. Its skip line and the failure line of its first run carry no
// suffix. Failure lines are read as printed: the driver reads them only from its probe, which runs nothing past the first
// run, so each names the benchmark that printed it
// -test.v prints a benchmark's name alone on a line before its result line, which holds nothing to read
// A benchmark that skips past its first run prints no skip line but a result line of no iterations, which is read as its skip
func parseOutput(text []byte, procs int) (output, error) {
	var out output
	suffix := ""
	if procs != 1 {
		suffix = fmt.Sprintf("-%d", procs)
	}
	// a line is read whatever its length, so a long line a benchmark prints hides no line after it
	for line := range strings.SplitSeq(string(text), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if name, ok := strings.CutPrefix(line, "--- SKIP: "); ok {
			out.skipped = append(out.skipped, strings.TrimSpace(name))
			continue
		}
		if name, ok := strings.CutPrefix(line, "--- FAIL: "); ok {
			out.failed = append(out.failed, strings.TrimSpace(name))
			continue
		}
		shape := resultLine.FindStringSubmatch(line)
		if shape == nil {
			continue
		}
		if shape[2] == "0" {
			out.skipped = append(out.skipped, strings.TrimSuffix(shape[1], suffix))
			continue
		}
		r, err := parseResult(strings.Fields(line), suffix)
		if err != nil {
			return output{}, fmt.Errorf("%q: %w", line, err)
		}
		out.results = append(out.results, r)
	}
	return out, nil
}

// resultLine is the shape the testing package prints a result line in: the name padded with spaces, a tab, then the
// iteration count, itself padded. A line a benchmark prints itself that starts with its name has no such tab and is not
// read, and one in this shape that does not parse is refused
var resultLine = regexp.MustCompile(`^(Benchmark\S*) *\t *(\S+)`)

var unitPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9/_%-]{0,31}$`)

func parseResult(fields []string, suffix string) (result, error) {
	// resultLine's \S takes some characters strings.Fields splits at, such as U+00A0, so a line of its shape can hold no count
	if len(fields) < 2 {
		return result{}, fmt.Errorf("the line holds no iteration count")
	}
	r := result{name: strings.TrimSuffix(fields[0], suffix), metrics: map[string]float64{}}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 1 {
		return result{}, fmt.Errorf("the iteration count %q is no positive integer", fields[1])
	}
	r.iterations = n
	if len(fields)%2 != 0 {
		return result{}, fmt.Errorf("a value has no unit")
	}
	for i := 2; i < len(fields); i += 2 {
		value, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || value < 0 || math.IsInf(value, 0) || math.IsNaN(value) {
			return result{}, fmt.Errorf("the value %q is no finite number of at least 0", fields[i])
		}
		unit := fields[i+1]
		if !unitPattern.MatchString(unit) {
			return result{}, fmt.Errorf("the unit %q is not one the comparison takes", unit)
		}
		if _, ok := r.metrics[unit]; ok {
			return result{}, fmt.Errorf("the unit %s comes twice", unit)
		}
		r.metrics[unit] = value
	}
	return r, nil
}

// exactPattern is the -test.bench pattern that matches the benchmark name and nothing beside it
// the testing package splits a pattern at each slash outside brackets and parentheses and matches each part against one level of the name
func exactPattern(name string) string {
	parts := strings.Split(name, "/")
	for i, part := range parts {
		parts[i] = "^" + regexp.QuoteMeta(part) + "$"
	}
	return strings.Join(parts, "/")
}
