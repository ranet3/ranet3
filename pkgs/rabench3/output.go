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

// line numbers start at 1 so zero marks a line missing from the probe
type probeLines struct {
	start, end int
}

type probeEvent struct {
	name string
	line int
	kind string
}

// output holds the results, failures and skips one run of a test binary with -test.bench -test.v reported
type output struct {
	results []result
	// lines holds the first start and terminal, extra keeps every further occurrence
	lines map[string]probeLines
	extra []probeEvent
	// skipped and failed name each benchmark the run reported as skipped or failed, its parents included
	skipped, failed []string
	refused         []string
	unreadable      bool
	processFailed   bool
	// closed is whether the last line is the FAIL the testing package ends a failed run with
	closed bool
}

// parseOutput reads the output of a test binary run with -test.bench and -test.v at procs GOMAXPROCS
// the testing package names a benchmark with a -procs suffix wherever procs is not 1 on its result line, which is read
// without it, and on the failure line of a run past the first. Its skip line and the failure line of its first run carry no
// suffix. The probe at 1x can use each failure line's name as printed. A failure line in a timed run fails the
// selected case or group without interpreting the suffix
// -test.v prints the name without a suffix as the case starts, which may be its only line if the probe ends early
// A benchmark that skips past its first run prints no skip line but a result line of no iterations, which is read as its skip
func parseOutput(text []byte, procs int) (output, error) {
	out := output{lines: map[string]probeLines{}}
	var parseErr error
	suffix := ""
	if procs != 1 {
		suffix = fmt.Sprintf("-%d", procs)
	}
	var number int
	finish := func(name, kind string) {
		lines := out.lines[name]
		if lines.end != 0 {
			out.extra = append(out.extra, probeEvent{name, number, kind})
			return
		}
		lines.end = number
		out.lines[name] = lines
	}
	// a line is read whatever its length, so a long line a benchmark prints hides no line after it
	for line := range strings.SplitSeq(string(text), "\n") {
		number++
		line = strings.TrimSuffix(line, "\r")
		if name, ok := strings.CutPrefix(line, "--- SKIP: "); ok {
			name = strings.TrimSpace(name)
			out.skipped = append(out.skipped, name)
			finish(name, "skip")
			continue
		}
		if name, ok := strings.CutPrefix(line, "--- FAIL: "); ok {
			name = strings.TrimSpace(name)
			out.failed = append(out.failed, name)
			finish(name, "failure")
			continue
		}
		shape := resultLine.FindStringSubmatch(line)
		if shape == nil {
			if startLine.MatchString(line) {
				if _, seen := out.lines[line]; seen {
					out.extra = append(out.extra, probeEvent{line, number, "start"})
				} else {
					out.lines[line] = probeLines{start: number}
				}
			}
			continue
		}
		if shape[2] == "0" {
			name := strings.TrimSuffix(shape[1], suffix)
			out.skipped = append(out.skipped, name)
			finish(name, "skip")
			continue
		}
		// strings.Fields would move a later number into an empty count field.
		var fields []string
		if strings.TrimSpace(shape[2]) != "" {
			fields = strings.Fields(line)
		}
		r, err := parseResult(fields, suffix)
		if err != nil {
			out.refused = append(out.refused, strings.TrimSuffix(shape[1], suffix))
			finish(strings.TrimSuffix(shape[1], suffix), "refusal")
			// a failure line can follow an unreadable result
			if parseErr == nil {
				parseErr = fmt.Errorf("%q: %w", line, err)
			}
			continue
		}
		out.results = append(out.results, r)
		finish(r.name, "result")
	}
	return out, parseErr
}

// go test runs no function with a small letter after Benchmark, so a printed Benchmarking starts no case
var startLine = regexp.MustCompile(`^Benchmark[A-Z0-9_]\S*$`)

// a result has the name padded with spaces, a tab, then the iteration count, itself padded
// the tab tells a result from the name alone and from lines a benchmark prints starting with its name
var resultLine = regexp.MustCompile(`^(Benchmark\S*) *\t *(\S*)`)

var unitPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9/_%-]{0,31}$`)

func parseResult(fields []string, suffix string) (result, error) {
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
