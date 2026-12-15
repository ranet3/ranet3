// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// benchstat and benchstatVersion are the path and the version of the pinned benchstat, which the package's build sets
var benchstat, benchstatVersion string

// the words of a verdict, and the exit status each gives a run
const (
	verdictPass       = "pass"
	verdictWarning    = "warning"
	verdictFail       = "fail"
	verdictIncomplete = "incomplete"
)

// the findings on a compared case
const (
	findingNewAllocation    = "new allocation"
	findingSlower           = "slower"
	findingMoreAllocations  = "more allocations"
	findingFaster           = "faster"
	findingFewerAllocations = "fewer allocations"
)

// Verdict is the judgment of a comparison, which the run and the publisher each make from the samples alone
type Verdict struct {
	Verdict string `json:"verdict"`
	// Compared is how many cases were timed, and Alpha the level each was tested at
	Compared  int        `json:"compared"`
	Alpha     float64    `json:"alpha"`
	Benchstat string     `json:"benchstat"`
	Cases     []Judgment `json:"cases"`
}

// Judgment is the judgment of one case
type Judgment struct {
	caseName
	State    string   `json:"state"`
	Selected string   `json:"selected"`
	Findings []string `json:"findings,omitempty"`
	Time     *Change  `json:"time,omitempty"`
	// Allocs are the median allocations an operation of the base and of the head
	Allocs *[2]float64 `json:"allocs,omitempty"`
}

// Change is benchstat's comparison of the time an operation takes
type Change struct {
	// Base and Head are the medians in seconds, with the spread of each as benchstat writes it
	Base, Head             float64
	BaseSpread, HeadSpread string
	// Delta is Head over Base less 1, and Significant whether benchstat found the two apart at the level of the verdict
	Delta       float64
	Significant bool
	// P is benchstat's p-value and sample counts
	P string
}

// exitCode is the status a run that reached verdict ends with: pass and warning 0, fail 1, incomplete 2
// a run that reaches no verdict ends with 3
func exitCode(verdict string) int {
	switch verdict {
	case verdictPass, verdictWarning:
		return 0
	case verdictFail:
		return 1
	}
	return 2
}

var (
	failingStates    = map[string]bool{stateFailedAtHead: true}
	incompleteStates = map[string]bool{
		stateMissing: true, stateMissingAtHead: true, stateSkipped: true, stateFixtureChanged: true,
		stateNoTime: true, stateFailedAtBase: true, stateFailedAtBoth: true,
	}
)

// judge judges every case of s
// a new allocation on a path whose base allocates nothing, and a benchmark that fails at the head, fail the comparison
// a case that could not be compared leaves it incomplete
// a slower time, which benchstat finds significant at familyAlpha over the cases compared and at least minSlowdown, warns,
// as do more allocations: the head's lower quartile above the base's upper, since a heavy case's count moves a little from
// one run to the next
func judge(s *Samples) (*Verdict, error) {
	if benchstat == "" || benchstatVersion == "" {
		return nil, errors.New("the program was built without the path and version of benchstat")
	}
	v := &Verdict{Benchstat: benchstatVersion}
	for _, c := range s.Cases {
		if c.State == stateCompared {
			v.Compared++
		}
	}
	if v.Compared > 0 {
		v.Alpha = familyAlpha / float64(v.Compared)
	}
	dir, err := os.MkdirTemp("", "benchstat")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	failed, incomplete, warned := false, len(s.Cases) == 0, false
	for _, c := range s.Cases {
		j := Judgment{caseName: c.caseName, State: c.State, Selected: c.Selected}
		failed = failed || failingStates[c.State]
		incomplete = incomplete || incompleteStates[c.State]
		if c.State == stateCompared {
			base, head := median(c.Base, "allocs/op"), median(c.Head, "allocs/op")
			j.Allocs = &[2]float64{base, head}
			baseLow, baseHigh := quartiles(c.Base, "allocs/op")
			headLow, headHigh := quartiles(c.Head, "allocs/op")
			switch {
			case allocates(c.Head) && !allocates(c.Base):
				j.Findings = append(j.Findings, findingNewAllocation)
				failed = true
			case headLow > baseHigh:
				j.Findings = append(j.Findings, findingMoreAllocations)
				warned = true
			case headHigh < baseLow:
				j.Findings = append(j.Findings, findingFewerAllocations)
			}
			change, err := compareTime(dir, c, v.Alpha)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", c.Package, c.Name, err)
			}
			j.Time = change
			switch {
			case change.Significant && change.Delta >= minSlowdown-deltaRounding:
				j.Findings = append(j.Findings, findingSlower)
				warned = true
			case change.Significant && change.Delta <= -minSlowdown+deltaRounding:
				j.Findings = append(j.Findings, findingFaster)
			}
		}
		v.Cases = append(v.Cases, j)
	}
	switch {
	case failed:
		v.Verdict = verdictFail
	case incomplete:
		v.Verdict = verdictIncomplete
	case warned:
		v.Verdict = verdictWarning
	default:
		v.Verdict = verdictPass
	}
	return v, nil
}

// require adds each of cases the comparison does not hold as a missing one, which leaves it incomplete
func (v *Verdict) require(cases []caseName) {
	for _, name := range cases {
		if slices.ContainsFunc(v.Cases, func(j Judgment) bool { return j.caseName == name }) {
			continue
		}
		v.Cases = append(v.Cases, Judgment{caseName: name, State: stateMissing, Selected: "small set"})
		if v.Verdict != verdictFail {
			v.Verdict = verdictIncomplete
		}
	}
}

// allocates is whether an operation of any sample allocates
func allocates(samples []map[string]float64) bool {
	return slices.ContainsFunc(samples, func(m map[string]float64) bool { return m["allocs/op"] > 0 })
}

func median(samples []map[string]float64, unit string) float64 {
	values := sortedValues(samples, unit)
	if len(values)%2 == 1 {
		return values[len(values)/2]
	}
	// half the distance from the lower, which no two finite values of at least 0 overflow as their sum can
	lo, hi := values[len(values)/2-1], values[len(values)/2]
	return lo + (hi-lo)/2
}

// quartiles are the lower and upper quartiles of a unit over samples, by rank, the third and the eighth of ten
func quartiles(samples []map[string]float64, unit string) (float64, float64) {
	values := sortedValues(samples, unit)
	return values[len(values)/4], values[len(values)*3/4]
}

func sortedValues(samples []map[string]float64, unit string) []float64 {
	values := make([]float64, len(samples))
	for i, s := range samples {
		values[i] = s[unit]
	}
	slices.Sort(values)
	return values
}

// benchFile is the time of each sample of one revision of c in the format of go test -bench, which benchstat reads
func benchFile(c Case, samples []map[string]float64) []byte {
	var b bytes.Buffer
	for _, sample := range samples {
		fmt.Fprintf(&b, "%s %d %s ns/op\n", c.Name, c.Iterations, strconv.FormatFloat(sample["ns/op"], 'g', -1, 64))
	}
	return b.Bytes()
}

var (
	// benchstat writes an unbounded spread as the infinity sign
	spreadText = regexp.MustCompile(`^([0-9]+%|\x{221e}|\?)$`)
	pText      = regexp.MustCompile(`^(p=[0-9.]+ )?n=[0-9]+(\+[0-9]+)?$`)
)

// compareTime runs benchstat over the time an operation of c takes at the two revisions, testing at alpha
func compareTime(dir string, c Case, alpha float64) (*Change, error) {
	base, head := filepath.Join(dir, "base"), filepath.Join(dir, "head")
	if err := os.WriteFile(base, benchFile(c, c.Base), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(head, benchFile(c, c.Head), 0o600); err != nil {
		return nil, err
	}
	cmd := exec.Command(benchstat, "-format", "csv", "-alpha", strconv.FormatFloat(alpha, 'g', -1, 64), "base", "head")
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("benchstat: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	reader := csv.NewReader(&stdout)
	reader.FieldsPerRecord = -1
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("benchstat's output: %w", err)
		}
		// a header row has no name, and the geomean comes after the case
		if len(row) != 7 || row[0] == "" {
			continue
		}
		baseCenter, err1 := strconv.ParseFloat(row[1], 64)
		headCenter, err2 := strconv.ParseFloat(row[3], 64)
		if err := errors.Join(err1, err2); err != nil || baseCenter <= 0 {
			return nil, fmt.Errorf("benchstat's medians %q and %q", row[1], row[3])
		}
		if !spreadText.MatchString(row[2]) || !spreadText.MatchString(row[4]) || !pText.MatchString(row[6]) {
			return nil, fmt.Errorf("benchstat's row %q is in no form it writes", row)
		}
		delta := headCenter/baseCenter - 1
		if math.IsInf(delta, 0) || math.IsNaN(delta) {
			return nil, fmt.Errorf("benchstat's medians %q and %q give no finite change", row[1], row[3])
		}
		return &Change{
			Base: baseCenter, Head: headCenter,
			BaseSpread: row[2], HeadSpread: row[4],
			Delta:       delta,
			Significant: row[5] != "~",
			P:           row[6],
		}, nil
	}
	return nil, fmt.Errorf("benchstat wrote no row of the case: %s", strings.TrimSpace(stderr.String()))
}
