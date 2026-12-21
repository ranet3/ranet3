// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Samples holds the samples of every case of both revisions of one comparison, with the host and toolchains they ran on
// it is the one file the run hands the publisher, which judges it again and trusts nothing else in it
type Samples struct {
	Set  string   `json:"set"`
	Base Revision `json:"base"`
	Head Revision `json:"head"`
	Host Host     `json:"host"`
	// Procs is the GOMAXPROCS every run of a test binary was given
	Procs         int `json:"gomaxprocs"`
	SamplesPerArm int `json:"samplesPerArm"`
	// SampleTime is the time the calibration asked of a case, as time.Duration writes it
	SampleTime string `json:"sampleTime"`
	// Untimed are the packages whose test binary changed and of which no case beyond the small set ran
	Untimed []string `json:"untimed,omitempty"`
	Cases   []Case   `json:"cases"`
}

// Revision is one side of the comparison, the commit and the toolchain its binaries were built with
type Revision struct {
	Commit string `json:"commit"`
	Go     string `json:"go"`
}

// Host is the machine the samples were taken on
type Host struct {
	CPU    string `json:"cpu"`
	CPUs   int    `json:"cpus"`
	Kernel string `json:"kernel"`
	// Image is the hosted runner's image and its version, empty elsewhere
	Image string `json:"image"`
}

// Case is one benchmark of the comparison, what became of it, and its samples where it was timed
type Case struct {
	caseName
	State string `json:"state"`
	// Selected is why the case was run: the small set, a package the change affects, or the full set
	Selected   string               `json:"selected"`
	Iterations int                  `json:"iterations,omitempty"`
	Base       []map[string]float64 `json:"base,omitempty"`
	Head       []map[string]float64 `json:"head,omitempty"`
}

// the states of a case
const (
	stateCompared       = "compared"
	stateSameBinary     = "same binary"
	stateNew            = "new at head"
	stateLeftOut        = "needs root"
	stateFailedSame     = "failed with same binary"
	stateMissing        = "missing"
	stateMissingAtHead  = "missing at head"
	stateNotAlone       = "cannot run alone"
	stateSkipped        = "skipped"
	stateFixtureChanged = "fixture changed"
	stateNoTime         = "no time measured"
	stateFailedAtBase   = "failed at base"
	stateFailedAtHead   = "failed at head"
	stateFailedAtBoth   = "failed at both"
)

var states = map[string]bool{
	stateCompared: true, stateSameBinary: true, stateNew: true, stateLeftOut: true, stateMissing: true,
	stateMissingAtHead: true, stateNotAlone: true, stateSkipped: true, stateFixtureChanged: true, stateNoTime: true,
	stateFailedAtBase: true, stateFailedAtHead: true, stateFailedAtBoth: true, stateFailedSame: true,
}

var (
	setNames    = map[string]bool{"small": true, "pr": true, "full": true}
	selections  = map[string]bool{"small set": true, "affected": true, "full set": true}
	commitText  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	goText      = regexp.MustCompile(`^go[0-9][0-9a-z.+-]{0,31}$`)
	plainText   = regexp.MustCompile(`^[A-Za-z0-9 ().,:_+/-]{0,128}$`)
	packageText = regexp.MustCompile(`^[a-z0-9_][a-z0-9_./-]{0,127}$`)
	// a benchmark's name as the testing package prints it holds no space, and these are the characters the tree's names use
	// benchstat drops the word Benchmark and reads a name of nothing more, and geomean, as no case, so neither is taken
	nameText = regexp.MustCompile(`^Benchmark[A-Z0-9_][A-Za-z0-9_=.,:'()#+/-]*$`)
)

// decodeSamples reads a Samples written by another run and refuses anything it does not hold to the form a run writes
func decodeSamples(text []byte) (*Samples, error) {
	if len(text) > maxSamplesBytes {
		return nil, fmt.Errorf("the samples hold %d bytes, more than %d", len(text), maxSamplesBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	var s Samples
	if err := decoder.Decode(&s); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("the samples hold more than one value")
	}
	// a null reads as 0 in a map of float64, so the samples are read once more with a pointer for each value, to tell the two apart
	var values struct {
		Cases []struct {
			Base []map[string]*float64 `json:"base"`
			Head []map[string]*float64 `json:"head"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(text, &values); err != nil {
		return nil, err
	}
	for _, c := range values.Cases {
		for _, sample := range slices.Concat(c.Base, c.Head) {
			for unit, value := range sample {
				if value == nil {
					return nil, fmt.Errorf("a sample holds no value for %q", unit)
				}
			}
		}
	}
	if s.SamplesPerArm != samplesPerArm {
		return nil, fmt.Errorf("the comparison asks for %d samples a revision, want %d", s.SamplesPerArm, samplesPerArm)
	}
	return &s, s.validate()
}

func packagePath(pkg string) bool {
	if pkg == "." {
		return true
	}
	return packageText.MatchString(pkg) && !strings.Contains(pkg, "..")
}

func takesName(name string) bool { return len(name) <= maxNameBytes && nameText.MatchString(name) }

func (s *Samples) validate() error {
	switch {
	case !setNames[s.Set]:
		return fmt.Errorf("the set %q is none a run makes", s.Set)
	case !commitText.MatchString(s.Base.Commit) || !commitText.MatchString(s.Head.Commit):
		return fmt.Errorf("a commit is not 40 hexadecimal digits")
	case s.Base.Commit == s.Head.Commit:
		return fmt.Errorf("the base and the head are one commit")
	case !goText.MatchString(s.Base.Go) || !goText.MatchString(s.Head.Go):
		return fmt.Errorf("a toolchain is not one Go names")
	case !plainText.MatchString(s.Host.CPU) || !plainText.MatchString(s.Host.Kernel) || !plainText.MatchString(s.Host.Image):
		return fmt.Errorf("the host holds a character the comparison does not take")
	case s.Host.CPUs < 1 || s.Host.CPUs > 4096 || s.Procs < 1 || s.Procs > 4096:
		return fmt.Errorf("the host's CPUs or GOMAXPROCS is out of range")
	case s.SamplesPerArm < 2 || s.SamplesPerArm > maxSamples:
		return fmt.Errorf("%d samples a revision is out of range", s.SamplesPerArm)
	case len(s.Cases) > maxCases || len(s.Untimed) > maxCases:
		return fmt.Errorf("%d cases and %d packages not timed, more than %d", len(s.Cases), len(s.Untimed), maxCases)
	}
	if d, err := time.ParseDuration(s.SampleTime); err != nil || d <= 0 || d.String() != s.SampleTime {
		return fmt.Errorf("the sample time %q is no duration a run writes", s.SampleTime)
	}
	for _, pkg := range s.Untimed {
		if !packagePath(pkg) {
			return fmt.Errorf("the package %q is no path of the module", pkg)
		}
	}
	seen := map[caseName]bool{}
	for _, c := range s.Cases {
		switch {
		case !packagePath(c.Package):
			return fmt.Errorf("the package %q is no path of the module", c.Package)
		case !takesName(c.Name):
			return fmt.Errorf("the case name %q is none the comparison takes", c.Name)
		case seen[c.caseName]:
			return fmt.Errorf("%s %s comes twice", c.Package, c.Name)
		case !states[c.State]:
			return fmt.Errorf("%s %s: the state %q is none a run writes", c.Package, c.Name, c.State)
		case !selections[c.Selected]:
			return fmt.Errorf("%s %s: the selection %q is none a run writes", c.Package, c.Name, c.Selected)
		}
		seen[c.caseName] = true
		pairs := len(c.Base)
		if len(c.Head) != pairs || pairs > s.SamplesPerArm || (c.Iterations > 0) != (pairs > 0) || c.Iterations < 0 {
			return fmt.Errorf("%s %s has inconsistent sample pairs", c.Package, c.Name)
		}
		switch c.State {
		case stateCompared:
			if pairs != s.SamplesPerArm {
				return fmt.Errorf("%s %s is compared without %d samples a revision", c.Package, c.Name, s.SamplesPerArm)
			}
		case stateFailedAtBase, stateFailedAtHead, stateFailedAtBoth, stateSkipped, stateMissing, stateNotAlone, stateNoTime:
			if pairs == s.SamplesPerArm {
				return fmt.Errorf("%s %s stopped with a full set of samples", c.Package, c.Name)
			}
		default:
			if pairs != 0 {
				return fmt.Errorf("%s %s is %s and holds samples", c.Package, c.Name, c.State)
			}
		}
		for _, sample := range slices.Concat(c.Base, c.Head) {
			if len(sample) > maxUnits {
				return fmt.Errorf("%s %s: a sample holds %d units, more than %d", c.Package, c.Name, len(sample), maxUnits)
			}
			if sample["ns/op"] <= 0 {
				return fmt.Errorf("%s %s: a sample holds no ns/op above 0", c.Package, c.Name)
			}
			if _, ok := sample["allocs/op"]; !ok {
				return fmt.Errorf("%s %s: a sample holds no allocs/op", c.Package, c.Name)
			}
			for unit, value := range sample {
				if !unitPattern.MatchString(unit) {
					return fmt.Errorf("%s %s: the unit %q is none a run writes", c.Package, c.Name, unit)
				}
				if value < 0 || math.IsInf(value, 0) || math.IsNaN(value) {
					return fmt.Errorf("%s %s: %v %s is no finite number of at least 0", c.Package, c.Name, value, unit)
				}
			}
		}
	}
	return nil
}
