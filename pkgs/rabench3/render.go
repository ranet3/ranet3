// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// rank orders the cases of a table, what fails first and what found nothing last
func rank(j Judgment) int {
	switch {
	case slices.Contains(j.Findings, findingNewAllocation) || failingStates[j.State]:
		return 0
	case incompleteStates[j.State]:
		return 1
	case slices.Contains(j.Findings, findingSlower) || slices.Contains(j.Findings, findingMoreAllocations):
		return 2
	case len(j.Findings) > 0:
		return 3
	case j.State == stateCompared:
		return 4
	}
	return 5
}

// seconds writes a time in seconds with the unit that keeps it between 1 and 1000
func seconds(v float64) string {
	for _, unit := range []struct {
		scale float64
		name  string
	}{{1e-9, "ns"}, {1e-6, "us"}, {1e-3, "ms"}} {
		if v < unit.scale*1000 {
			return strconv.FormatFloat(v/unit.scale, 'f', digits(v/unit.scale), 64) + " " + unit.name
		}
	}
	return strconv.FormatFloat(v, 'f', digits(v), 64) + " s"
}

// digits keeps three significant digits
func digits(v float64) int {
	switch {
	case v >= 100:
		return 0
	case v >= 10:
		return 1
	}
	return 2
}

// spread writes benchstat's spread of a median in ASCII, where benchstat writes an unbounded one as the infinity sign
func spread(s string) string {
	if s == string(rune(0x221e)) {
		return "unbounded"
	}
	return s
}

func short(commit string) string { return commit[:12] }

// render writes the comparison as Markdown, for the run's summary and for the comment, each line of which comes from fixed text,
// numbers the program formats, or names decodeSamples held to its patterns
// link, when set, is the run's page and attempt the run's attempt that took the samples, and compact leaves out the rows that
// found nothing
func render(s *Samples, v *Verdict, link string, attempt int, compact bool) string {
	var b strings.Builder
	counts := map[string]int{}
	for _, j := range v.Cases {
		for _, f := range j.Findings {
			counts[f]++
		}
	}
	fmt.Fprintf(&b, "### Benchmarks: %s\n\n", v.Verdict)
	fmt.Fprintf(&b, "%d of %d cases compared, %d slower, %d with a new allocation, %d with more allocations, %d faster. ",
		v.Compared, len(v.Cases), counts[findingSlower], counts[findingNewAllocation], counts[findingMoreAllocations], counts[findingFaster])
	fmt.Fprintf(&b, "Set `%s`, base `%s`, head `%s`.\n\n", s.Set, short(s.Base.Commit), short(s.Head.Commit))
	fmt.Fprintf(&b, "- %d samples of each revision in alternated pairs, each sample one process at the iteration count the base reached in `%s`, GOMAXPROCS %d\n",
		s.SamplesPerArm, s.SampleTime, s.Procs)
	// the host's fields go in code spans, where GitHub links no address and mentions nobody
	fmt.Fprintf(&b, "- `%s`, %d CPUs, kernel `%s`", s.Host.CPU, s.Host.CPUs, s.Host.Kernel)
	if s.Host.Image != "" {
		fmt.Fprintf(&b, ", runner image `%s`", s.Host.Image)
	}
	fmt.Fprintf(&b, "\n- `%s` at the base, `%s` at the head, benchstat `%s`", s.Base.Go, s.Head.Go, v.Benchstat)
	if v.Compared > 0 {
		fmt.Fprintf(&b, ", each case tested at %s for %s over the %d compared", strconv.FormatFloat(v.Alpha, 'g', 3, 64), strconv.FormatFloat(familyAlpha, 'g', -1, 64), v.Compared)
	}
	if len(s.Untimed) > 0 {
		fmt.Fprintf(&b, "\n- the test binary of these packages changed, and none of their cases beyond the small set ran: `%s`", strings.Join(s.Untimed, "`, `"))
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "A new allocation on a path whose base allocates nothing fails. A time at least %d%% slower that benchstat finds significant warns, since a shared runner is noisy, and is measured again on a quiet machine before anybody acts on it. A case that is missing, skipped, failing at the base, without a time or with a changed fixture leaves the comparison incomplete. It replaces no test and no live run.\n\n",
		int(minSlowdown*100))
	if link != "" {
		b.WriteString("The samples come from a job that ran the pull request's code, so for a change from outside they are a claim.\n\n")
	}
	cases := slices.Clone(v.Cases)
	slices.SortStableFunc(cases, func(a, b Judgment) int { return rank(a) - rank(b) })
	b.WriteString("| Finding | Case | Base | Head | Change | Allocations |\n| --- | --- | --- | --- | --- | --- |\n")
	hidden := 0
	for _, j := range cases {
		if compact && rank(j) >= 4 {
			hidden++
			continue
		}
		finding := strings.Join(j.Findings, ", ")
		if j.State != stateCompared {
			finding = j.State
		}
		fmt.Fprintf(&b, "| %s | `%s` `%s` |", finding, j.Package, j.Name)
		if j.Time == nil {
			fmt.Fprintf(&b, " | | | |\n")
			continue
		}
		change := "no difference found"
		if j.Time.Significant {
			change = fmt.Sprintf("%+.1f%%", j.Time.Delta*100)
		}
		fmt.Fprintf(&b, " %s (%s) | %s (%s) | %s, %s | %s to %s |\n",
			seconds(j.Time.Base), spread(j.Time.BaseSpread), seconds(j.Time.Head), spread(j.Time.HeadSpread), change, j.Time.P,
			strconv.FormatFloat(j.Allocs[0], 'g', -1, 64), strconv.FormatFloat(j.Allocs[1], 'g', -1, 64))
	}
	if hidden > 0 {
		fmt.Fprintf(&b, "\nThe run's summary holds %d more rows: cases compared with no finding, and cases with the same binary at both revisions, new at the head, or left out since they need root.\n", hidden)
	}
	if link != "" {
		fmt.Fprintf(&b, "\nThe samples and the toolchain of each revision are in the artifact of %s.\n", ofRun(link, attempt))
	}
	return b.String()
}

// renderNoResult is the comment for an attempt of a run of the head that left nothing to compare
func renderNoResult(head, reason, link string, attempt int) string {
	return fmt.Sprintf("### Benchmarks: no result\n\nThe run at `%s` left no result: %s. See %s.\n", short(head), reason, ofRun(link, attempt))
}

// ofRun links the run's page with the attempt named beside it, since the page shows the run's latest attempt
func ofRun(link string, attempt int) string {
	return fmt.Sprintf("attempt %d of [the run](%s)", attempt, link)
}
