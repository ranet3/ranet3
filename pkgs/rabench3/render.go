// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

func rank(j Judgment) int {
	switch {
	case slices.Contains(j.Findings, findingNewAllocation):
		return 0
	case slices.Contains(j.Findings, findingSlower) || slices.Contains(j.Findings, findingMoreAllocations):
		return 1
	case len(j.Findings) > 0:
		return 2
	}
	return 3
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

func caseLine(s *Samples, j Judgment) string {
	name := fmt.Sprintf("- `%s` `%s`", j.Package, j.Name)
	switch j.State {
	case stateFailedSame:
		return fmt.Sprintf("%s fails with the same binary at both revisions (base `%s`, head `%s`).\n", name, short(s.Base.Commit), short(s.Head.Commit))
	case stateFailedAtBase:
		name += " failed at base `" + short(s.Base.Commit) + "`"
	default:
		name += " (" + j.State + ")"
	}
	if j.Pairs > 0 {
		name += fmt.Sprintf(", %d completed pairs", j.Pairs)
		if len(j.Findings) != 0 {
			name += ", " + strings.Join(j.Findings, ", ")
		}
	}
	return name + "\n"
}

// fields from the samples stay in code spans so they cannot make links or mentions
func render(s *Samples, v *Verdict, link string, attempt int, compact bool) string {
	var b, notices, names strings.Builder
	counts, reasons := map[string]int{}, map[string]int{}
	var rows []Judgment
	hidden, more := 0, 0
	cases := v.Cases
	if compact {
		cases = slices.Clone(v.Cases)
		noticeRank := func(j Judgment) int {
			if (j.State == stateMissing || j.State == stateMissingAtHead) && slices.Contains(v.required, j.caseName) {
				return -1
			}
			if j.State == stateFailedAtHead || j.State == stateFailedAtBoth || slices.Contains(j.Findings, findingNewAllocation) {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(cases, func(a, b Judgment) int { return noticeRank(a) - noticeRank(b) })
	}
	for _, j := range cases {
		for _, f := range j.Findings {
			counts[f]++
		}
		if j.State == stateCompared {
			if compact && len(j.Findings) == 0 {
				hidden++
			} else {
				rows = append(rows, j)
			}
			continue
		}
		reasons[j.State]++
		list := &notices
		if excluded(j.State) || j.State == stateFixtureChanged {
			if compact {
				hidden++
				continue
			}
			list = &names
		}
		line := caseLine(s, j)
		// a shorter line after the first left out could name a warning in place of a failure
		if compact && (more > 0 || list.Len()+len(line) > compactListBytes) {
			more++
			continue
		}
		list.WriteString(line)
	}
	fmt.Fprintf(&b, "### Benchmarks: %s\n\n", v.Verdict)
	fmt.Fprintf(&b, "%d of %d cases compared", v.Compared, len(v.Cases))
	if v.Compared > 0 || counts[findingNewAllocation] > 0 {
		fmt.Fprintf(&b, ", %d slower, %d with a new allocation, %d with more allocations, %d faster",
			counts[findingSlower], counts[findingNewAllocation], counts[findingMoreAllocations], counts[findingFaster])
	}
	fmt.Fprintf(&b, ". Set `%s`, base `%s`, head `%s`.\n\n", s.Set, short(s.Base.Commit), short(s.Head.Commit))
	if n := reasons[stateFixtureChanged]; n > 0 {
		fmt.Fprintf(&b, "For each case with a changed fixture (%d in all), the package's code went unmeasured in this run.\n\n", n)
	}
	if v.Verdict == verdictIncomplete {
		b.WriteString("A missing case, unexpected skip or missing measurement leaves the comparison incomplete.\n\n")
	}
	if reasons[stateFailedAtHead]+reasons[stateFailedAtBoth]+reasons[stateFailedAtBase]+reasons[stateFailedSame] > 0 {
		b.WriteString("A failure at the head fails the run. A failure at the base alone or in the one probe of an identical binary warns.\n\n")
	}
	if reasons[stateFailedAtBase] > 0 {
		b.WriteString("For a case that failed at the base, allocations outside its completed pairs were not judged. A subcase not seen at the base may be lost at the head without a line here.\n\n")
	}
	if notices.Len() > 0 {
		b.WriteString(notices.String())
		if more > 0 {
			fmt.Fprintf(&b, "- and %d more in the run's summary\n", more)
		}
		b.WriteByte('\n')
	}
	if len(s.Untimed) > 0 {
		packages := strings.Join(s.Untimed, "`, `")
		if compact && len(packages) > compactListBytes {
			fmt.Fprintf(&b, "The run's summary names %d packages with changed binaries and no runs beyond the small set.\n\n", len(s.Untimed))
		} else {
			fmt.Fprintf(&b, "The test binary of these packages changed, and none of their cases beyond the small set ran: `%s`\n\n", packages)
		}
	}
	if v.Compared > 0 {
		fmt.Fprintf(&b, "- %d samples of each revision in alternating pairs at the iteration count the base reached in `%s`, GOMAXPROCS %d\n",
			s.SamplesPerArm, s.SampleTime, s.Procs)
		fmt.Fprintf(&b, "- `%s`, %d CPUs, kernel `%s`", s.Host.CPU, s.Host.CPUs, s.Host.Kernel)
		if s.Host.Image != "" {
			fmt.Fprintf(&b, ", runner image `%s`", s.Host.Image)
		}
		fmt.Fprintf(&b, "\n- `%s` at the base, `%s` at the head, benchstat `%s` at %s per case (%s overall)\n\n",
			s.Base.Go, s.Head.Go, v.Benchstat, strconv.FormatFloat(v.Alpha, 'g', 3, 64), strconv.FormatFloat(familyAlpha, 'g', -1, 64))
	}
	if v.Compared > 0 || counts[findingNewAllocation] > 0 {
		fmt.Fprintf(&b, "A new allocation on a path whose base allocates nothing fails. A significant slowdown of at least %d%% warns. Measure it again on a quiet machine.\n\n", int(minSlowdown*100))
	}
	b.WriteString("It replaces no test and no live run.\n\n")
	if link != "" {
		b.WriteString("The samples come from a job that ran the pull request's code, so for a change from outside they are a claim.\n\n")
	}
	slices.SortStableFunc(rows, func(a, b Judgment) int { return rank(a) - rank(b) })
	if len(rows) > 0 {
		b.WriteString("| Finding | Case | Base | Head | Change | Allocations |\n| --- | --- | --- | --- | --- | --- |\n")
	}
	start := b.Len()
	for i, j := range rows {
		if compact && b.Len()-start >= compactListBytes {
			hidden += len(rows) - i
			break
		}
		fmt.Fprintf(&b, "| %s | `%s` `%s` |", strings.Join(j.Findings, ", "), j.Package, j.Name)
		change := "no difference found"
		if j.Time.Significant {
			change = fmt.Sprintf("%+.1f%%", j.Time.Delta*100)
		}
		fmt.Fprintf(&b, " %s (%s) | %s (%s) | %s, %s | %s to %s |\n",
			seconds(j.Time.Base), spread(j.Time.BaseSpread), seconds(j.Time.Head), spread(j.Time.HeadSpread), change, j.Time.P,
			strconv.FormatFloat(j.Allocs[0], 'g', -1, 64), strconv.FormatFloat(j.Allocs[1], 'g', -1, 64))
	}
	if len(reasons) > 0 {
		if len(rows) > 0 {
			b.WriteByte('\n')
		}
		var parts []string
		for _, reason := range slices.Sorted(maps.Keys(reasons)) {
			parts = append(parts, fmt.Sprintf("%d %s", reasons[reason], reason))
		}
		line := "Not compared (" + strings.Join(parts, ", ") + ")"
		if names.Len() == 0 {
			fmt.Fprintf(&b, "%s.\n\n", line)
		} else {
			fmt.Fprintf(&b, "<details>\n<summary>%s</summary>\n\n%s\n</details>\n\n", line, names.String())
		}
	}
	if hidden > 0 {
		fmt.Fprintf(&b, "\nThe run's summary lists %d more cases.\n", hidden)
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
