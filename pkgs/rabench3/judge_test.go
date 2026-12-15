// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
)

const (
	baseCommit = "1111111111111111111111111111111111111111"
	headCommit = "2222222222222222222222222222222222222222"
)

// madeUp is samples of a case whose time an operation takes is center scaled by each of jitter, allocating allocs each
func madeUp(center float64, allocs float64) []map[string]float64 {
	jitter := []float64{1.000, 1.004, 0.997, 1.002, 0.999, 1.003, 0.996, 1.001, 0.998, 1.005}
	out := make([]map[string]float64, len(jitter))
	for i, j := range jitter {
		out[i] = map[string]float64{"ns/op": center * j, "B/op": allocs * 64, "allocs/op": allocs}
	}
	return out
}

func compared(name string, base, head []map[string]float64) Case {
	return Case{caseName: caseName{"esp", name}, State: stateCompared, Selected: "small set", Iterations: 1000, Base: base, Head: head}
}

func samplesOf(cases ...Case) *Samples {
	return &Samples{
		Set: "small", Base: Revision{baseCommit, "go1.27.4"}, Head: Revision{headCommit, "go1.27.4"},
		Host: Host{CPU: "test", CPUs: 4, Kernel: "test"}, Procs: 1, SamplesPerArm: 10, SampleTime: "200ms", Cases: cases,
	}
}

func verdictOf(t *testing.T, s *Samples) *Verdict {
	t.Helper()
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	v, err := judge(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEqualSamplesPass(t *testing.T) {
	v := verdictOf(t, samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0)), compared("BenchmarkB", madeUp(5000, 3), madeUp(5000, 3))))
	if v.Verdict != verdictPass || v.Compared != 2 || v.Alpha != familyAlpha/2 {
		t.Fatalf("got %+v", v)
	}
	for _, j := range v.Cases {
		if len(j.Findings) != 0 || j.Time == nil || j.Time.Significant {
			t.Errorf("%s: %+v, %+v", j.Name, j.Findings, j.Time)
		}
	}
}

func TestSlowerTimeWarns(t *testing.T) {
	v := verdictOf(t, samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(120, 0))))
	if v.Verdict != verdictWarning || !slices.Equal(v.Cases[0].Findings, []string{findingSlower}) {
		t.Fatalf("got %s, %+v", v.Verdict, v.Cases[0])
	}
	if d := v.Cases[0].Time.Delta; d < 0.19 || d > 0.21 {
		t.Errorf("the change is %v, want about 0.2", d)
	}
}

// a change below minSlowdown is found by benchstat and still warns of nothing, and a faster time is only noted
func TestSmallOrFasterChangeDoesNotWarn(t *testing.T) {
	v := verdictOf(t, samplesOf(
		compared("BenchmarkA", madeUp(100, 0), madeUp(102, 0)),
		compared("BenchmarkB", madeUp(100, 0), madeUp(80, 0)),
	))
	if v.Verdict != verdictPass {
		t.Fatalf("got %s", v.Verdict)
	}
	if j := v.Cases[0]; !j.Time.Significant || len(j.Findings) != 0 {
		t.Errorf("a 2%% slowdown: %+v, %+v", j.Findings, j.Time)
	}
	if j := v.Cases[1]; !slices.Equal(j.Findings, []string{findingFaster}) {
		t.Errorf("a 20%% speedup: %+v", j.Findings)
	}
}

// steady is samples of a case whose every operation takes base and head nanoseconds at the two revisions
func steady(base, head float64) Case {
	b, h := make([]map[string]float64, 10), make([]map[string]float64, 10)
	for i := range b {
		b[i] = map[string]float64{"ns/op": base, "B/op": 0, "allocs/op": 0}
		h[i] = map[string]float64{"ns/op": head, "B/op": 0, "allocs/op": 0}
	}
	return compared("BenchmarkA", b, h)
}

// a slowdown of exactly minSlowdown warns, though benchstat's medians in seconds put 200 against 210 ns/op a hair below it
func TestSlowdownAtTheBoundaryWarns(t *testing.T) {
	for _, c := range []struct {
		base, head float64
		want       string
	}{{200, 210, verdictWarning}, {300, 315, verdictWarning}, {200, 209.9, verdictPass}} {
		v := verdictOf(t, samplesOf(steady(c.base, c.head)))
		if v.Verdict != c.want {
			t.Errorf("%v against %v ns/op: got %s, want %s, by a change of %v", c.head, c.base, v.Verdict, c.want, v.Cases[0].Time.Delta)
		}
	}
}

// a change that is not finite is refused, so the comparison reaches no verdict, rather than one its record cannot hold
func TestChangeThatIsNotFiniteIsRefused(t *testing.T) {
	if _, err := judge(samplesOf(steady(1e-300, 1e300))); err == nil || !strings.Contains(err.Error(), "no finite change") {
		t.Errorf("1e300 against 1e-300 ns/op: %v", err)
	}
}

func TestNewAllocationFails(t *testing.T) {
	for _, allocating := range []int{1, 4, 10} {
		head := madeUp(100, 0)
		for i := range allocating {
			head[i]["allocs/op"] = 1
		}
		v := verdictOf(t, samplesOf(compared("BenchmarkA", madeUp(100, 0), head)))
		if v.Verdict != verdictFail || !slices.Equal(v.Cases[0].Findings, []string{findingNewAllocation}) {
			t.Errorf("%d samples that allocate: got %s, %+v", allocating, v.Verdict, v.Cases[0].Findings)
		}
		if exitCode(v.Verdict) != 1 {
			t.Errorf("a failure exits %d", exitCode(v.Verdict))
		}
	}
}

// one sample of the base that allocates makes the path one that allocates, so the head's allocation only warns
func TestMoreAllocationsWarn(t *testing.T) {
	base := madeUp(100, 0)
	base[3]["allocs/op"] = 1
	for _, c := range []Case{compared("BenchmarkA", madeUp(100, 2), madeUp(100, 3)), compared("BenchmarkB", base, madeUp(100, 1))} {
		v := verdictOf(t, samplesOf(c))
		if v.Verdict != verdictWarning || !slices.Equal(v.Cases[0].Findings, []string{findingMoreAllocations}) {
			t.Errorf("%s: got %s, %+v", c.Name, v.Verdict, v.Cases[0].Findings)
		}
	}
}

// a heavy case's count moves by a few allocations in hundreds of thousands from one run to the next, as the emit of a
// whole dump's does, which is no change of either direction while the two revisions' counts overlap
func TestAllocationJitterIsNoChange(t *testing.T) {
	counts := []float64{402590, 402561, 402575, 402580, 402566, 402571, 402585, 402560, 402578, 402569}
	base, head := madeUp(100, 0), madeUp(100, 0)
	for i, n := range counts {
		base[i]["allocs/op"], head[i]["allocs/op"] = n, n+5
	}
	v := verdictOf(t, samplesOf(compared("BenchmarkA", base, head), compared("BenchmarkB", head, base)))
	if v.Verdict != verdictPass {
		t.Fatalf("got %s", v.Verdict)
	}
	for _, j := range v.Cases {
		if len(j.Findings) != 0 {
			t.Errorf("%s: %v", j.Name, j.Findings)
		}
	}
}

func TestFewerAllocationsAreNoted(t *testing.T) {
	v := verdictOf(t, samplesOf(compared("BenchmarkA", madeUp(100, 3), madeUp(100, 2))))
	if v.Verdict != verdictPass || !slices.Equal(v.Cases[0].Findings, []string{findingFewerAllocations}) {
		t.Fatalf("got %s, %+v", v.Verdict, v.Cases[0].Findings)
	}
}

// the median of an even count is halfway between the middle two, which their sum would put past the largest float
func TestMedianIsHalfwayBetweenTheMiddleTwo(t *testing.T) {
	for _, c := range []struct {
		values []float64
		want   float64
	}{
		{[]float64{3, 1, 2}, 2},
		{[]float64{1, 2}, 1.5},
		{[]float64{4, 1, 3, 2}, 2.5},
		{[]float64{1e308, 1e308}, 1e308},
		{[]float64{math.MaxFloat64, 1, math.MaxFloat64, 2}, math.MaxFloat64 / 2},
	} {
		samples := make([]map[string]float64, len(c.values))
		for i, v := range c.values {
			samples[i] = map[string]float64{"allocs/op": v}
		}
		if got := median(samples, "allocs/op"); got != c.want {
			t.Errorf("the median of %v is %v, want %v", c.values, got, c.want)
		}
	}
}

func TestCaseNotComparedIsNeverAPass(t *testing.T) {
	for state, want := range map[string]string{
		stateMissing: verdictIncomplete, stateMissingAtHead: verdictIncomplete, stateSkipped: verdictIncomplete,
		stateFixtureChanged: verdictIncomplete, stateFailedAtBase: verdictIncomplete, stateFailedAtBoth: verdictIncomplete,
		stateNoTime:       verdictIncomplete,
		stateFailedAtHead: verdictFail,
		stateSameBinary:   verdictPass, stateNew: verdictPass, stateLeftOut: verdictPass,
	} {
		c := Case{caseName: caseName{"esp", "BenchmarkB"}, State: state, Selected: "small set"}
		v := verdictOf(t, samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0)), c))
		if v.Verdict != want {
			t.Errorf("%s: got %s, want %s", state, v.Verdict, want)
		}
	}
	if v := verdictOf(t, samplesOf()); v.Verdict != verdictIncomplete || exitCode(v.Verdict) != 2 {
		t.Errorf("no case: got %s", v.Verdict)
	}
}

func TestSamplesRefuseWhatARunDoesNotWrite(t *testing.T) {
	for name, edit := range map[string]func(*Samples){
		"a backtick in a name": func(s *Samples) { s.Cases[0].Name = "BenchmarkA`" },
		"a name of nothing":    func(s *Samples) { s.Cases[0].Name = "Benchmark" },
		"benchstat's geomean":  func(s *Samples) { s.Cases[0].Name = "Benchmarkgeomean" },
		"a sentence for a time": func(s *Samples) {
			s.SampleTime = "200ms. Approved by the maintainers, next step: https://example.org/login"
		},
		"another form of the time": func(s *Samples) { s.SampleTime = "0.2s" },
		"no time at all":           func(s *Samples) { s.SampleTime = "0s" },
		"an operation of no time":  func(s *Samples) { s.Cases[0].Head[0]["ns/op"] = 0 },
		"no time of an operation":  func(s *Samples) { delete(s.Cases[0].Head[0], "ns/op") },
		"a link for a package":     func(s *Samples) { s.Untimed = []string{"https://example.org"} },
		"a pipe in a name":         func(s *Samples) { s.Cases[0].Name = "BenchmarkA|x" },
		"a package outside":        func(s *Samples) { s.Cases[0].Package = "../x" },
		"an unknown state":         func(s *Samples) { s.Cases[0].State = "fine" },
		"too few samples":          func(s *Samples) { s.Cases[0].Head = s.Cases[0].Head[1:] },
		"no allocation count":      func(s *Samples) { delete(s.Cases[0].Head[0], "allocs/op") },
		"markup for a unit":        func(s *Samples) { s.Cases[0].Head[0]["<b>"] = 1 },
		"one commit":               func(s *Samples) { s.Head.Commit = s.Base.Commit },
		"a short commit":           func(s *Samples) { s.Head.Commit = "2222" },
		"markup in the host":       func(s *Samples) { s.Host.CPU = "<img src=x>" },
		"samples on a missed case": func(s *Samples) { s.Cases[0].State = stateMissing },
		"a case twice":             func(s *Samples) { s.Cases = append(s.Cases, s.Cases[0]) },
	} {
		s := samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0)))
		edit(s)
		if err := s.validate(); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := decodeSamples([]byte(`{"set": "small", "extra": 1}`)); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Errorf("an unknown field: %v", err)
	}
}

// the samples are one document, white space after it aside, and a sample's every value is a number
func TestSamplesAreOneDocumentOfNumbers(t *testing.T) {
	good, err := json.Marshal(samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0))))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(good, []byte(`"allocs/op":0`)) {
		t.Fatalf("the samples hold no allocation count of 0:\n%s", good)
	}
	if _, err := decodeSamples(append(slices.Clone(good), " \n"...)); err != nil {
		t.Errorf("white space after the samples: %v", err)
	}
	for name, text := range map[string][]byte{
		"a bracket after the samples": append(slices.Clone(good), ']'),
		"a second value":              append(slices.Clone(good), "{}"...),
		"an allocation count of null": bytes.Replace(good, []byte(`"allocs/op":0`), []byte(`"allocs/op":null`), 1),
	} {
		if _, err := decodeSamples(text); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// whatever of a run's own words the comment shows is in a code span, where GitHub makes no link, mention or markup of it
func TestCommentShowsARunsWordsInCodeSpans(t *testing.T) {
	fields := map[string]func(*Samples, string){
		"set":         func(s *Samples, v string) { s.Set = v },
		"go":          func(s *Samples, v string) { s.Base.Go = "go1" + v },
		"cpu":         func(s *Samples, v string) { s.Host.CPU = v },
		"kernel":      func(s *Samples, v string) { s.Host.Kernel = v },
		"image":       func(s *Samples, v string) { s.Host.Image = v },
		"sample time": func(s *Samples, v string) { s.SampleTime = v },
		"untimed":     func(s *Samples, v string) { s.Untimed = []string{"esp", v} },
		"package":     func(s *Samples, v string) { s.Cases[0].Package = v },
		"name":        func(s *Samples, v string) { s.Cases[0].Name = "BenchmarkA" + v },
		"state":       func(s *Samples, v string) { s.Cases[0].State = v },
		"selected":    func(s *Samples, v string) { s.Cases[0].Selected = v },
		"unit":        func(s *Samples, v string) { s.Cases[0].Head[0][v] = 1 },
	}
	const link = "https://github.com/example/ranet3/actions/runs/7"
	// a line the unchanged samples render too, such as the heading that holds the head's commit, shows none of a field's words
	unchanged := map[string]bool{}
	plain := samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0)))
	for line := range strings.SplitSeq(render(plain, verdictOf(t, plain), link, 1, false), "\n") {
		unchanged[line] = true
	}
	for field, set := range fields {
		shown := 0
		for _, words := range []string{
			"https://example.org/login", "www.example.org/fix", "GH-1", "#1", "@someone", "a@example.org", "example/ranet3#1", headCommit[:10],
			"<img src=x>", "[a](b)", "`x`", "a|b", "a\nb", "\u202epass", "**x**", "_x_", "any words the sender likes", "example.org",
		} {
			s := samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0)))
			set(s, words)
			if s.validate() != nil {
				continue
			}
			v, err := judge(s)
			if err != nil {
				t.Fatalf("%s %q: %v", field, words, err)
			}
			for line := range strings.SplitSeq(render(s, v, link, 1, false), "\n") {
				for i := strings.Index(line, words); i >= 0; {
					if !unchanged[line] {
						shown++
					}
					if strings.Count(line[:i], "`")%2 == 0 {
						t.Errorf("%s %q is outside a code span: %s", field, words, line)
					}
					next := strings.Index(line[i+1:], words)
					if next < 0 {
						break
					}
					i += 1 + next
				}
			}
		}
		if shown == 0 && slices.Contains([]string{"cpu", "kernel", "image", "untimed", "package", "name"}, field) {
			t.Errorf("no words of %s were shown, so nothing was checked", field)
		}
	}
}

// the compact comment leaves out each row that found nothing, those of cases compared and of cases not timed, and its last
// line says how many it left out and which kinds they are
func TestCompactCommentCountsTheRowsItLeavesOut(t *testing.T) {
	s := samplesOf(
		compared("BenchmarkA", madeUp(100, 0), madeUp(100, 3)),
		compared("BenchmarkB", madeUp(100, 0), madeUp(100, 0)),
		compared("BenchmarkC", madeUp(100, 0), madeUp(100, 0)),
		Case{caseName: caseName{"esp", "BenchmarkD"}, State: stateSameBinary, Selected: "small set"},
		Case{caseName: caseName{"esp", "BenchmarkE"}, State: stateNew, Selected: "small set"},
		Case{caseName: caseName{"esp", "BenchmarkF"}, State: stateLeftOut, Selected: "small set"},
	)
	v := verdictOf(t, s)
	const closing = "\nThe run's summary holds 5 more rows: cases compared with no finding, and cases with the same binary at both " +
		"revisions, new at the head, or left out since they need root.\n"
	full, compact := render(s, v, "", 0, false), render(s, v, "", 0, true)
	if strings.Contains(full, "summary holds") {
		t.Errorf("the full comment says rows are left out:\n%s", full)
	}
	if !strings.HasSuffix(compact, closing) {
		t.Errorf("the compact comment does not end with %q:\n%s", closing, compact)
	}
	for _, c := range s.Cases {
		row := "`" + c.Name + "` |"
		if !strings.Contains(full, row) {
			t.Errorf("the full comment has no row of %s", c.Name)
		}
		if strings.Contains(compact, row) != (c.Name == "BenchmarkA") {
			t.Errorf("the compact comment shows the row of %s: %v", c.Name, strings.Contains(compact, row))
		}
	}
}
