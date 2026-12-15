// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// the fixture module at the base and the head
// alpha's code changes and its test files do not: Grow allocates at the head, Check fails there, and a comment is added to
// Work, which changes no fixture
// theta's test file changes: BenchmarkGone goes, BenchmarkNew comes and fixtureSize grows, which changes the fixture of
// each of its benchmarks, and kappa's unit test changes beside its benchmark, which changes its fixture all the same
// gamma imports alpha and changes nothing itself, far imports gamma, and beta and delta change nothing and import nothing
// wire imports the wireguard module, which changes beside the fixture module
// data's benchmark reads a testdata file that alone changes
// epsilon's binary exits at the head without a word of failure, as one that crashes or runs out of time does
// eta's exits with a status of its own after its last result at the head, and zeta's does at both
// deleted goes whole at the head, emptied loses its benchmarks, and moved is renamed to renamed
// BenchmarkPair, the same at both, has a sound case and one that fails, whose failure fails the benchmark above both
// gamma's BenchmarkLate, the same at both, fails past its first iteration, so it passes the probe and fails the calibration
var (
	fixtureCommon = map[string]string{
		"go.mod":              "module example.org/fixture\n\ngo 1.27\n\nrequire " + wireguardModule + " v0.0.0\n\nreplace " + wireguardModule + " => ../wireguard\n",
		"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
		"far/far.go":          "package far\n\nimport \"example.org/fixture/gamma\"\n\nfunc Thrice(n int) int { return gamma.Twice(n) + n }\n",
		"far/f_test.go":       oneBenchmark("far", "BenchmarkFar", "Thrice(8)"),
		"wire/wire.go":        "package wire\n\nimport \"" + wireguardModule + "/tun\"\n\nfunc Step(n int) int { return tun.Step(n) }\n",
		"wire/w_test.go":      oneBenchmark("wire", "BenchmarkWire", "Step(8)"),
		"data/data.go":        "package data\n\nfunc Sum(text []byte) int { return len(text) }\n",
		"data/d_test.go": "package data\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc BenchmarkData(b *testing.B) {\n" +
			"\ttext, err := os.ReadFile(\"testdata/in\")\n\tif err != nil {\n\t\tb.Fatal(err)\n\t}\n\tfor b.Loop() {\n\t\tSum(text)\n\t}\n}\n",
		"zeta/zeta.go":       "package zeta\n",
		"zeta/z_test.go":     leavesWith("zeta", 4),
		"eta/eta.go":         "package eta\n",
		"emptied/emptied.go": "package emptied\n\nfunc One() int { return 1 }\n",
		"beta/beta.go":       "package beta\n",
		"beta/b_test.go":     "package beta\n\nimport \"testing\"\n\nfunc BenchmarkB(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n",
		"gamma/gamma.go":     "package gamma\n\nimport \"example.org/fixture/alpha\"\n\nfunc Twice(n int) int { return 2 * alpha.Work(n) }\n",
		"gamma/g_test.go": "package gamma\n\nimport \"testing\"\n\nvar sink int\n\n" +
			"func BenchmarkTwice(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Twice(8)\n\t}\n}\n\n" +
			"func BenchmarkLate(b *testing.B) {\n\tif b.N > 1 {\n\t\tb.Fatal(\"more iterations than the fixture takes\")\n\t}\n\tsink = Twice(1)\n}\n",
		"delta/delta.go":  "package delta\n",
		"delta/d_test.go": "package delta\n\nimport \"testing\"\n\nfunc BenchmarkD(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n",
		"theta/theta.go":  "package theta\n\nfunc Work(n int) int { return n }\n",
		"kappa/kappa.go":  "package kappa\n\nfunc Work(n int) int { return n }\n",
		"alpha/a_test.go": alphaTests,
	}
	onlyBase = map[string]string{
		"../wireguard/tun/tun.go": "package tun\n\nfunc Step(n int) int { return n + 1 }\n",
		"data/testdata/in":        "0123456789abcdef",
		"eta/e_test.go":           leavesWith("eta", 0),
		"deleted/deleted.go":      "package deleted\n\nfunc One() int { return 1 }\n",
		"deleted/d_test.go":       oneBenchmark("deleted", "BenchmarkDeleted", "One()"),
		"emptied/e_test.go":       oneBenchmark("emptied", "BenchmarkEmptied", "One()"),
		"moved/moved.go":          "package moved\n\nfunc One() int { return 1 }\n",
		"moved/m_test.go":         oneBenchmark("moved", "BenchmarkMoved", "One()"),
		"theta/t_test.go": `package theta

import "testing"

var sink int

func fixtureSize() int { return 8 }

func BenchmarkGone(b *testing.B) {
	for b.Loop() {
		sink = Work(1)
	}
}

func BenchmarkFixture(b *testing.B) {
	for b.Loop() {
		sink = Work(fixtureSize())
	}
}
`,
		"kappa/k_test.go": kappaTests("Work(1) is not 1"),
	}
	onlyHead = map[string]string{
		"../wireguard/tun/tun.go": "package tun\n\nfunc Step(n int) int { return n + 2 }\n",
		"data/testdata/in":        "0123",
		"eta/e_test.go":           leavesWith("eta", 5),
		"renamed/moved.go":        "package renamed\n\nfunc One() int { return 1 }\n",
		"renamed/m_test.go":       oneBenchmark("renamed", "BenchmarkMoved", "One()"),
		"theta/t_test.go": `package theta

import "testing"

var sink int

func fixtureSize() int { return 16 }

func BenchmarkFixture(b *testing.B) {
	for b.Loop() {
		sink = Work(fixtureSize())
	}
}

func BenchmarkNew(b *testing.B) {
	for b.Loop() {
		sink = Work(2)
	}
}
`,
		"kappa/k_test.go": kappaTests("Work(1) differs from 1"),
	}
	alphaBase = map[string]string{
		"alpha/alpha.go": `package alpha

func Work(n int) int {
	s := 0
	for i := range n {
		s += i
	}
	return s
}

func Grow() any { return 1 }

func Check() error { return nil }
`,
	}
	alphaHead = map[string]string{
		"alpha/alpha.go": `package alpha

import "errors"

// Work sums the numbers below n, and this comment, which the head alone holds, changes nothing the benchmarks run
func Work(n int) int {
	s := 0
	for i := range n {
		s += i
	}
	return s
}

func Grow() any { return make([]byte, 64) }

func Check() error { return errors.New("broken") }
`,
	}
	epsilonBase = map[string]string{
		"epsilon/epsilon.go": "package epsilon\n",
		"epsilon/e_test.go":  "package epsilon\n\nimport \"testing\"\n\nfunc BenchmarkExit(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n",
	}
	epsilonHead = map[string]string{
		"epsilon/epsilon.go": "package epsilon\n",
		"epsilon/e_test.go":  "package epsilon\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc BenchmarkExit(b *testing.B) {\n\tos.Exit(3)\n}\n",
	}
)

// alphaTests are alpha's test files, the same at both commits
const alphaTests = `package alpha

import "testing"

var sink any

func size() int { return 64 }

func BenchmarkWork(b *testing.B) {
	for _, name := range []string{"plain", "a mux's SPI under ECT(0)"} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				sink = Work(size())
			}
		})
	}
}

func BenchmarkGrow(b *testing.B) {
	for b.Loop() {
		sink = Grow()
	}
}

func BenchmarkCheck(b *testing.B) {
	for b.Loop() {
		if err := Check(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSkips(b *testing.B) { b.Skip("needs root") }

func BenchmarkPair(b *testing.B) {
	b.Run("sound", func(b *testing.B) {
		for b.Loop() {
			sink = Work(4)
		}
	})
	b.Run("broken", func(b *testing.B) { b.Fatal("broken") })
}

func BenchmarkNoTime(b *testing.B) {
	for b.Loop() {
		sink = Work(1)
	}
	b.ReportMetric(0, "ns/op")
}
`

// kappaTests are kappa's test file, whose unit test logs message and whose benchmark never reaches it
func kappaTests(message string) string {
	return "package kappa\n\nimport \"testing\"\n\nvar sink int\n\nfunc BenchmarkKappa(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Work(8)\n\t}\n}\n\n" +
		"func TestWork(t *testing.T) { t.Log(\"" + message + "\") }\n"
}

// oneBenchmark is a test file of package pkg whose benchmark name runs call
func oneBenchmark(pkg, name, call string) string {
	return "package " + pkg + "\n\nimport \"testing\"\n\nvar sink int\n\nfunc " + name + "(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = " + call + "\n\t}\n}\n"
}

// leavesWith is a test file of package pkg whose one benchmark reports its result before the binary ends with status
func leavesWith(pkg string, status int) string {
	return "package " + pkg + "\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(m.Run() + " + strconv.Itoa(status) + ") }\n\n" +
		"func BenchmarkLeaves(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n"
}

// buildSet writes the fixture module at one revision and builds its test binaries as pkgs/ranet3-benchmarks lays them out
func buildSet(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	src := filepath.Join(dir, "src")
	packages := map[string]bool{}
	for name, text := range files {
		if strings.HasSuffix(name, "_test.go") {
			packages[filepath.Dir(name)] = true
		}
		path := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for pkg := range packages {
		out := filepath.Join(dir, "tests", pkg, binaryName)
		cmd := exec.Command("go", "test", "-c", "-ldflags=-buildid=", "-o", out, "./"+pkg)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOFLAGS=-trimpath", "GOTOOLCHAIN=local", "GOWORK=off", "CGO_ENABLED=0")
		if text, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go test -c ./%s: %v\n%s", pkg, err, text)
		}
	}
	return dir
}

// fixtureSets are the fixture's two sets, built once for every test that runs one under root, which TestMain removes
var fixtureSets struct {
	root, base, head string
}

// fixturePlan is a plan over the fixture's two revisions
func fixturePlan(t *testing.T, name string, small []caseName, root map[caseName]bool) plan {
	t.Helper()
	if fixtureSets.base == "" {
		dir, err := os.MkdirTemp("", "fixture")
		if err != nil {
			t.Fatal(err)
		}
		fixtureSets.root = dir
		fixtureSets.base = buildSet(t, filepath.Join(dir, "base"), mapsUnion(fixtureCommon, alphaBase, epsilonBase, onlyBase))
		fixtureSets.head = buildSet(t, filepath.Join(dir, "head"), mapsUnion(fixtureCommon, alphaHead, epsilonHead, onlyHead))
	}
	base, err := loadSet("base", fixtureSets.base, baseCommit)
	if err != nil {
		t.Fatal(err)
	}
	head, err := loadSet("head", fixtureSets.head, headCommit)
	if err != nil {
		t.Fatal(err)
	}
	return plan{
		set: name, base: base, head: head, runner: newRunner(1, io.Discard),
		samples: 3, sampleTime: time.Millisecond, small: small, rootOnly: root,
	}
}

func mapsUnion(all ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range all {
		maps.Copy(out, m)
	}
	return out
}

func statesOf(s *Samples) map[caseName]string {
	out := map[caseName]string{}
	for _, c := range s.Cases {
		out[c.caseName] = c.State + ", " + c.Selected
	}
	return out
}

func TestFullSetGivesEachCaseItsState(t *testing.T) {
	s, err := collect(fixturePlan(t, "full", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := map[caseName]string{
		{"alpha", "BenchmarkWork/plain"}:                    "compared, full set",
		{"alpha", "BenchmarkWork/a_mux's_SPI_under_ECT(0)"}: "compared, full set",
		{"alpha", "BenchmarkGrow"}:                          "compared, full set",
		{"alpha", "BenchmarkCheck"}:                         "failed at head, full set",
		{"alpha", "BenchmarkSkips"}:                         "skipped, full set",
		{"alpha", "BenchmarkPair/sound"}:                    "compared, full set",
		{"alpha", "BenchmarkPair/broken"}:                   "failed at both, full set",
		{"alpha", "BenchmarkNoTime"}:                        "no time measured, full set",
		{"theta", "BenchmarkGone"}:                          "missing at head, full set",
		{"theta", "BenchmarkFixture"}:                       "fixture changed, full set",
		{"theta", "BenchmarkNew"}:                           "new at head, full set",
		{"kappa", "BenchmarkKappa"}:                         "fixture changed, full set",
		{"far", "BenchmarkFar"}:                             "compared, full set",
		{"wire", "BenchmarkWire"}:                           "compared, full set",
		{"data", "BenchmarkData"}:                           "fixture changed, full set",
		{"zeta", "BenchmarkLeaves"}:                         "failed at both, full set",
		{"eta", "BenchmarkLeaves"}:                          "failed at head, full set",
		{"deleted", "BenchmarkDeleted"}:                     "missing at head, full set",
		{"emptied", "BenchmarkEmptied"}:                     "missing at head, full set",
		{"moved", "BenchmarkMoved"}:                         "missing at head, full set",
		{"renamed", "BenchmarkMoved"}:                       "new at head, full set",
		{"beta", "BenchmarkB"}:                              "same binary, full set",
		{"gamma", "BenchmarkTwice"}:                         "compared, full set",
		{"gamma", "BenchmarkLate"}:                          "failed at base, full set",
		{"delta", "BenchmarkD"}:                             "same binary, full set",
		{"epsilon", "BenchmarkExit"}:                        "failed at head, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if len(s.Untimed) != 0 {
		t.Errorf("the full set left %v untimed", s.Untimed)
	}
	v, err := judge(s)
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != verdictFail {
		t.Errorf("got %s", v.Verdict)
	}
	for _, j := range v.Cases {
		if j.Name == "BenchmarkGrow" && !slices.Equal(j.Findings, []string{findingNewAllocation}) {
			t.Errorf("BenchmarkGrow: %v", j.Findings)
		}
	}
	for _, c := range s.Cases {
		if c.State == stateCompared && (len(c.Base) != 3 || len(c.Head) != 3 || c.Iterations < 1) {
			t.Errorf("%s: %d iterations, %d and %d samples", c.Name, c.Iterations, len(c.Base), len(c.Head))
		}
	}
	if text := render(s, v, "", 0, false); !strings.Contains(text, "`alpha` `BenchmarkGrow`") || !strings.Contains(text, "### Benchmarks: fail") {
		t.Errorf("the summary:\n%s", text)
	}
}

// the pull request's set is the small set and every case of a package the change touches, that imports one it touches or the
// wireguard module it touches, or that has no benchmark left, and a package two imports away is named and not run
func TestPullRequestSetTakesAffectedPackages(t *testing.T) {
	small := []caseName{{"beta", "BenchmarkB"}, {"alpha", "BenchmarkWork/a_mux's_SPI_under_ECT(0)"}, {"delta", "BenchmarkNoSuch"}}
	s, err := collect(fixturePlan(t, "pr", small, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := statesOf(s)
	for name, want := range map[caseName]string{
		{"alpha", "BenchmarkWork/a_mux's_SPI_under_ECT(0)"}: "compared, small set",
		{"alpha", "BenchmarkWork/plain"}:                    "compared, affected",
		{"alpha", "BenchmarkGrow"}:                          "compared, affected",
		{"gamma", "BenchmarkTwice"}:                         "compared, affected",
		{"beta", "BenchmarkB"}:                              "same binary, small set",
		{"delta", "BenchmarkNoSuch"}:                        "missing, small set",
		{"wire", "BenchmarkWire"}:                           "compared, affected",
		{"data", "BenchmarkData"}:                           "fixture changed, affected",
		{"deleted", "BenchmarkDeleted"}:                     "missing at head, affected",
		{"emptied", "BenchmarkEmptied"}:                     "missing at head, affected",
		{"moved", "BenchmarkMoved"}:                         "missing at head, affected",
		{"renamed", "BenchmarkMoved"}:                       "new at head, affected",
	} {
		if got[name] != want {
			t.Errorf("%v: got %q, want %q", name, got[name], want)
		}
	}
	if _, ok := got[caseName{"delta", "BenchmarkD"}]; ok {
		t.Error("delta, which the change does not touch, ran whole")
	}
	if want := []string{"far"}; !slices.Equal(s.Untimed, want) {
		t.Errorf("untimed %v, want %v", s.Untimed, want)
	}
	v, err := judge(s)
	if err != nil {
		t.Fatal(err)
	}
	if text := render(s, v, "", 0, false); !strings.Contains(text, "none of their cases beyond the small set ran: `far`\n") {
		t.Errorf("the summary does not name far:\n%s", text)
	}
}

// the fixture of a benchmark holds its package's testdata, whatever becomes of the binary
func TestFixtureHoldsTestdata(t *testing.T) {
	p := fixturePlan(t, "full", nil, nil)
	digests := map[string]bool{}
	for _, s := range []*set{p.base, p.head} {
		digest, err := s.src.fixture("data")
		if err != nil {
			t.Fatal(err)
		}
		digests[digest] = true
	}
	if len(digests) != 2 {
		t.Error("a testdata file changed and the fixture did not")
	}
}

// the failure line of one benchmark explains the status 1 the testing package ends with and no other end
func TestFailureLineExplainsNoOtherEnd(t *testing.T) {
	out := output{failed: []string{"BenchmarkA"}, results: []result{{name: "BenchmarkB"}}}
	for status, broken := range map[string]bool{"1": false, "3": true} {
		err := exec.Command("sh", "-c", "exit "+status).Run()
		if r := newReport(out, fmt.Errorf("the run: %w", err)); r.broken != broken || r.failedAt("BenchmarkB") != broken {
			t.Errorf("status %s: broken %v, BenchmarkB failed %v", status, r.broken, r.failedAt("BenchmarkB"))
		}
	}
	if r := newReport(out, errors.New("stopped after 1m")); !r.broken {
		t.Error("a run stopped at its time limit is taken as explained")
	}
}

// a run that fails leaves its own words in the log: a probe's, and a calibration's past the probe's single iteration
func TestFailedRunSaysWhy(t *testing.T) {
	p := fixturePlan(t, "full", nil, nil)
	var log strings.Builder
	p.runner = newRunner(1, &log)
	if _, err := collect(p); err != nil {
		t.Fatal(err)
	}
	text := log.String()
	for _, want := range []string{
		"gamma BenchmarkLate: calibration at base: exit status 1, its output ending in\n",
		"more iterations than the fixture takes",
		"alpha: probe at head: exit status 1, its output ending in\n",
		"epsilon: probe at head: exit status 3, its output ending in\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the log lacks %q:\n%s", want, text)
		}
	}
}

func TestLastLinesAreBounded(t *testing.T) {
	var text []byte
	for i := range 100 {
		text = fmt.Appendf(text, "line %d\n", i)
	}
	if got, want := lastLines(text), "    line 88\n"; !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "    line 99") {
		t.Errorf("got %q", got)
	}
	long := lastLines(bytes.Repeat([]byte("x"), 3*failureBytes))
	if len(long) != len("    ")+failureBytes {
		t.Errorf("a line of %d bytes left %d", 3*failureBytes, len(long))
	}
}

// a benchmark that needs root is left out where the head still holds it, and its failure or its absence there is read first
func TestRootOnlyCaseIsLeftOutOnlyWhereItStands(t *testing.T) {
	root := map[caseName]bool{
		{"alpha", "BenchmarkSkips"}: true, {"alpha", "BenchmarkNoSuch"}: true, {"theta", "BenchmarkGone"}: true, {"epsilon", "BenchmarkExit"}: true,
	}
	s, err := collect(fixturePlan(t, "full", nil, root))
	if err != nil {
		t.Fatal(err)
	}
	got := statesOf(s)
	for name, want := range map[caseName]string{
		{"alpha", "BenchmarkSkips"}:  "left out, needs root, full set",
		{"alpha", "BenchmarkNoSuch"}: "missing, full set",
		{"theta", "BenchmarkGone"}:   "missing at head, full set",
		{"epsilon", "BenchmarkExit"}: "failed at head, full set",
	} {
		if got[name] != want {
			t.Errorf("%v: got %q, want %q", name, got[name], want)
		}
	}
}

func TestCPUModelIsPlainText(t *testing.T) {
	for _, c := range [][2]string{
		{"processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz\nprocessor\t: 1\n", "Intel(R) Xeon(R) Platinum 8370C CPU at 2.80GHz"},
		{"processor\t: 0\nmodel name\t: AMD EPYC 7763 64-Core Processor\n", "AMD EPYC 7763 64-Core Processor"},
		{"processor\t: 0\n", ""},
	} {
		if got := cpuModel(c[0]); got != c[1] || !plainText.MatchString(got) {
			t.Errorf("%q: got %q, want %q", c[0], got, c[1])
		}
	}
}

// a set named by a path relative to the working directory runs its binaries all the same, each in its package's directory
func TestSetAtARelativePathRuns(t *testing.T) {
	p := fixturePlan(t, "full", nil, nil)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, fixtureSets.base)
	if err != nil {
		t.Fatal(err)
	}
	s, err := loadSet("base", rel, baseCommit)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := p.runner.run(s, "beta", ".", "1x", time.Minute); err != nil || len(out.results) != 1 {
		t.Errorf("%d results, %v", len(out.results), err)
	}
}

const (
	// heldOutput is how long a process the test binary leaves running holds the binary's output open
	heldOutput = 5 * time.Second
	// testOutputDelay is the runner's outputDelay in the test, well short of heldOutput
	testOutputDelay = 100 * time.Millisecond
)

// a binary that leaves a process holding its output open fails once outputDelay has passed, and holds up nothing
func TestRunEndsThoughAProcessHoldsItsOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, binaryName)
	script := fmt.Sprintf("#!/bin/sh\nsleep %d &\nprintf 'BenchmarkA\\t1\\t100 ns/op\\n'\n", int(heldOutput/time.Second))
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &set{binaries: map[string]string{"p": binary}, src: &source{dir: dir}}
	r := newRunner(1, io.Discard)
	r.outputDelay = testOutputDelay
	start := time.Now()
	out, err := r.run(s, "p", ".", "1x", time.Minute)
	if took := time.Since(start); err == nil || took >= heldOutput {
		t.Errorf("the run took %v and ended in %v", took, err)
	}
	if len(out.results) != 1 || out.results[0].name != "BenchmarkA" {
		t.Errorf("the run read the results %+v, want BenchmarkA's", out.results)
	}
	if !errors.Is(err, exec.ErrWaitDelay) {
		t.Errorf("the run ended in %v, want %v", err, exec.ErrWaitDelay)
	}
	if !newReport(out, err).failedAt("BenchmarkA") {
		t.Error("the case of a binary whose output was cut off did not fail")
	}
}

// siblingBenchmarks fail x-4 on its first run beside an x that reports its result in A, skips in B, fails its first run in C
// and runs a case of its own in D, in E, x-4 fails before x skips, and in F, x-4 runs alone
const siblingBenchmarks = `package p

import "testing"

var sink int

func fails(b *testing.B) { b.Fatal("broken") }

func works(b *testing.B) {
	for b.Loop() {
		sink = Work(8)
	}
}

func BenchmarkA(b *testing.B) {
	b.Run("x", works)
	b.Run("x-4", fails)
}

func BenchmarkB(b *testing.B) {
	b.Run("x", func(b *testing.B) { b.Skip("needs root") })
	b.Run("x-4", fails)
}

func BenchmarkC(b *testing.B) {
	b.Run("x", fails)
	b.Run("x-4", fails)
}

func BenchmarkD(b *testing.B) {
	b.Run("x", func(b *testing.B) { b.Run("y", works) })
	b.Run("x-4", fails)
}

func BenchmarkE(b *testing.B) {
	b.Run("x-4", fails)
	b.Run("x", func(b *testing.B) { b.Skip("needs root") })
}

func BenchmarkF(b *testing.B) {
	b.Run("x-4", fails)
}
`

// comparePackage runs the full set at 4 GOMAXPROCS over a package p whose test file is base at the base and head at the head,
// and whose Work differs, so its binaries differ, with root naming the benchmarks that need root
func comparePackage(t *testing.T, base, head string, root map[caseName]bool) (*Samples, *Verdict) {
	t.Helper()
	return comparePackageLogging(t, base, head, root, io.Discard)
}

// comparePackageLogging is comparePackage writing the runner's log to log
func comparePackageLogging(t *testing.T, base, head string, root map[caseName]bool, log io.Writer) (*Samples, *Verdict) {
	t.Helper()
	dir := t.TempDir()
	sets := map[string]*set{}
	for label, side := range map[string]struct{ test, step, commit string }{"base": {base, "1", baseCommit}, "head": {head, "2", headCommit}} {
		built := buildSet(t, filepath.Join(dir, label), map[string]string{
			"go.mod":              "module example.org/fixture\n\ngo 1.27\n",
			"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
			"p/p_test.go":         side.test,
			"p/p.go":              "package p\n\nfunc Work(n int) int { return n + " + side.step + " }\n",
		})
		s, err := loadSet(label, built, side.commit)
		if err != nil {
			t.Fatal(err)
		}
		sets[label] = s
	}
	s, err := collect(plan{set: "full", base: sets["base"], head: sets["head"], runner: newRunner(4, log), samples: 3,
		sampleTime: time.Millisecond, rootOnly: root})
	if err != nil {
		t.Fatal(err)
	}
	v, err := judge(s)
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

// at 4 GOMAXPROCS, x-4 fails its first run at both commits, whose binaries differ while the fixtures are the same, beside each
// x of siblingBenchmarks and alone: every x keeps its own state, x-4 is a case of its own that failed at both, and no x is
// named where none ran
func TestSiblingNamedWithTheSuffixFailsTheComparison(t *testing.T) {
	s, v := comparePackage(t, siblingBenchmarks, siblingBenchmarks, nil)
	want := map[caseName]string{
		{"p", "BenchmarkA/x"}:   "compared, full set",
		{"p", "BenchmarkA/x-4"}: "failed at both, full set",
		{"p", "BenchmarkB/x"}:   "skipped, full set",
		{"p", "BenchmarkB/x-4"}: "failed at both, full set",
		{"p", "BenchmarkC/x"}:   "failed at both, full set",
		{"p", "BenchmarkC/x-4"}: "failed at both, full set",
		{"p", "BenchmarkD/x/y"}: "compared, full set",
		{"p", "BenchmarkD/x-4"}: "failed at both, full set",
		{"p", "BenchmarkE/x"}:   "skipped, full set",
		{"p", "BenchmarkE/x-4"}: "failed at both, full set",
		{"p", "BenchmarkF/x-4"}: "failed at both, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictIncomplete {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictIncomplete)
	}
}

// R's one case x skips at both commits, and at the head R's own code fails after it, which only R's failure line tells: R is
// a case of its own that failed at the head, whether R needs root or not, and the comparison fails
func TestParentThatFailsAfterItsCaseSkippedFailsTheComparison(t *testing.T) {
	base := "package p\n\nimport \"testing\"\n\nfunc BenchmarkR(b *testing.B) {\n\tb.Run(\"x\", func(b *testing.B) { b.Skip(\"needs root\") })\n}\n"
	head := strings.Replace(base, "\n}\n", "\n\tb.Fatal(\"the setup after the case fails\")\n}\n", 1)
	for name, c := range map[string]struct {
		root map[caseName]bool
		x    string
	}{
		"root only": {map[caseName]bool{{"p", "BenchmarkR"}: true}, "left out, needs root, full set"},
		"plain":     {nil, "skipped, full set"},
	} {
		s, v := comparePackage(t, base, head, c.root)
		want := map[caseName]string{{"p", "BenchmarkR"}: "failed at head, full set", {"p", "BenchmarkR/x"}: c.x}
		if got := statesOf(s); !maps.Equal(got, want) {
			t.Errorf("%s: got %v\nwant %v", name, got, want)
		}
		if v.Verdict != verdictFail {
			t.Errorf("%s: the verdict is %s, want %s", name, v.Verdict, verdictFail)
		}
	}
}

// a benchmark's failure line fails a case under it that printed nothing only where no failure line under it explains it,
// so its own code failed, and where another case's does, the case runs alone, which tells the two apart. In C, x reports
// at the base and is gone at the head while y fails at both, so x is missing at the head. K is C with b.Run("x/y") for y,
// which a run of x alone runs too, so x is missing at the head there as well. In P, whose own code fails at the head
// before it runs x, x fails with it. In A, whose own code fails at one commit after its failing y and before x, x fails at
// that commit
func TestCaseFailsThroughItsParentOnlyWhereTheParentsOwnCodeFailed(t *testing.T) {
	header := "package p\n\nimport \"testing\"\n\nvar sink int\n\n" +
		"func works(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Work(8)\n\t}\n}\n\nfunc fails(b *testing.B) { b.Fatal(\"broken\") }\n\n"
	sound := header + "func BenchmarkA(b *testing.B) {\n\tb.Run(\"y\", fails)\n\tb.Run(\"x\", works)\n}\n"
	broken := header + "func BenchmarkA(b *testing.B) {\n\tb.Run(\"y\", fails)\n\tb.Fatal(\"the setup after y fails\")\n\tb.Run(\"x\", works)\n}\n"
	for name, c := range map[string]struct {
		base, head string
		want       map[caseName]string
		verdict    string
	}{
		"a parent failing after a failing case at the head": {
			sound, broken,
			map[caseName]string{{"p", "BenchmarkA/x"}: "failed at head, full set", {"p", "BenchmarkA/y"}: "failed at both, full set"},
			verdictFail,
		},
		"a parent failing after a failing case at the base": {
			broken, sound,
			map[caseName]string{{"p", "BenchmarkA/x"}: "failed at base, full set", {"p", "BenchmarkA/y"}: "failed at both, full set"},
			verdictIncomplete,
		},
		"a sibling gone beside a failing case": {
			header + "func BenchmarkC(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"y\", fails)\n}\n",
			header + "func BenchmarkC(b *testing.B) {\n\tb.Run(\"y\", fails)\n}\n",
			map[caseName]string{{"p", "BenchmarkC/x"}: "missing at head, full set", {"p", "BenchmarkC/y"}: "failed at both, full set"},
			verdictIncomplete,
		},
		"a case gone beside a failing case named under it": {
			header + "func BenchmarkK(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"x/y\", fails)\n}\n",
			header + "func BenchmarkK(b *testing.B) {\n\tb.Run(\"x/y\", fails)\n}\n",
			map[caseName]string{{"p", "BenchmarkK/x"}: "missing at head, full set", {"p", "BenchmarkK/x/y"}: "failed at both, full set"},
			verdictIncomplete,
		},
		"a parent failing before its case": {
			header + "func BenchmarkP(b *testing.B) {\n\tb.Run(\"x\", works)\n}\n",
			header + "func BenchmarkP(b *testing.B) {\n\tb.Fatal(\"the setup fails\")\n\tb.Run(\"x\", works)\n}\n",
			map[caseName]string{{"p", "BenchmarkP"}: "failed at head, full set", {"p", "BenchmarkP/x"}: "failed at head, full set"},
			verdictFail,
		},
	} {
		s, v := comparePackage(t, c.base, c.head, nil)
		if got := statesOf(s); !maps.Equal(got, c.want) {
			t.Errorf("%s: got %v\nwant %v", name, got, c.want)
		}
		if v.Verdict != c.verdict {
			t.Errorf("%s: the verdict is %s, want %s", name, v.Verdict, c.verdict)
		}
	}
}

// a case's own record comes before the skip of a benchmark it runs under or is named as if it did: b.Run("x/y") beside
// b.Run("x") is named BenchmarkF/x/y, and it fails at the head or is timed beside a skipped x, and S/x is timed though S
// skips after it, while x and S are skipped cases of their own
func TestCaseKeepsItsOwnRecordBesideASkip(t *testing.T) {
	header := "package p\n\nimport \"testing\"\n\nvar sink int\n\n" +
		"func works(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Work(8)\n\t}\n}\n\nfunc skips(b *testing.B) { b.Skip(\"needs root\") }\n\n"
	for name, c := range map[string]struct {
		benchmark string
		want      map[caseName]string
		verdict   string
	}{
		"a case failing at the head beside a skip": {
			"func BenchmarkF(b *testing.B) {\n\tb.Run(\"x\", skips)\n\tb.Run(\"x/y\", func(b *testing.B) {\n" +
				"\t\tif Work(0) == 2 {\n\t\t\tb.Fatal(\"broken at the head\")\n\t\t}\n\t\tworks(b)\n\t})\n}\n",
			map[caseName]string{{"p", "BenchmarkF/x"}: "skipped, full set", {"p", "BenchmarkF/x/y"}: "failed at head, full set"},
			verdictFail,
		},
		"a case reporting beside a skip": {
			"func BenchmarkF(b *testing.B) {\n\tb.Run(\"x\", skips)\n\tb.Run(\"x/y\", works)\n}\n",
			map[caseName]string{{"p", "BenchmarkF/x"}: "skipped, full set", {"p", "BenchmarkF/x/y"}: "compared, full set"},
			verdictIncomplete,
		},
		"a parent skipping after its case": {
			"func BenchmarkS(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Skip(\"the rest needs root\")\n}\n",
			map[caseName]string{{"p", "BenchmarkS"}: "skipped, full set", {"p", "BenchmarkS/x"}: "compared, full set"},
			verdictIncomplete,
		},
	} {
		file := header + c.benchmark
		s, v := comparePackage(t, file, file, nil)
		if got := statesOf(s); !maps.Equal(got, c.want) {
			t.Errorf("%s: got %v\nwant %v", name, got, c.want)
		}
		if v.Verdict != c.verdict {
			t.Errorf("%s: the verdict is %s, want %s", name, v.Verdict, c.verdict)
		}
	}
}

// targetedSkip skips A where it runs as the only benchmark selected at the head, so x reports in the probe and skips in
// its timed runs there
const targetedSkip = `package p

import (
	"flag"
	"testing"
)

var sink int

func BenchmarkA(b *testing.B) {
	if flag.Lookup("test.bench").Value.String() != "." && Work(0) == 2 {
		b.Skip("needs root when run alone")
	}
	b.Run("x", func(b *testing.B) {
		for b.Loop() {
			sink = Work(8)
		}
	})
}
`

// a timed run that reports no result and the skip of a benchmark the case runs under leaves the case skipped
func TestCaseWhoseParentSkipsInItsTimedRunReadsSkipped(t *testing.T) {
	s, v := comparePackage(t, targetedSkip, targetedSkip, nil)
	if got, want := statesOf(s), map[caseName]string{{"p", "BenchmarkA/x"}: "skipped, full set"}; !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictIncomplete {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictIncomplete)
	}
}

// b.Run("x") beside b.Run("x/y") makes A/x, which reports a result, a case of its own and not a benchmark x/y runs under.
// A run of A/x alone runs A/x/y too, so it reads failed at the base, by a run that reported 2 results, and incomplete, while
// A/x/y is timed
func TestCaseNamedAsTheParentOfAnotherIsKept(t *testing.T) {
	file := "package p\n\nimport \"testing\"\n\nvar sink int\n\n" +
		"func works(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Work(8)\n\t}\n}\n\n" +
		"func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"x/y\", works)\n}\n"
	var log bytes.Buffer
	s, v := comparePackageLogging(t, file, file, nil, &log)
	want := map[caseName]string{{"p", "BenchmarkA/x"}: "failed at base, full set", {"p", "BenchmarkA/x/y"}: "compared, full set"}
	if got := statesOf(s); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictIncomplete {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictIncomplete)
	}
	if !strings.Contains(log.String(), "p BenchmarkA/x: calibration at base: the run reported 2 results") {
		t.Errorf("the log does not say why A/x reads failed at the base:\n%s", log.String())
	}
}

// skipBenchmarks skip at the head alone, by Work, past their first run: S where b.N is past 1, which prints a result line of
// no iterations, and L at its second iteration of b.Loop, which prints a skip line and no result
const skipBenchmarks = `package p

import "testing"

var sink int

func BenchmarkS(b *testing.B) {
	if b.N > 1 && Work(0) == 2 {
		b.Skip("past the first run")
	}
	for range b.N {
		sink = Work(8)
	}
}

func BenchmarkL(b *testing.B) {
	i := 0
	for b.Loop() {
		i++
		if i == 2 && Work(0) == 2 {
			b.Skip("past the first iteration")
		}
		sink = Work(8)
	}
}
`

// a case that skips in its timed runs at the head after it ran in the probe reads skipped, and the comparison incomplete
func TestCaseThatSkipsPastItsFirstRunReadsSkipped(t *testing.T) {
	s, v := comparePackage(t, skipBenchmarks, skipBenchmarks, nil)
	want := map[caseName]string{{"p", "BenchmarkL"}: "skipped, full set", {"p", "BenchmarkS"}: "skipped, full set"}
	if got := statesOf(s); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictIncomplete {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictIncomplete)
	}
}

// onceBenchmark fails where the probe of the whole package asks for anything but one iteration, and at the head alone, by
// Work, past its first run, so its fixture is the same at both commits and it is timed
const onceBenchmark = `package p

import (
	"flag"
	"testing"
)

func BenchmarkZ(b *testing.B) {
	if flag.Lookup("test.bench").Value.String() == "." && flag.Lookup("test.benchtime").Value.String() != "1x" {
		b.Fatal("the probe asked for more than one iteration")
	}
	if b.N > 1 && Work(0) == 2 {
		b.Fatal("past the first iteration")
	}
}
`

// the comparison reads failure lines from the probe alone, at 1x: the head's failure past the first run shows only in its
// timed samples, as a failure of the case. A probe that ran past the first run would print the head's failure line as
// BenchmarkZ-4, which is no case, and one that asks for anything but 1x fails BenchmarkZ at both commits
func TestFailureLinesComeFromTheProbeOfOneIteration(t *testing.T) {
	s, v := comparePackage(t, onceBenchmark, onceBenchmark, nil)
	if got, want := statesOf(s), map[caseName]string{{"p", "BenchmarkZ"}: "failed at head, full set"}; !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictFail {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictFail)
	}
}

func TestEmptySelectionIsRefused(t *testing.T) {
	if _, err := collect(fixturePlan(t, "small", nil, nil)); err == nil {
		t.Error("a small set of no case ran")
	}
}
