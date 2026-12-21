// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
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
func buildSet(t *testing.T, dir string, settings buildSettings, files map[string]string) string {
	t.Helper()
	cgo := "0"
	if settings.cgo {
		cgo = "1"
	}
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
		cmd := exec.Command("go", "test", "-c", "-tags="+settings.tags, "-ldflags=-buildid=", "-o", out, "./"+pkg)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOFLAGS=-trimpath", "GOTOOLCHAIN=local", "GOWORK=off", "CGO_ENABLED="+cgo)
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
		fixtureSets.base = buildSet(t, filepath.Join(dir, "base"), buildSettings{}, mapsUnion(fixtureCommon, alphaBase, epsilonBase, onlyBase))
		fixtureSets.head = buildSet(t, filepath.Join(dir, "head"), buildSettings{}, mapsUnion(fixtureCommon, alphaHead, epsilonHead, onlyHead))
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
		set: name, base: base, head: head, runner: newRunner(t.Context(), 1, io.Discard),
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
		{"zeta", "BenchmarkLeaves"}:                         "failed with same binary, full set",
		{"eta", "BenchmarkLeaves"}:                          "failed at head, full set",
		{"deleted", "BenchmarkDeleted"}:                     "missing at head, full set",
		{"emptied", "BenchmarkEmptied"}:                     "missing at head, full set",
		{"moved", "BenchmarkMoved"}:                         "missing at head, full set",
		{"renamed", "BenchmarkMoved"}:                       "new at head, full set",
		{"beta", "BenchmarkB"}:                              "same binary, full set",
		{"gamma", "BenchmarkTwice"}:                         "compared, full set",
		{"gamma", "BenchmarkLate"}:                          "failed at both, full set",
		{"delta", "BenchmarkD"}:                             "same binary, full set",
		{"epsilon", "BenchmarkExit"}:                        "failed at head, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if len(s.Untimed) != 0 {
		t.Errorf("the full set left %v untimed", s.Untimed)
	}
	v, err := judge(t.Context(), s)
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
	v, err := judge(t.Context(), s)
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

// testing.M.Run closes a benchmark run with PASS or FAIL before returning its status
func TestProbeClosingLines(t *testing.T) {
	p := fixturePlan(t, "full", nil, nil)
	for _, c := range []struct {
		side *set
		end  string
		code int
	}{{p.base, "PASS", 0}, {p.head, "FAIL", 1}} {
		cmd := exec.Command(c.side.binaries["alpha"], "-test.run=^$", "-test.bench=^BenchmarkCheck$", "-test.benchtime=1x", "-test.benchmem", "-test.v")
		cmd.Env = p.runner.env
		cmd.Dir = filepath.Join(c.side.src.dir, "alpha")
		text, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != c.code || !bytes.HasSuffix(text, []byte("\n"+c.end+"\n")) {
			t.Fatalf("%s: expected %s and exit %d, got %v\n%s", c.side.label, c.end, c.code, err, lastLines(text))
		}
		t.Logf("%s ended with %s and exit %d", c.side.label, c.end, c.code)
	}
}

// the failure line of one benchmark explains the status 1 the testing package ends with after its line FAIL and no other end
func TestFailureLineExplainsNoOtherEnd(t *testing.T) {
	out := output{failed: []string{"BenchmarkA"}, results: []result{{name: "BenchmarkB"}}, processFailed: true, closed: true}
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
	p.runner = newRunner(t.Context(), 1, &log)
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
		{"alpha", "BenchmarkSkips"}:  "needs root, full set",
		{"alpha", "BenchmarkNoSuch"}: "missing, full set",
		{"theta", "BenchmarkGone"}:   "missing at head, full set",
		{"epsilon", "BenchmarkExit"}: "failed at head, full set",
	} {
		if got[name] != want {
			t.Errorf("%v: got %q, want %q", name, got[name], want)
		}
	}
}

// the failure of R/bad keeps R/good from the discovery run of the head, and R/good skips as expected in the run of its own
func TestRootOnlyCaseThatAFailureHidIsLeftOut(t *testing.T) {
	const (
		good = "echo '--- SKIP: BenchmarkR/good'"
		base = "echo '--- SKIP: BenchmarkR/bad'\n" + good
		head = "if [ \"$2\" = -test.bench=. ]; then\necho '--- FAIL: BenchmarkR/bad'\necho '--- FAIL: BenchmarkR'\necho FAIL\nexit 1\nfi\n" + good
	)
	p := scriptedRuns(t, base, head)
	p.rootOnly = map[caseName]bool{{"p", "BenchmarkR"}: true}
	got, v := groupOutcome(t, p)
	want := map[caseName]string{{"p", "BenchmarkR/bad"}: "failed at head, affected", {"p", "BenchmarkR/good"}: "needs root, affected"}
	if !maps.Equal(got, want) || v.Verdict != verdictFail {
		t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, verdictFail)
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
	r := newRunner(t.Context(), 1, io.Discard)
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
	p := packagePlan(t, base, head, log)
	p.rootOnly = root
	return comparison(t, p)
}

func comparison(t *testing.T, p plan) (*Samples, *Verdict) {
	t.Helper()
	s, err := collect(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := judge(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

// packagePlan is the plan comparePackage runs
func packagePlan(t *testing.T, base, head string, log io.Writer) plan {
	t.Helper()
	dir := t.TempDir()
	sets := map[string]*set{}
	for label, side := range map[string]struct{ test, step, commit string }{"base": {base, "1", baseCommit}, "head": {head, "2", headCommit}} {
		built := buildSet(t, filepath.Join(dir, label), buildSettings{}, map[string]string{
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
	return plan{set: "full", base: sets["base"], head: sets["head"], runner: newRunner(t.Context(), 4, log), samples: 3,
		sampleTime: time.Millisecond}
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
	if v.Verdict != verdictFail {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictFail)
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
		"root only": {map[caseName]bool{{"p", "BenchmarkR"}: true}, "needs root, full set"},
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
			verdictFail,
		},
		"a sibling gone beside a failing case": {
			header + "func BenchmarkC(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"y\", fails)\n}\n",
			header + "func BenchmarkC(b *testing.B) {\n\tb.Run(\"y\", fails)\n}\n",
			map[caseName]string{{"p", "BenchmarkC/x"}: "missing at head, full set", {"p", "BenchmarkC/y"}: "failed at both, full set"},
			verdictFail,
		},
		"a case gone beside a failing case named under it": {
			header + "func BenchmarkK(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"x/y\", fails)\n}\n",
			header + "func BenchmarkK(b *testing.B) {\n\tb.Run(\"x/y\", fails)\n}\n",
			map[caseName]string{{"p", "BenchmarkK/x"}: "missing at head, full set", {"p", "BenchmarkK/x/y"}: "failed at both, full set"},
			verdictFail,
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

// a group whose own code fails or panics at the base before its first case runs its cases at the head, so it failed at the
// base alone unless the cases fail there when they run together past the first iteration
func TestGroupWhoseSetupFailsAtTheBase(t *testing.T) {
	const file = `package p

import (
	"flag"
	"testing"
)

const together = %t

func group(b *testing.B) {
	if Work(0) == 1 {
		%s("the setup fails")
	}
	ran := map[string]bool{}
	for _, name := range []string{"x", "y"} {
		b.Run(name, func(b *testing.B) {
			ran[name] = true
			for b.Loop() {
				Work(1)
			}
		})
	}
	if together && len(ran) == 2 && flag.Lookup("test.benchtime").Value.String() != "1x" {
		b.Fatal("both cases ran past the first iteration")
	}
}

func BenchmarkP(b *testing.B) { %s }
`
	const top, nested = "group(b)", "b.Run(\"g\", group)"
	for _, c := range []struct {
		name, call, body, group string
		together                bool
		state, verdict          string
	}{
		{"failure", "b.Fatal", top, "BenchmarkP", false, stateFailedAtBase, verdictWarning},
		{"panic", "panic", top, "BenchmarkP", false, stateFailedAtBase, verdictWarning},
		{"failure below another", "b.Fatal", nested, "BenchmarkP/g", false, stateFailedAtBase, verdictWarning},
		{"panic below another", "panic", nested, "BenchmarkP/g", false, stateFailedAtBase, verdictWarning},
		{"failure, and one of both cases together at the head", "b.Fatal", top, "BenchmarkP", true, stateFailedAtBoth, verdictFail},
		{"panic, and a failure of both cases together at the head", "panic", top, "BenchmarkP", true, stateFailedAtBoth, verdictFail},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := fmt.Sprintf(file, c.together, c.call, c.body)
			s, v := comparePackage(t, text, text, nil)
			want := map[caseName]string{
				{"p", c.group}:        c.state + ", full set",
				{"p", c.group + "/x"}: "failed at base, full set",
				{"p", c.group + "/y"}: "failed at base, full set",
			}
			if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != c.verdict {
				t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, c.verdict)
			}
			if named := "`p` `" + c.group + "` failed at base `" + short(baseCommit) + "`"; strings.Contains(render(s, v, "", 0, false), named) == c.together {
				t.Errorf("the summary names the base's failure of %s: %t", c.group, c.together)
			}
		})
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

// a run of A/x alone runs A/x/y too, so there is no isolated sample of A/x
func TestCaseNamedAsTheParentOfAnotherIsKept(t *testing.T) {
	file := "package p\n\nimport \"testing\"\n\nvar sink int\n\n" +
		"func works(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Work(8)\n\t}\n}\n\n" +
		"func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"x/y\", works)\n}\n"
	var log bytes.Buffer
	s, v := comparePackageLogging(t, file, file, nil, &log)
	want := map[caseName]string{{"p", "BenchmarkA/x"}: "cannot run alone, full set", {"p", "BenchmarkA/x/y"}: "compared, full set"}
	if got := statesOf(s); !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictIncomplete {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictIncomplete)
	}
	if !strings.Contains(log.String(), "p BenchmarkA/x: calibration at base: the run reported 2 results") {
		t.Errorf("the log does not say why A/x has no sample:\n%s", log.String())
	}
}

// a run of A/x alone runs A/x/y too and may hold no result of A/x itself, which then says why it has no sample
func TestCaseWithoutItsOwnResultBesideOneNamedUnderIt(t *testing.T) {
	for _, c := range []struct{ alone, state string }{
		{`b.Skip("not alone")`, stateSkipped},
		{"b.Run(\"z\", works)\n\t\t\treturn", stateMissing},
	} {
		file := "package p\n\nimport (\n\t\"flag\"\n\t\"testing\"\n)\n\nvar sink int\n\n" +
			"func works(b *testing.B) {\n\tfor b.Loop() {\n\t\tsink = Work(8)\n\t}\n}\n\n" +
			"func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", func(b *testing.B) {\n" +
			"\t\tif flag.Lookup(\"test.bench\").Value.String() != \".\" {\n\t\t\t" + c.alone + "\n\t\t}\n\t\tworks(b)\n\t})\n\tb.Run(\"x/y\", works)\n}\n"
		s, v := comparePackage(t, file, file, nil)
		want := map[caseName]string{{"p", "BenchmarkA/x"}: c.state + ", full set", {"p", "BenchmarkA/x/y"}: "compared, full set"}
		if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictIncomplete {
			t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, verdictIncomplete)
		}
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

// the 1x probe names the failed case, a timed run detects failure without taking BenchmarkZ-4 for another case
func TestProbeNamesFailuresAndTimedRunsDetectThem(t *testing.T) {
	s, v := comparePackage(t, onceBenchmark, onceBenchmark, nil)
	if got, want := statesOf(s), map[caseName]string{{"p", "BenchmarkZ"}: "failed at head, full set"}; !maps.Equal(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if v.Verdict != verdictFail {
		t.Errorf("the verdict is %s, want %s", v.Verdict, verdictFail)
	}
}

func TestBaseFailureDoesNotHideMissingOrSkippedHead(t *testing.T) {
	base := `package p

import "testing"

func BenchmarkA(b *testing.B) { b.Fatal("broken") }
`
	for _, c := range []struct{ head, state string }{
		{oneBenchmark("p", "BenchmarkB", "Work(1)"), stateMissingAtHead},
		{strings.Replace(base, "b.Fatal", "b.Skip", 1), stateSkipped},
	} {
		s, v := comparePackage(t, base, c.head, nil)
		if s.Cases[0].State != c.state || exitCode(v.Verdict) != 2 {
			t.Errorf("want %s and incomplete, got %v and %s", c.state, statesOf(s), v.Verdict)
		}
	}
}

func TestBaseFailureDuringTimingChecksTheHead(t *testing.T) {
	for _, c := range []struct{ when, state, verdict string }{
		{"Work(0) == 1", stateFailedAtBase, verdictWarning},
		{"true", stateFailedAtBoth, verdictFail},
		{"sample() && Work(0) == 1", stateFailedAtBase, verdictWarning},
		{"sample()", stateFailedAtBoth, verdictFail},
	} {
		file := `package p

import (
	"flag"
	"strings"
	"testing"
)

func BenchmarkA(b *testing.B) {
	if flag.Lookup("test.bench").Value.String() != "." && (` + c.when + `) {
		b.Fatal("broken")
	}
	for b.Loop() {
		Work(1)
	}
}

func sample() bool { return strings.HasSuffix(flag.Lookup("test.benchtime").Value.String(), "x") }
`
		s, v := comparePackage(t, file, file, nil)
		if s.Cases[0].State != c.state || v.Verdict != c.verdict {
			t.Errorf("%s: want %s and %s, got %v and %s", c.when, c.state, c.verdict, statesOf(s), v.Verdict)
		}
	}
}

const (
	goodResult = `printf 'BenchmarkX\t10\t100 ns/op\t0 allocs/op\n'`
	badResult  = `printf 'BenchmarkX\t10\tNaN ns/op\n'`
	skipResult = `echo '--- SKIP: BenchmarkX'`
)

func scriptedRuns(t *testing.T, base, head string) plan {
	t.Helper()
	binary := func(label, script string) *set {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "p"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "p", "p.go"), []byte("package p\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, binaryName)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\necho PASS\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return &set{label: label, src: &source{dir: dir, context: build.Default}, binaries: map[string]string{"p": path}, digests: map[string]string{"p": label}}
	}
	return plan{base: binary("base", base), head: binary("head", head), runner: newRunner(t.Context(), 1, io.Discard), sampleTime: sampleTime, samples: samplesPerArm}
}

func TestDeclarationsFollowBinarySettings(t *testing.T) {
	dir := t.TempDir()
	load := func(label, commit, constraint string) *set {
		built := buildSet(t, filepath.Join(dir, label), buildSettings{tags: "first,second"}, map[string]string{
			"go.mod":              "module fixture\n\ngo 1.27\n",
			"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
			"p/p.go":              "package p\n\nfunc Work(n int) int { return n }\n",
			"p/p_test.go":         oneBenchmark("p", "BenchmarkA", "Work(1)"),
			"p/c_test.go":         constraint + strings.ReplaceAll(oneBenchmark("p", "BenchmarkX", "Work(1)"), "sink", "x"),
			"p/tag_test.go":       "//go:build first && second\n\n" + strings.ReplaceAll(oneBenchmark("p", "BenchmarkY", "Work(1)"), "sink", "y"),
		})
		s, err := loadSet(label, built, commit)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := load("base", baseCommit, "//go:build cgo\n\n")
	head := load("head", headCommit, "")
	got, err := base.src.benchmarks("p")
	if err != nil || !slices.Equal(got, []string{"BenchmarkA", "BenchmarkY"}) {
		t.Errorf("the base declares %v, %v", got, err)
	}
	p := plan{base: base, head: head, runner: newRunner(t.Context(), 1, io.Discard), sampleTime: time.Millisecond, samples: 3}
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	if got := statesOf(samplesOf(cases...))[caseName{"p", "BenchmarkX"}]; got != "new at head, affected" {
		t.Errorf("BenchmarkX is %s", got)
	}
}

func TestDeclarationsWithCgoEnabled(t *testing.T) {
	dir := buildSet(t, t.TempDir(), buildSettings{cgo: true}, map[string]string{
		"go.mod":              "module fixture\n\ngo 1.27\n",
		"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
		"p/p_test.go":         oneBenchmark("p", "BenchmarkA", "1"),
		"p/pure_test.go":      "//go:build !cgo\n\n" + strings.ReplaceAll(oneBenchmark("p", "BenchmarkX", "1"), "sink", "x"),
	})
	s, err := loadSet("base", dir, baseCommit)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.src.benchmarks("p"); err != nil || !slices.Equal(got, []string{"BenchmarkA"}) {
		t.Errorf("the base built with cgo declares %v, %v", got, err)
	}
}

func TestSetRefusesDifferentBuildTags(t *testing.T) {
	dir := t.TempDir()
	for _, pkg := range []string{"a", "b"} {
		buildSet(t, dir, buildSettings{tags: pkg}, map[string]string{
			"go.mod":              "module fixture\n\ngo 1.27\n",
			"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
			pkg + "/p_test.go":    oneBenchmark(pkg, "BenchmarkX", "1"),
		})
	}
	if _, err := loadSet("base", dir, baseCommit); err == nil || !strings.Contains(err.Error(), "build tags") {
		t.Errorf("different build tags gave %v", err)
	}
}

func TestRefusedCaseKeepsItsOwnEvidence(t *testing.T) {
	p := scriptedRuns(t, `printf 'BenchmarkA/x\t10\tNaN ns/op\n'
echo '--- FAIL: BenchmarkA'
echo FAIL
exit 1`, `printf 'BenchmarkA/x\t10\t100 ns/op\t0 allocs/op\n'`)
	cases, err := p.collectPackage("p", []string{"BenchmarkA/x"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := statesOf(samplesOf(cases...))[caseName{"p", "BenchmarkA/x"}]; got != "missing, small set" {
		t.Errorf("the refused case reads %s", got)
	}
}

func TestWholeProbeKeepsRefusedSubcase(t *testing.T) {
	const base = `if [ "$2" != -test.bench=. ]; then echo PASS; exit 0; fi
printf 'BenchmarkA/x\t10\tNaN ns/op\t0 allocs/op\n'
echo '--- FAIL: BenchmarkA/y'
echo '--- FAIL: BenchmarkA'
echo FAIL
exit 1`
	const head = `printf 'BenchmarkA/y\t10\t100 ns/op\t0 allocs/op\n'`
	p := scriptedRuns(t, base, head)
	for _, side := range []*set{p.base, p.head} {
		if err := os.WriteFile(filepath.Join(side.src.dir, "p", "p_test.go"), []byte(oneBenchmark("p", "BenchmarkA", "Work(1)")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	want := map[caseName]string{{"p", "BenchmarkA/x"}: "missing, affected", {"p", "BenchmarkA/y"}: "failed at base, affected"}
	if v := verdictOf(t, s); !maps.Equal(statesOf(s), want) || exitCode(v.Verdict) != 2 {
		t.Errorf("got %v and %s", statesOf(s), v.Verdict)
	}
}

func TestUnreadableProbeCannotBeReplacedByIsolatedRun(t *testing.T) {
	const base = `if [ "$2" = -test.bench=. ]; then
    printf 'BenchmarkA/x\t10\tNaN ns/op\t0 allocs/op\n'
    echo '--- FAIL: BenchmarkA/y'
    echo '--- FAIL: BenchmarkA'
    echo FAIL
    exit 1
fi
echo ran > isolated`
	const head = `case "$2" in
    -test.bench=.) printf 'BenchmarkA/x\t10\t100 ns/op\t0 allocs/op\nBenchmarkA/y\t10\t100 ns/op\t0 allocs/op\n' ;;
    *'/^x$') printf 'BenchmarkA/x\t10\t100 ns/op\t0 allocs/op\n' ;;
    *'/^y$') printf 'BenchmarkA/y\t10\t100 ns/op\t0 allocs/op\n' ;;
esac`
	p := scriptedRuns(t, base, head)
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.base.src.dir, "p", "isolated")); !errors.Is(err, os.ErrNotExist) {
		t.Error("an isolated run replaced the unreadable result")
	}
	if got := statesOf(samplesOf(cases...))[caseName{"p", "BenchmarkA/x"}]; got != "missing, affected" {
		t.Errorf("BenchmarkA/x is %s", got)
	}
}

func TestProbeWithoutClosingLine(t *testing.T) {
	const first = `printf 'BenchmarkA/a\t10\t100 ns/op\t0 allocs/op\n'`
	const head = `case "$2" in
    -test.bench=.) printf 'BenchmarkA/a\t10\t100 ns/op\t0 allocs/op\nBenchmarkA/b\t10\t100 ns/op\t0 allocs/op\n' ;;
    *'/^a$') printf 'BenchmarkA/a\t10\t100 ns/op\t0 allocs/op\n' ;;
    *'/^b$') printf 'BenchmarkA/b\t10\t100 ns/op\t0 allocs/op\n' ;;
esac`
	for _, c := range []struct {
		base, state string
		exit        int
	}{
		{first + "\nexit 0", stateMissing, 2},
		{"echo '--- FAIL: BenchmarkA/a'\nexit 1", stateFailedAtBase, 0},
	} {
		p := scriptedRuns(t, c.base, head)
		cases, err := p.collectPackage("p", nil, "affected")
		if err != nil {
			t.Fatal(err)
		}
		s := samplesOf(cases...)
		if v := verdictOf(t, s); statesOf(s)[caseName{"p", "BenchmarkA/b"}] != c.state+", affected" || exitCode(v.Verdict) != c.exit {
			t.Errorf("%q gave %v and %s, want %s and exit %d", c.base, statesOf(s), v.Verdict, c.state, c.exit)
		}
	}
}

func TestCompletedProbeKeepsIndependentFailures(t *testing.T) {
	const base = `package p

import "testing"

func fails(b *testing.B) { b.Fatal("broken") }

func BenchmarkA(b *testing.B) {
	b.Run("x", fails)
	b.Run("x/y", fails)
}

func BenchmarkB(b *testing.B) {
	b.Run("x", func(b *testing.B) { b.Run("y", fails) })
}
`
	const head = `package p

import "testing"

func works(b *testing.B) {
	for b.Loop() {
		Work(1)
	}
}

func BenchmarkA(b *testing.B) { b.Run("x/y", works) }
func BenchmarkB(b *testing.B) { b.Run("x/y", works) }
`
	s, v := comparePackage(t, base, head, nil)
	want := map[caseName]string{
		{"p", "BenchmarkA/x"}:   "missing at head, full set",
		{"p", "BenchmarkA/x/y"}: "failed at base, full set",
		{"p", "BenchmarkB/x/y"}: "failed at base, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) || exitCode(v.Verdict) != 2 {
		t.Errorf("got %v and %s", got, v.Verdict)
	}
}

func TestBrokenProbeKeepsInterruptedChild(t *testing.T) {
	const head = `package p

import "testing"

func BenchmarkA(b *testing.B) {
	b.Run("a", func(b *testing.B) { for b.Loop() { Work(1) } })
}
`
	const base = `package p

import (
	"os"
	"testing"
)

func BenchmarkA(b *testing.B) {
	b.Run("a", func(b *testing.B) { for b.Loop() { Work(1) } })
	b.Run("b", func(b *testing.B) { os.Exit(3) })
}
`
	s, v := comparePackage(t, base, head, nil)
	want := map[caseName]string{
		{"p", "BenchmarkA/a"}: "failed at base, full set",
		{"p", "BenchmarkA/b"}: "missing at head, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) || exitCode(v.Verdict) != 2 {
		t.Errorf("got %v and %s", got, v.Verdict)
	}
}

func TestInterruptedChildAbsentAtHead(t *testing.T) {
	const head = `package p

import "testing"

func BenchmarkA(b *testing.B) {
	b.Run("a", func(b *testing.B) { for b.Loop() { Work(1) } })
}
`
	for status, state := range []string{stateMissing, stateMissingAtHead} {
		want := map[caseName]string{
			{"p", "BenchmarkA/a"}:   "failed at base, full set",
			{"p", "BenchmarkA/b-4"}: state + ", full set",
		}
		base := fmt.Sprintf(`package p

import (
	"os"
	"testing"
)

func BenchmarkA(b *testing.B) {
	b.Run("a", func(b *testing.B) { b.Fatal("broken") })
	b.Run("b-4", func(b *testing.B) { os.Exit(%d) })
}
`, status)
		s, v := comparePackage(t, base, head, nil)
		if got := statesOf(s); !maps.Equal(got, want) || exitCode(v.Verdict) != 2 {
			t.Errorf("base exit %d gave %v and %s", status, got, v.Verdict)
		}
	}
}

func TestUnreadableProbeDistinguishesLaterPrefixFromParent(t *testing.T) {
	const head = `package p

import "testing"

func BenchmarkA(b *testing.B) {
	b.Run("x/y", func(b *testing.B) { for b.Loop() { Work(1) } })
}
`
	const header = `package p

import (
	"os"
	"testing"
)

func fails(b *testing.B) { b.Fatal("broken") }

`
	for status, state := range []string{stateMissing, stateMissingAtHead} {
		want := map[caseName]string{
			{"p", "BenchmarkA/x/y"}: "failed at base, full set",
			{"p", "BenchmarkA/x"}:   state + ", full set",
		}
		base := header + fmt.Sprintf(`func BenchmarkA(b *testing.B) {
	b.Run("x/y", fails)
	b.Run("x", func(b *testing.B) { os.Exit(%d) })
}
`, status)
		s, v := comparePackage(t, base, head, nil)
		if got := statesOf(s); !maps.Equal(got, want) || exitCode(v.Verdict) != 2 {
			t.Errorf("base exit %d gave %v and %s", status, got, v.Verdict)
		}
	}
	const nested = header + `func BenchmarkA(b *testing.B) {
	b.Run("x", func(b *testing.B) {
		b.Run("y", fails)
		os.Exit(1)
	})
}
`
	s, v := comparePackage(t, nested, head, nil)
	want := map[caseName]string{{"p", "BenchmarkA/x/y"}: "failed at base, full set"}
	if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictWarning {
		t.Errorf("nested case gave %v and %s", got, v.Verdict)
	}
}

func TestNoBuildableBasePackage(t *testing.T) {
	for name, text := range map[string]string{
		"p/sub/sub.go": "package sub\n",
		"p/p_test.go":  "//go:build !linux\n\n" + oneBenchmark("p", "BenchmarkX", "1"),
	} {
		p := scriptedRuns(t, goodResult, goodResult)
		p.base.binaries = nil
		p.base.src.dir = t.TempDir()
		p.base.src.context.GOOS = "linux"
		writeTree(t, p.base.src.dir, map[string]string{name: text})
		writeTree(t, p.head.src.dir, map[string]string{"p/p_test.go": oneBenchmark("p", "BenchmarkX", "1")})
		cases, err := p.collectPackage("p", nil, "affected")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		s := samplesOf(cases...)
		if v := verdictOf(t, s); len(cases) != 1 || cases[0].State != stateNew || v.Verdict != verdictPass {
			t.Errorf("%s: got %v and %s", name, statesOf(s), v.Verdict)
		}
	}
}

func TestBaseDeclarationError(t *testing.T) {
	p := scriptedRuns(t, goodResult, goodResult)
	p.base.binaries = nil
	writeTree(t, p.base.src.dir, map[string]string{"p/other.go": "package other\n"})
	_, err := p.collectPackage("p", nil, "affected")
	if _, ok := errors.AsType[*build.MultiplePackageError](err); !ok {
		t.Errorf("two packages in the base directory gave %v", err)
	}
}

func TestBasePackageWithoutEitherBinary(t *testing.T) {
	load := func(label, commit string) *set {
		const mod = "module fixture\n\ngo 1.27\n"
		built := buildSet(t, t.TempDir(), buildSettings{tags: "chosen"}, map[string]string{
			"go.mod":              mod,
			"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
			"other/other.go":      "package other\n",
			"other/o_test.go":     oneBenchmark("other", "BenchmarkOther", "1"),
		})
		if label == "base" {
			file := oneBenchmark("p", "BenchmarkMissing", "1")
			writeTree(t, filepath.Join(built, "src"), map[string]string{
				"go.mod":             mod,
				"p_test.go":          file,
				"p/p_test.go":        "//go:build chosen && !cgo\n\n" + file,
				"off/p_test.go":      "//go:build !chosen || cgo\n\n" + file,
				"testdata/p_test.go": file,
				".hidden/p_test.go":  file,
				"_hidden/p_test.go":  file,
				"vendor/p/p_test.go": file,
				"nested/go.mod":      "module nested\n",
				"nested/p_test.go":   file,
			})
		}
		s, err := loadSet(label, built, commit)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	other := caseName{"other", "BenchmarkOther"}
	p := plan{base: load("base", baseCommit), head: load("head", headCommit), small: []caseName{other},
		runner: newRunner(t.Context(), 1, io.Discard), samples: 3, sampleTime: time.Millisecond}
	for _, c := range []struct {
		set, selection, missing string
		exit                    int
	}{
		{"full", "full set", "missing, full set", 2},
		{"pr", "small set", "missing, affected", 2},
		{"small", "small set", "", 0},
	} {
		p.set = c.set
		s, err := collect(p)
		if err != nil {
			t.Fatal(err)
		}
		want := map[caseName]string{other: "same binary, " + c.selection}
		if c.missing != "" {
			want[caseName{".", "BenchmarkMissing"}] = c.missing
			want[caseName{"p", "BenchmarkMissing"}] = c.missing
		}
		v := verdictOf(t, s)
		if got := statesOf(s); !maps.Equal(got, want) || exitCode(v.Verdict) != c.exit {
			t.Errorf("%s gave %v and %s", c.set, got, v.Verdict)
		}
	}
}

func TestBaseDeclarationWithoutBinary(t *testing.T) {
	for _, selected := range []string{"", "affected"} {
		for _, declared := range []bool{false, true} {
			p := scriptedRuns(t, goodResult, goodResult)
			p.base.binaries = map[string]string{"other": p.base.binaries["p"]}
			state, verdict := stateNew, verdictPass
			if declared {
				if err := os.WriteFile(filepath.Join(p.base.src.dir, "p", "p_test.go"), []byte(oneBenchmark("p", "BenchmarkX", "Work(1)")), 0o644); err != nil {
					t.Fatal(err)
				}
				state, verdict = stateMissing, verdictIncomplete
			} else {
				p.base.src.dir = t.TempDir()
			}
			var names []string
			if selected == "" {
				names = []string{"BenchmarkX"}
			}
			cases, err := p.collectPackage("p", names, selected)
			if err != nil {
				t.Fatal(err)
			}
			s := samplesOf(cases...)
			if v := verdictOf(t, s); cases[0].State != state || v.Verdict != verdict {
				t.Errorf("%q declared %v: got %v and %s", selected, declared, statesOf(s), v.Verdict)
			}
		}
	}
}

func TestFailureCannotHideUnreadableSibling(t *testing.T) {
	p := scriptedRuns(t, "echo '--- FAIL: BenchmarkY'\n"+badResult+"\necho FAIL\nexit 1", `case "$2" in *BenchmarkX*) `+goodResult+` ;; esac
case "$2" in *BenchmarkY*) printf 'BenchmarkY\t10\t100 ns/op\t0 allocs/op\n' ;; esac`)
	cases, err := p.collectPackage("p", []string{"BenchmarkX", "BenchmarkY"}, "")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	if v := verdictOf(t, s); cases[0].State != stateMissing || cases[1].State != stateFailedAtBase || exitCode(v.Verdict) != 2 {
		t.Errorf("got %v and %s", statesOf(s), v.Verdict)
	}
}

func TestUnreadableResultCannotHideUnexplainedExit(t *testing.T) {
	p := scriptedRuns(t, goodResult, badResult+"\nexit 3")
	cases, err := p.collectPackage("p", []string{"BenchmarkX"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if cases[0].State != stateFailedAtHead {
		t.Errorf("the failed probe gave %s", cases[0].State)
	}
	x := Case{caseName: caseName{"p", "BenchmarkX"}, Selected: "affected"}
	p.measure(&x)
	if x.State != stateFailedAtHead {
		t.Errorf("the failed sample gave %s", x.State)
	}
}

func TestUnstartedBaseIsMissing(t *testing.T) {
	p := scriptedRuns(t, goodResult, goodResult)
	if err := os.Chmod(p.base.binaries["p"], 0o644); err != nil {
		t.Fatal(err)
	}
	cases, err := p.collectPackage("p", []string{"BenchmarkX"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if v := verdictOf(t, samplesOf(cases...)); cases[0].State != stateMissing || exitCode(v.Verdict) != 2 {
		t.Errorf("got %s and %s", cases[0].State, v.Verdict)
	}
}

func TestDeclaredBenchmarkMissingAtBase(t *testing.T) {
	base := `package p

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	_ = flag.Set("test.bench", "^$")
	os.Exit(m.Run())
}

func BenchmarkX(b *testing.B) {}
`
	head := oneBenchmark("p", "BenchmarkX", "Work(1)")
	for _, c := range []struct{ base, head, state string }{
		{base, head, stateMissing}, {head, base, stateMissingAtHead},
	} {
		s, v := comparePackage(t, c.base, c.head, nil)
		if s.Cases[0].State != c.state || exitCode(v.Verdict) != 2 {
			t.Errorf("got %v and %s, want %s and incomplete", statesOf(s), v.Verdict, c.state)
		}
	}
}

func TestExplicitCasesKeepParentFailure(t *testing.T) {
	const file = `package p

import "testing"

var sink int

func BenchmarkBoth(b *testing.B) {
	var x, y bool
	b.Run("x", func(b *testing.B) {
		x = true
		for b.Loop() { sink++ }
	})
	b.Run("y", func(b *testing.B) {
		y = true
		for b.Loop() { sink++ }
	})
	b.Run("other", func(b *testing.B) { b.Fatal("unselected") })
	if x && y && invalid {
		b.Fatal("joint check")
	}
}
`
	load := func(label, commit, tags string) *set {
		built := buildSet(t, t.TempDir(), buildSettings{tags: tags}, map[string]string{
			"go.mod":              "module fixture\n\ngo 1.27\n",
			"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
			"p/valid.go":          "//go:build !broken\n\npackage p\n\nconst invalid = false\n",
			"p/invalid.go":        "//go:build broken\n\npackage p\n\nconst invalid = true\n",
			"p/p_test.go":         file,
		})
		s, err := loadSet(label, built, commit)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	p := plan{base: load("base", baseCommit, ""), head: load("head", headCommit, "broken"),
		runner: newRunner(t.Context(), 1, io.Discard), samples: 3, sampleTime: time.Millisecond,
		small: []caseName{{"p", "BenchmarkBoth/x"}, {"p", "BenchmarkBoth/y"}}}
	for _, c := range []struct {
		parent, verdict string
		exit            int
	}{
		{"failed at head, small set", verdictFail, 1},
		{"failed at base, small set", verdictWarning, 0},
	} {
		want := map[caseName]string{
			{"p", "BenchmarkBoth"}:   c.parent,
			{"p", "BenchmarkBoth/x"}: "compared, small set",
			{"p", "BenchmarkBoth/y"}: "compared, small set",
		}
		for _, selection := range []string{"small", "pr"} {
			p.set = selection
			s, err := collect(p)
			if err != nil {
				t.Fatal(err)
			}
			v := verdictOf(t, s)
			if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != c.verdict || exitCode(v.Verdict) != c.exit {
				t.Errorf("%s gave %v and %s, want %v and %s", selection, got, v.Verdict, want, c.verdict)
			}
		}
		p.base, p.head = p.head, p.base
	}
}

func TestWholeProbeKeepsParentFailureAtBase(t *testing.T) {
	const file = `package p

import "testing"

func BenchmarkA(b *testing.B) {
	b.Run("x", func(b *testing.B) {
		var ran int
		for _, name := range []string{"y", "z"} {
			b.Run(name, func(b *testing.B) {
				ran++
				for b.Loop() { Work(1) }
			})
		}
		if ran == 2 && Work(0) == 1 {
			b.Fatal("joint check")
		}
	})
}
`
	s, v := comparePackage(t, file, file, nil)
	want := map[caseName]string{
		{"p", "BenchmarkA/x"}:   "failed at base, full set",
		{"p", "BenchmarkA/x/y"}: "compared, full set",
		{"p", "BenchmarkA/x/z"}: "compared, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictWarning || exitCode(v.Verdict) != 0 {
		t.Errorf("got %v and %s", got, v.Verdict)
	}
}

func TestJointFailureFollowsVisibleGroup(t *testing.T) {
	const file = `package p

import (
	"flag"
	"testing"
)

func BenchmarkNested(b *testing.B) { group(b, false, false) }
func BenchmarkFlat(b *testing.B)   { group(b, true, false) }
func BenchmarkGap(b *testing.B)    { group(b, true, true) }

func group(b *testing.B, flat, gap bool) {
	head := Work(0) == 2
	var ran int
	leaf := func(b *testing.B) {
		ran++
		for b.Loop() { Work(1) }
	}
	b.Run("x", func(b *testing.B) {
		b.Run("y", leaf)
		if !head || !flat {
			b.Run("z", leaf)
		}
		if !head && ran == 2 {
			b.Fatal("both ran at base")
		}
	})
	if gap {
		b.Run("side", func(b *testing.B) { for b.Loop() { Work(1) } })
	}
	if head && flat {
		b.Run("x/z", leaf)
	}
	if head && ran == 2 && flag.Lookup("test.benchtime").Value.String() != "1x" {
		b.Fatal("both ran together past discovery")
	}
}
`
	s, v := comparePackage(t, file, file, nil)
	want := map[caseName]string{
		{"p", "BenchmarkNested/x"}: "failed at both, full set",
		{"p", "BenchmarkFlat/x"}:   "failed at both, full set",
		{"p", "BenchmarkGap/x"}:    "failed at base, full set",
		{"p", "BenchmarkGap/side"}: "compared, full set",
	}
	for _, top := range []string{"BenchmarkNested", "BenchmarkFlat", "BenchmarkGap"} {
		for _, leaf := range []string{"/x/y", "/x/z"} {
			want[caseName{"p", top + leaf}] = "compared, full set"
		}
	}
	if got := statesOf(s); !maps.Equal(got, want) || v.Compared != 7 || exitCode(v.Verdict) != 1 {
		t.Errorf("got %v and %s with %d comparisons", got, v.Verdict, v.Compared)
	}
}

func TestGroupUsesOriginalProbe(t *testing.T) {
	const (
		start = "echo BenchmarkA/x\n"
		child = "printf 'BenchmarkA/x/y\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
		end   = "echo '--- FAIL: BenchmarkA/bad'\necho '--- FAIL: BenchmarkA'\necho FAIL\nexit 1\n"
		base  = start + child + "echo '--- FAIL: BenchmarkA/x'\n" + end
	)
	for _, c := range []struct{ name, between, alone, want string }{
		{"outside start", "echo BenchmarkA/xx\n", start + child, stateMissing},
		{"outside terminal", "echo '--- SKIP: BenchmarkA/xx'\n", start + child, stateMissing},
		{"original member", "", child, stateFailedAtBase},
	} {
		t.Run(c.name, func(t *testing.T) {
			head := "if [ \"$2\" = -test.bench=. ]; then\n" + start + c.between + child + end + "fi\n" + c.alone
			p := scriptedRuns(t, base, head)
			p.rootOnly = map[caseName]bool{{"p", "BenchmarkA"}: true}
			cases, err := p.collectPackage("p", nil, "affected")
			if err != nil {
				t.Fatal(err)
			}
			got := statesOf(samplesOf(cases...))
			if got[caseName{"p", "BenchmarkA/x"}] != c.want+", affected" || got[caseName{"p", "BenchmarkA/bad"}] != "failed at both, affected" {
				t.Errorf("got %v, want parent %s", got, c.want)
			}
		})
	}
}

func TestFailedParentNeedsNestedResults(t *testing.T) {
	const (
		start = "echo BenchmarkA/x\n"
		child = "printf 'BenchmarkA/x/y\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
		other = "printf 'BenchmarkA/xx/y\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
		leaf  = "printf 'BenchmarkA/x\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
		fail  = "echo '--- FAIL: BenchmarkA/x'\n"
		end   = "echo '--- FAIL: BenchmarkA'\necho FAIL\nexit 1"
		base  = start + child + fail + end
		head  = start + child
	)
	for _, c := range []struct{ base, head, want string }{
		{base, "", stateMissingAtHead},
		{base, start, stateMissing},
		{base, child, stateMissingAtHead},
		{base, child + start, stateMissing},
		{child + fail + end, head, stateMissing},
		{start + fail + child + end, head, stateMissing},
		{start + other + fail + end, start + other, stateMissing},
		{start + child + fail + "exit 1", head, stateFailedAtBase},
		{start + child + fail + badResult + "\n" + end, head, stateMissing},
		{start + child + fail + "exit 3", head, stateFailedAtBase},
		{start + fail + end, head, stateFailedAtBase},
		{start + fail + end, start, stateMissing},
		{start + fail + end, child, stateMissingAtHead},
		{start + fail + "exit 3", head, stateFailedAtBase},
		{start + "exit 3", head, stateFailedAtBase},
		{start + "exit 3", "", stateMissingAtHead},
		{start + leaf + start + "exit 3", head, stateMissingAtHead},
		{start + leaf + start + child + "exit 3", "echo '--- SKIP: BenchmarkA/x'\n", stateFailedAtBase},
		{start + "echo '--- SKIP: BenchmarkA/x'\nexit 3", head, stateMissing},
		{start + leaf + start + fail + end, head, stateMissingAtHead},
		{start + "echo '--- SKIP: BenchmarkA/x'\n" + start + fail + end, head, stateMissing},
		{start + "echo '--- SKIP: BenchmarkA/x'\n" + start + "exit 3", head, stateMissing},
		{start + start + fail + end, head, stateMissing},
		{start + "echo BenchmarkA/xx\n" + fail + end, head, stateMissing},
		{start + "echo Benchmarking\n" + fail + end, head, stateFailedAtBase},
		{start + other + fail + end, head, stateMissing},
		{start + "echo BenchmarkA/xx\nexit 3", head, stateMissing},
		{"echo BenchmarkZ\n" + start + "printf 'BenchmarkZ\\t1\\t100 ns/op\\t0 allocs/op\\n'\necho BenchmarkCrash\nexit 3", head, stateMissing},
		{base, head + "exit 0", stateMissing},
		{base, head + "exit 3", stateFailedAtBoth},
	} {
		p := scriptedRuns(t, c.base, c.head)
		p.rootOnly = map[caseName]bool{{"p", "BenchmarkA"}: true}
		cases, err := p.collectPackage("p", nil, "affected")
		if err != nil {
			t.Fatal(err)
		}
		if got := statesOf(samplesOf(cases...))[caseName{"p", "BenchmarkA/x"}]; got != c.want+", affected" {
			t.Errorf("%q and %q gave %s, want %s", c.base, c.head, got, c.want)
		}
	}
}

func TestJointCheckCannotWidenPastBoundary(t *testing.T) {
	const late = "printf 'BenchmarkA/x/y/late\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
	const leaf = "printf 'BenchmarkA/x/y\\t1\\t100 ns/op\\t0 allocs/op\\n'\n"
	const start = "echo BenchmarkA/x\n"
	base := groupLog + start + leaf + "echo '--- FAIL: BenchmarkA/x'\necho FAIL\nexit 1"
	head := groupLog + `case "$2" in
    -test.bench=.) ` + start + leaf + "echo BenchmarkA/side\n" + late + `;;
    '-test.bench=^BenchmarkA$/^x$/^y$') ` + leaf + `;;
    '-test.bench=^BenchmarkA$/^x$/^y$/^late$') ` + late + `;;
    *) exit 3 ;;
esac`
	p := scriptedRuns(t, base, head)
	p.sampleTime = groupTime
	if err := os.WriteFile(filepath.Join(p.head.src.dir, "p", "extra_test.go"), []byte("package p\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	if v := verdictOf(t, s); v.Verdict != verdictIncomplete {
		t.Errorf("got %v and %s", statesOf(s), v.Verdict)
	}
	checkGroupCalls(t, p.base, ". 1x 1")
	checkGroupCalls(t, p.head, ". 1x 1", "^BenchmarkA$/^x$/^y$ 37ms 1", "^BenchmarkA$/^x$/^y$/^late$ 37ms 1")
}

func TestSmallSetDoesNotTimeImplicitParent(t *testing.T) {
	const base = `echo '--- SKIP: BenchmarkA/x/y'
echo '--- FAIL: BenchmarkA/x'
echo '--- FAIL: BenchmarkA'
echo FAIL
exit 1`
	const head = `if [ "$3" != -test.benchtime=1x ]; then exit 3; fi
printf 'BenchmarkA/x\t1\t100 ns/op\t0 allocs/op\n'
echo '--- SKIP: BenchmarkA/x/y'`
	p := scriptedRuns(t, base, head)
	cases, err := p.collectPackage("p", []string{"BenchmarkA/x/y"}, "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[caseName]string{
		{"p", "BenchmarkA/x"}:   "failed at base, small set",
		{"p", "BenchmarkA/x/y"}: "skipped, small set",
	}
	if got := statesOf(samplesOf(cases...)); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

const (
	groupLog = `printf '%s %s %s\n' "${2#-test.bench=}" "${3#-test.benchtime=}" "${5#-test.count=}" >> calls
`
	groupStart = "echo BenchmarkA/x.1\n"
	groupFail  = "echo '--- FAIL: BenchmarkA/x.1'\necho FAIL\nexit 1\n"
	groupY     = "printf 'BenchmarkA/x.1/y+1\\t10\\t100 ns/op\\t0 allocs/op\\n'\n"
	groupZ     = "printf 'BenchmarkA/x.1/z(2)\\t10\\t100 ns/op\\t0 allocs/op\\n'\n"
	groupOther = "printf 'BenchmarkB\\t10\\t100 ns/op\\t0 allocs/op\\n'\n"
	patternY   = `^BenchmarkA$/^x\.1$/^y\+1$`
	patternZ   = `^BenchmarkA$/^x\.1$/^z\(2\)$`
	patternYZ  = patternY + "|" + patternZ
	groupTime  = 37 * time.Millisecond
)

func checkGroupCalls(t *testing.T, side *set, want ...string) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(side.src.dir, "p", "calls"))
	if len(want) == 0 && errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	for i, call := range got {
		pattern, rest, _ := strings.Cut(call, " ")
		parts := strings.Split(pattern, "|")
		slices.Sort(parts)
		got[i] = strings.Join(parts, "|") + " " + rest
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s calls %q, want %q", side.label, got, want)
	}
}

func TestGroupDiscoveryEvidence(t *testing.T) {
	const (
		started = "echo BenchmarkA/x.1/y+1\n"
		cut     = "echo BenchmarkA/x.10\n"
		skip    = "echo '--- SKIP: BenchmarkA/x.1/sub/y'\n"
		seen    = groupStart + groupY
	)
	for _, c := range []struct {
		name, base, head string
		root             bool
		verdict          string
	}{
		{"observed result", seen, seen, true, verdictWarning},
		{"observed skip", groupStart + skip, groupStart + skip, true, verdictWarning},
		{"ordinary skip", groupStart + skip, groupStart + skip, false, verdictIncomplete},
		{"inherited skip", groupStart + skip, groupStart + "echo '--- SKIP: BenchmarkA/x.1/sub'\n", true, verdictIncomplete},
		{"outside base start", groupStart + cut + groupY, seen, true, verdictIncomplete},
		{"split child", seen, groupStart + started + cut + groupY, true, verdictIncomplete},
		{"fresh group", seen, groupStart + seen, true, verdictIncomplete},
		{"repeated start", seen, groupStart + started + started + groupY, true, verdictIncomplete},
		{"repeated result", seen + groupY, seen, true, verdictIncomplete},
		{"repeated skip", groupStart + skip, groupStart + skip + skip, true, verdictIncomplete},
		{"contradictory leaf", seen, seen + "echo '--- SKIP: BenchmarkA/x.1/y+1'\n", true, verdictIncomplete},
		{"unfinished member", seen, seen + "echo BenchmarkA/x.1/later\n", true, verdictIncomplete},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scriptedRuns(t, groupLog+c.base+groupFail, groupLog+c.head)
			p.rootOnly = map[caseName]bool{{"p", "BenchmarkA"}: c.root}
			cases, err := p.collectPackage("p", nil, "affected")
			if err != nil {
				t.Fatal(err)
			}
			s := samplesOf(cases...)
			got := statesOf(s)
			if v := verdictOf(t, s); v.Verdict != c.verdict || got[caseName{"p", "BenchmarkA/x.1"}] == "" {
				t.Errorf("got %v and %s, want %s", got, v.Verdict, c.verdict)
			}
			if !c.root && got[caseName{"p", "BenchmarkA/x.1/sub/y"}] != "skipped, affected" {
				t.Errorf("lost ordinary skip in %v", got)
			}
			checkGroupCalls(t, p.base, ". 1x 1")
			checkGroupCalls(t, p.head, ". 1x 1")
		})
	}
}

func TestIdenticalGroupUsesOneProbe(t *testing.T) {
	p := scriptedRuns(t, groupLog+groupStart+groupY+groupFail, groupLog+"exit 3")
	p.head.digests = p.base.digests
	cases, err := p.collectPackage("p", nil, "full set")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	want := map[caseName]string{
		{"p", "BenchmarkA/x.1"}:     "failed with same binary, full set",
		{"p", "BenchmarkA/x.1/y+1"}: "same binary, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) || verdictOf(t, s).Verdict != verdictWarning {
		t.Errorf("got %v, want %v", got, want)
	}
	checkGroupCalls(t, p.base, ". 1x 1")
	checkGroupCalls(t, p.head)
}

func jointRuns(t *testing.T, base, head, joint string) plan {
	t.Helper()
	script := func(probe, together string) string {
		return groupLog + `if [ "$3" = -test.benchtime=1x ]; then
` + strings.ReplaceAll(probe, `\t10\t`, `\t1\t`) + `
else
    case "$2" in
        '-test.bench=` + patternY + `') ` + groupY + `;;
        '-test.bench=` + patternZ + `') ` + groupZ + `;;
        '-test.bench=^BenchmarkB$') ` + groupOther + `;;
        *'|'*) ` + together + `
            ;;
        *) exit 3 ;;
    esac
fi`
	}
	p := scriptedRuns(t, script(base, "exit 3"), script(head, joint))
	p.sampleTime, p.samples = groupTime, 3
	return p
}

func TestJointCheckCalls(t *testing.T) {
	const (
		members = groupStart + groupY + groupZ
		all     = patternYZ + "|^BenchmarkB$"
	)
	for _, c := range []struct {
		selection, pattern string
		names              []string
	}{
		{"full set", ".", nil},
		{"", all, []string{"BenchmarkA/x.1/y+1", "BenchmarkA/x.1/z(2)", "BenchmarkB"}},
	} {
		p := jointRuns(t, groupOther+members+groupFail, groupOther+members, groupZ+groupY)
		cases, err := p.collectPackage("p", c.names, c.selection)
		if err != nil {
			t.Fatal(err)
		}
		s := samplesOf(cases...)
		s.SamplesPerArm = p.samples
		v := verdictOf(t, s)
		if len(cases) != 4 || v.Verdict != verdictWarning || v.Compared != 3 {
			t.Errorf("%s gave %v and %s, compared %d", c.pattern, statesOf(s), v.Verdict, v.Compared)
		}
		for _, row := range cases {
			if row.Name == "BenchmarkA/x.1" && (row.State != stateFailedAtBase || row.Iterations != 0 || len(row.Base)+len(row.Head) != 0) {
				t.Errorf("parent got %+v", row)
			}
		}
		base := []string{c.pattern + " 1x 1"}
		head := []string{c.pattern + " 1x 1", patternYZ + " 37ms 1"}
		for _, leaf := range []string{patternY, patternZ, "^BenchmarkB$"} {
			base = append(base, leaf+" 37ms 1")
			for range p.samples {
				base = append(base, leaf+" 10x 1")
				head = append(head, leaf+" 10x 1")
			}
		}
		checkGroupCalls(t, p.base, base...)
		checkGroupCalls(t, p.head, head...)
	}
}

func TestJointCheckResults(t *testing.T) {
	const (
		members = groupStart + groupY + groupZ
		good    = groupY + groupZ
		bad     = "printf 'BenchmarkA/x.1/z(2)\\t10\\tNaN ns/op\\n'\n"
		skip    = "echo '--- SKIP: BenchmarkA/x.1/z(2)'\n"
	)
	for _, c := range []struct{ name, joint, verdict string }{
		{"complete", good, verdictWarning},
		{"missing", groupY, verdictIncomplete},
		{"duplicate", good + groupY, verdictIncomplete},
		{"duplicate replaces member", groupY + groupY, verdictIncomplete},
		{"extra", good + groupOther, verdictIncomplete},
		{"wrong member", groupY + groupOther, verdictIncomplete},
		{"no time", strings.Replace(good, "100 ns/op", "0 ns/op", 1), verdictIncomplete},
		{"no allocations", strings.Replace(good, `\t0 allocs/op`, "", 1), verdictIncomplete},
		{"bad count", strings.Replace(good, `\t10\t`, `\tbad\t`, 1), verdictIncomplete},
		{"refused beside results", good + bad, verdictIncomplete},
		{"skipped", groupY + skip, verdictIncomplete},
		{"skip beside results", good + skip, verdictIncomplete},
		{"zero iterations", strings.Replace(good, `\t10\t`, `\t0\t`, 1), verdictIncomplete},
		{"unfinished", good + "echo BenchmarkA/x.1/late", verdictIncomplete},
		{"no closing line", good + "exit 0", verdictIncomplete},
		{"reported failure", good + "echo '--- FAIL: BenchmarkA/x.1'", verdictFail},
		{"process failure", good + "exit 3", verdictFail},
		{"failure after refusal", bad + groupFail, verdictFail},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := jointRuns(t, members+groupFail, members, c.joint)
			if err := os.WriteFile(filepath.Join(p.head.src.dir, "p", "extra_test.go"), []byte("package p\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			cases, err := p.collectPackage("p", nil, "affected")
			if err != nil {
				t.Fatal(err)
			}
			s := samplesOf(cases...)
			v, got := verdictOf(t, s), statesOf(s)
			parent := got[caseName{"p", "BenchmarkA/x.1"}]
			if v.Verdict != c.verdict || v.Compared != 0 || len(cases) != 3 || parent == "" ||
				c.verdict == verdictFail && parent != "failed at both, affected" ||
				c.verdict == verdictWarning && parent != "failed at base, affected" ||
				got[caseName{"p", "BenchmarkA/x.1/y+1"}] != "fixture changed, affected" ||
				got[caseName{"p", "BenchmarkA/x.1/z(2)"}] != "fixture changed, affected" {
				t.Errorf("got %v and %s, want %s", got, v.Verdict, c.verdict)
			}
			checkGroupCalls(t, p.base, ". 1x 1")
			checkGroupCalls(t, p.head, ". 1x 1", patternY+" 37ms 1", patternZ+" 37ms 1", patternYZ+" 37ms 1")
		})
	}
}

func TestJointCheckIncludesNewHeadMember(t *testing.T) {
	p := jointRuns(t, groupStart+groupY+groupFail, groupStart+groupY+groupZ+groupOther, groupY+groupZ)
	if err := os.WriteFile(filepath.Join(p.head.src.dir, "p", "extra_test.go"), []byte("package p\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	got := statesOf(s)
	if v := verdictOf(t, s); v.Verdict != verdictWarning || got[caseName{"p", "BenchmarkB"}] != "new at head, affected" ||
		got[caseName{"p", "BenchmarkA/x.1"}] != "failed at base, affected" || got[caseName{"p", "BenchmarkA/x.1/z(2)"}] == "" {
		t.Errorf("got %v and %s", got, v.Verdict)
	}
	checkGroupCalls(t, p.base, ". 1x 1")
	checkGroupCalls(t, p.head, ". 1x 1", patternY+" 37ms 1", patternZ+" 37ms 1", patternYZ+" 37ms 1", "^BenchmarkB$ 37ms 1")
}

func TestJointCheckKeepsMissingChild(t *testing.T) {
	p := jointRuns(t, groupStart+groupY+groupZ+groupFail, groupStart+groupY, groupY)
	cases, err := p.collectPackage("p", nil, "affected")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	s.SamplesPerArm = p.samples
	got := statesOf(s)
	if v := verdictOf(t, s); v.Verdict != verdictIncomplete || got[caseName{"p", "BenchmarkA/x.1/z(2)"}] != "missing at head, affected" ||
		got[caseName{"p", "BenchmarkA/x.1/y+1"}] != "compared, affected" {
		t.Errorf("got %v and %s", got, v.Verdict)
	}
}

// a run of BenchmarkX/y alone starts BenchmarkX and reports no other case of it
func TestSmallSetChecksBaseDeclaration(t *testing.T) {
	const started = "echo BenchmarkX"
	for _, c := range []struct {
		declared         bool
		base, name, want string
	}{
		{false, ":", "BenchmarkX", stateNew},
		{true, ":", "BenchmarkX", stateMissing},
		{true, started, "BenchmarkX", stateMissing},
		{true, ":", "BenchmarkX/y", stateMissing},
		{true, started, "BenchmarkX/y", stateNew},
		{true, started + "\nexit 0", "BenchmarkX/y", stateMissing},
	} {
		p := scriptedRuns(t, c.base, strings.Replace(goodResult, "BenchmarkX", c.name, 1))
		if c.declared {
			if err := os.WriteFile(filepath.Join(p.base.src.dir, "p", "p_test.go"), []byte(oneBenchmark("p", "BenchmarkX", "Work(1)")), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cases, err := p.collectPackage("p", []string{c.name}, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(cases) != 1 || cases[0].State != c.want {
			t.Errorf("%+v: got %v", c, statesOf(samplesOf(cases...)))
		}
	}
}

func TestSmallSetKeepsGroupWhoseSetupFailsAtTheBase(t *testing.T) {
	p := jointRuns(t, groupStart+groupFail, groupStart+groupY+groupZ, groupY+groupZ)
	cases, err := p.collectPackage("p", []string{"BenchmarkA/x.1/y+1", "BenchmarkA/x.1/z(2)"}, "")
	if err != nil {
		t.Fatal(err)
	}
	s := samplesOf(cases...)
	want := map[caseName]string{
		{"p", "BenchmarkA/x.1"}:      "failed at base, small set",
		{"p", "BenchmarkA/x.1/y+1"}:  "failed at base, small set",
		{"p", "BenchmarkA/x.1/z(2)"}: "failed at base, small set",
	}
	if got, v := statesOf(s), verdictOf(t, s); !maps.Equal(got, want) || v.Verdict != verdictWarning {
		t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, verdictWarning)
	}
	checkGroupCalls(t, p.base, patternYZ+" 1x 1")
	checkGroupCalls(t, p.head, patternYZ+" 1x 1", patternYZ+" 37ms 1", patternY+" 37ms 1", patternZ+" 37ms 1")
}

func TestNewSubcaseUnderReportedBenchmark(t *testing.T) {
	base := `package p

import "testing"

func work(b *testing.B) {
	for b.Loop() {
		Work(1)
	}
}

func BenchmarkX(b *testing.B) {
	b.Run("old", work)
}
`
	head := strings.Replace(base, `b.Run("old", work)`, `b.Run("old", work)
	b.Run("new", work)`, 1)
	p := packagePlan(t, base, head, io.Discard)
	added := caseName{"p", "BenchmarkX/new"}
	p.small = []caseName{added}
	for set, want := range map[string]string{"full": "new at head, full set", "small": "new at head, small set"} {
		p.set = set
		if s, v := comparison(t, p); statesOf(s)[added] != want || exitCode(v.Verdict) != 0 {
			t.Errorf("%s: got %v and %s, want %s", set, statesOf(s), v.Verdict, want)
		}
	}
}

func TestUnreadableOutputIsMissingEvidence(t *testing.T) {
	for _, c := range []struct{ base, head, state string }{
		{badResult, goodResult, stateMissing},
		{goodResult, badResult, stateMissing},
		{"exit 1", "exit 0", stateMissing},
		{"exit 1", skipResult, stateSkipped},
		{"exit 1", badResult, stateMissing},
		{"exit 1", `printf 'BenchmarkX\t10\t0 ns/op\n'`, stateNoTime},
		{goodResult, strings.Replace(goodResult, "10", "11", 1), stateMissing},
		{goodResult, `echo '--- FAIL: BenchmarkX'`, stateFailedAtHead},
		{goodResult, badResult + "\necho '--- FAIL: BenchmarkX'", stateFailedAtHead},
		{goodResult, `printf 'BenchmarkX\t10\t100 ns/op\n'`, stateMissing},
		{goodResult, goodResult + "\n" + goodResult, stateMissing},
		{`if [ "$3" = -test.benchtime=10x ]; then printf 'BenchmarkX\t11\t100 ns/op\t0 allocs/op\n'; else ` + goodResult + `; fi`, goodResult, stateMissing},
	} {
		p := scriptedRuns(t, c.base, c.head)
		x := Case{caseName: caseName{"p", "BenchmarkX"}, Selected: "affected"}
		p.measure(&x)
		v := verdictOf(t, samplesOf(x))
		want := 2
		if c.state == stateFailedAtHead {
			want = 1
		}
		if x.State != c.state || exitCode(v.Verdict) != want {
			t.Errorf("%q and %q gave %s and %s, want %s and exit %d", c.base, c.head, x.State, v.Verdict, c.state, want)
		}
	}
}

func TestProbeFailureBeforeExclusions(t *testing.T) {
	for _, c := range []struct{ base, head, state, verdict string }{
		{"exit 1", skipResult, stateFailedAtBase, verdictWarning},
		{skipResult, "exit 1", stateFailedAtHead, verdictFail},
		{badResult, goodResult, stateMissing, verdictIncomplete},
		{goodResult, badResult, stateMissing, verdictIncomplete},
	} {
		p := scriptedRuns(t, c.base, c.head)
		p.rootOnly = map[caseName]bool{{"p", "BenchmarkX"}: true}
		cases, err := p.collectPackage("p", []string{"BenchmarkX"}, "")
		if err != nil {
			t.Fatal(err)
		}
		if v := verdictOf(t, samplesOf(cases...)); cases[0].State != c.state || v.Verdict != c.verdict {
			t.Errorf("%q and %q gave %s and %s, want %s and %s", c.base, c.head, cases[0].State, v.Verdict, c.state, c.verdict)
		}
	}
}

func TestSameBinaryFailureWarnsWithoutHeadProbe(t *testing.T) {
	p := scriptedRuns(t, "exit 1", "echo ran > probe")
	p.head.digests = p.base.digests
	cases, err := p.collectPackage("p", []string{"BenchmarkX"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.head.src.dir, "p", "probe")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the head probe ran or could not be checked: %v", err)
	}
	s := samplesOf(cases...)
	v := verdictOf(t, s)
	body := render(s, v, "", 0, false)
	if v.Verdict != verdictWarning || exitCode(v.Verdict) != 0 || !strings.Contains(body,
		"`p` `BenchmarkX` fails with the same binary at both revisions (base `"+short(baseCommit)+"`, head `"+short(headCommit)+"`)") {
		t.Errorf("got %s\n%s", v.Verdict, body)
	}
}

func TestHeadRunsPastProbeWithoutComparison(t *testing.T) {
	const late = `package p

import "testing"

func BenchmarkLate(b *testing.B) {
	if b.N > 1 {
		b.Fatal("past the probe")
	}
}
`
	for _, c := range []struct{ base, state string }{
		{oneBenchmark("p", "BenchmarkLate", "Work(1)"), stateFailedAtHead},
		{oneBenchmark("p", "BenchmarkOther", "Work(1)"), stateFailedAtHead},
		{strings.Replace(late, "b.N > 1", "b.N >= 1", 1), stateFailedAtBoth},
	} {
		s, v := comparePackage(t, c.base, late, nil)
		if got := statesOf(s)[caseName{"p", "BenchmarkLate"}]; got != c.state+", full set" || exitCode(v.Verdict) != 1 {
			t.Errorf("got %s and %s, want %s and failure", got, v.Verdict, c.state)
		}
	}
}

func TestHeadCheckNeedsAValidSample(t *testing.T) {
	for _, c := range []struct{ script, state string }{
		{badResult, stateMissing}, {"exit 0", stateMissing}, {skipResult, stateSkipped}, {goodResult, stateFailedAtBase},
		{`printf 'BenchmarkX\t10\t100 ns/op\n'`, stateMissing},
	} {
		p := scriptedRuns(t, "exit 1", `if [ "$3" = -test.benchtime=1x ]; then `+goodResult+`; else `+c.script+`; fi`)
		cases, err := p.collectPackage("p", []string{"BenchmarkX"}, "")
		if err != nil {
			t.Fatal(err)
		}
		if cases[0].State != c.state {
			t.Errorf("%q gave %s, want %s", c.script, cases[0].State, c.state)
		}
	}
}

func TestStoppedCaseKeepsCompletePairs(t *testing.T) {
	base := `if [ "$3" = -test.benchtime=10x ]; then
    echo x >> samples
    if [ "$(wc -l < samples)" -eq 10 ]; then exit 1; fi
fi
` + goodResult
	for _, allocs := range []int{0, 1} {
		p := scriptedRuns(t, base, fmt.Sprintf(`printf 'BenchmarkX\t10\t200 ns/op\t%d allocs/op\n'`, allocs))
		x := Case{caseName: caseName{"p", "BenchmarkX"}, Selected: "affected"}
		p.measure(&x)
		text, err := json.Marshal(samplesOf(x))
		if err != nil {
			t.Fatal(err)
		}
		s, err := decodeSamples(text)
		if err != nil {
			t.Fatal(err)
		}
		v := verdictOf(t, s)
		body := render(s, v, "", 0, false)
		if x.State != stateFailedAtBase || len(x.Base) != 9 || len(x.Head) != 9 || x.Iterations != 10 ||
			v.Compared != 0 || v.Cases[0].Time != nil || exitCode(v.Verdict) != allocs ||
			!strings.Contains(body, "9 completed pairs") || strings.Contains(body, "1 with a new allocation") != (allocs == 1) ||
			strings.Contains(body, "A new allocation on a path whose base allocates nothing fails.") != (allocs == 1) {
			t.Errorf("%d allocs/op, %d base and %d head samples, %s\n%s", allocs, len(x.Base), len(x.Head), x.State, body)
		}
	}
}

func TestEmptySelectionIsRefused(t *testing.T) {
	if _, err := collect(fixturePlan(t, "small", nil, nil)); err == nil {
		t.Error("a small set of no case ran")
	}
}
