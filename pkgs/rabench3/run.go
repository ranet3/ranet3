// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// set is the test binaries of one revision and the source they were compiled from, as pkgs/ranet3-benchmarks installs them
type set struct {
	label, commit string
	// binaries and digests are each package's test binary and its sha256, by the package's path in the module
	binaries, digests map[string]string
	src               *source
	goVersion         string
}

func loadSet(label, dir, commit string) (*set, error) {
	if !commitText.MatchString(commit) {
		return nil, fmt.Errorf("the %s commit %q is not 40 hexadecimal digits", label, commit)
	}
	// absolute, since each binary runs in a directory of its own
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, err
	}
	s := &set{label: label, commit: commit, binaries: map[string]string{}, digests: map[string]string{}}
	root := filepath.Join(dir, "tests")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != binaryName {
			return err
		}
		pkg, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := buildinfo.Read(bytes.NewReader(text))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if s.goVersion == "" {
			s.goVersion = info.GoVersion
		} else if s.goVersion != info.GoVersion {
			return fmt.Errorf("the %s binaries were built by %s and %s", label, s.goVersion, info.GoVersion)
		}
		pkg = filepath.ToSlash(pkg)
		digest := sha256.Sum256(text)
		s.binaries[pkg], s.digests[pkg] = path, hex.EncodeToString(digest[:])
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(s.binaries) == 0 {
		return nil, fmt.Errorf("%s holds no %s under tests", dir, binaryName)
	}
	src, err := filepath.EvalSymlinks(filepath.Join(dir, "src"))
	if err != nil {
		return nil, err
	}
	wireguard, err := filepath.EvalSymlinks(filepath.Join(dir, wireguardDir))
	if err != nil {
		return nil, err
	}
	if s.src, err = newSource(src, wireguard, s.goVersion); err != nil {
		return nil, err
	}
	return s, nil
}

// runner runs test binaries, each in its package's source directory with an environment of its own
type runner struct {
	procs int
	env   []string
	log   io.Writer
	// outputDelay is that of the constants, which a test shortens
	outputDelay time.Duration
}

func newRunner(procs int, log io.Writer) *runner {
	env := []string{"GOMAXPROCS=" + strconv.Itoa(procs), "TMPDIR=" + os.TempDir()}
	for _, key := range []string{"PATH", "HOME"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return &runner{procs: procs, env: env, log: log, outputDelay: outputDelay}
}

// run runs the test binary of pkg in s once over the benchmarks pattern matches, for benchtime each
// it returns the output it could read, and an error for a run that did not end with status 0 or an output it cannot read
// the error of a run that did not end with status 0 quotes the end of its output
func (r *runner) run(s *set, pkg, pattern, benchtime string, timeout time.Duration) (output, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.binaries[pkg], "-test.run=^$", "-test.bench="+pattern, "-test.benchtime="+benchtime,
		"-test.benchmem", "-test.count=1", "-test.timeout=0", "-test.v")
	cmd.Dir = filepath.Join(s.src.dir, pkg)
	cmd.Env = r.env
	// the output's end, which a process the binary started and left running would otherwise hold back past any time limit
	cmd.WaitDelay = r.outputDelay
	text, err := cmd.CombinedOutput()
	out, parseErr := parseOutput(text, r.procs)
	if ctx.Err() != nil {
		err = fmt.Errorf("stopped after %v", timeout)
	}
	if err != nil {
		err = fmt.Errorf("%w, its output ending in\n%s", err, lastLines(text))
	}
	return out, errors.Join(err, parseErr)
}

// lastLines is the end of text, at most failureLines lines and failureBytes bytes, each line indented
func lastLines(text []byte) string {
	text = bytes.TrimRight(text, "\n")
	if len(text) > failureBytes {
		text = text[len(text)-failureBytes:]
	}
	lines := strings.Split(string(text), "\n")
	lines = lines[max(len(lines)-failureLines, 0):]
	return "    " + strings.Join(lines, "\n    ")
}

// report holds the results, failures and skips of one revision's probe of a package
type report struct {
	results         map[string]result
	failed, skipped map[string]bool
	// ownFailures are the benchmarks that failed where no failure line names a case under them, so their own code failed:
	// a benchmark fails whenever a case under it does, and then that case explains its failure line
	ownFailures map[string]bool
	// broken is a probe that ended in an error no failure it reported explains, such as a crash, its time running out or a
	// status of its own after the last result, which fails every case of the package
	broken bool
}

func newReport(out output, err error) *report {
	// the testing package ends a run one of whose benchmarks failed with status 1
	var exit *exec.ExitError
	explained := len(out.failed) > 0 && errors.As(err, &exit) && exit.ExitCode() == 1
	r := &report{results: map[string]result{}, failed: map[string]bool{}, skipped: map[string]bool{}, ownFailures: map[string]bool{},
		broken: err != nil && !explained}
	for _, res := range out.results {
		r.results[res.name] = res
	}
	for _, name := range out.failed {
		r.failed[name], r.ownFailures[name] = true, true
	}
	for name := range r.failed {
		for i, c := range name {
			if c == '/' {
				delete(r.ownFailures, name[:i])
			}
		}
	}
	for _, name := range out.skipped {
		r.skipped[name] = true
	}
	return r
}

// under is whether name or a benchmark it runs under is in names
func under(names map[string]bool, name string) bool {
	for {
		if names[name] {
			return true
		}
		i := strings.LastIndexByte(name, '/')
		if i < 0 {
			return false
		}
		name = name[:i]
	}
}

func (r *report) has(name string) bool { _, ok := r.results[name]; return ok }

// ran is whether the revision holds the case, by a result of it or a skip
func (r *report) ran(name string) bool { return r.has(name) || under(r.skipped, name) }

// failedAt is whether the case failed: by a broken probe, by a failure line of its own, or, where it reported no result
// and no skip of its own or of a benchmark it runs under, by a failure of such a benchmark's own code. A run of one count
// prints a case's result, its skip line or its failure line, only one of them, a benchmark fails whenever one of its
// cases does, and one that failed prints no skip line, so a failure line above a case that reported its result or a skip
// is another case's. A case's own failure line comes first: b.Run("x/y") beside b.Run("x") is named as if it ran under x,
// whose skip is no record of it. A case that printed nothing under a benchmark whose failure another case explains did not run, and reads missing
func (r *report) failedAt(name string) bool {
	return r.broken || !r.has(name) && (r.ownFailures[name] || !under(r.skipped, name) && under(r.ownFailures, name))
}

// skippedAt is whether the case reported no result and it or a benchmark it runs under skipped
func (r *report) skippedAt(name string) bool { return !r.has(name) && under(r.skipped, name) }

// failedByAnother is whether a benchmark the case runs under failed by the failure of another case
func (r *report) failedByAnother(name string) bool {
	for i := strings.LastIndexByte(name, '/'); i >= 0; i = strings.LastIndexByte(name[:i], '/') {
		if r.failed[name[:i]] && !r.ownFailures[name[:i]] {
			return true
		}
	}
	return false
}

// names are the cases the report knows of, a benchmark another runs under left out, but for one whose own code failed
// or skipped, which is a case of its own. A name that prefixes another is no such benchmark where it reported a result,
// which one that runs others never does: b.Run("x") beside b.Run("x/y") is a case. A run of x alone runs x/y too, so its
// timed runs report 2 results, and it reads failed at the base and incomplete
func (r *report) names() []string {
	all, parents := map[string]bool{}, map[string]bool{}
	maps.Copy(all, r.failed)
	maps.Copy(all, r.skipped)
	for name := range r.results {
		all[name] = true
	}
	for name := range all {
		for i, c := range name {
			if c == '/' {
				parents[name[:i]] = true
			}
		}
	}
	maps.DeleteFunc(all, func(name string, _ bool) bool {
		return parents[name] && !r.ownFailures[name] && !r.has(name) && !r.skipped[name]
	})
	return slices.Sorted(maps.Keys(all))
}

func topLevel(name string) string { top, _, _ := strings.Cut(name, "/"); return top }

// plan is one comparison to run, with the small set and the benchmarks left out as smallSet and rootOnly name them
type plan struct {
	set        string
	base, head *set
	runner     *runner
	samples    int
	sampleTime time.Duration
	small      []caseName
	rootOnly   map[caseName]bool
}

// collect runs the comparison and returns every case of it with its samples
func collect(p plan) (*Samples, error) {
	if p.base.commit == p.head.commit {
		return nil, fmt.Errorf("the base and the head are one commit")
	}
	explicit := map[string][]string{}
	whole := map[string]string{}
	seen := map[string]bool{}
	for pkg := range p.base.binaries {
		seen[pkg] = true
	}
	for pkg := range p.head.binaries {
		seen[pkg] = true
	}
	switch p.set {
	case "small", "pr":
		for _, c := range p.small {
			explicit[c.Package] = append(explicit[c.Package], c.Name)
			seen[c.Package] = true
		}
		if p.set == "pr" {
			candidates := slices.Sorted(maps.Keys(p.head.binaries))
			hit, err := affected(p.base.src, p.head.src, candidates)
			if err != nil {
				return nil, err
			}
			for _, pkg := range hit {
				whole[pkg] = "affected"
			}
			// the benchmarks of a package that has none left, whether deleted or renamed, read missing at the head
			for pkg := range p.base.binaries {
				if _, ok := p.head.binaries[pkg]; !ok {
					whole[pkg] = "affected"
				}
			}
		}
	case "full":
		for pkg := range seen {
			whole[pkg] = "full set"
		}
	default:
		return nil, fmt.Errorf("the set %q is none of small, pr and full", p.set)
	}
	packages := slices.Sorted(maps.Keys(seen))
	if len(explicit) == 0 && len(whole) == 0 {
		return nil, fmt.Errorf("the set %s selects no case", p.set)
	}
	s := &Samples{
		Set:           p.set,
		Base:          Revision{Commit: p.base.commit, Go: p.base.goVersion},
		Head:          Revision{Commit: p.head.commit, Go: p.head.goVersion},
		Host:          hostInfo(),
		Procs:         p.runner.procs,
		SamplesPerArm: p.samples,
		SampleTime:    p.sampleTime.String(),
	}
	for _, pkg := range packages {
		_, inBase := p.base.binaries[pkg]
		_, inHead := p.head.binaries[pkg]
		if whole[pkg] == "" && inBase && inHead && p.base.digests[pkg] != p.head.digests[pkg] {
			s.Untimed = append(s.Untimed, pkg)
		}
		if explicit[pkg] == nil && whole[pkg] == "" {
			continue
		}
		cases, err := p.collectPackage(pkg, explicit[pkg], whole[pkg])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pkg, err)
		}
		s.Cases = append(s.Cases, cases...)
	}
	return s, s.validate()
}

// collectPackage runs the cases of one package, those named in names and every one when selected is set
func (p plan) collectPackage(pkg string, names []string, selected string) ([]Case, error) {
	pattern := "."
	if selected == "" {
		patterns := make([]string, len(names))
		for i, name := range names {
			patterns[i] = exactPattern(name)
		}
		pattern = strings.Join(patterns, "|")
	}
	_, inBase := p.base.binaries[pkg]
	_, inHead := p.head.binaries[pkg]
	same := inBase && inHead && p.base.digests[pkg] == p.head.digests[pkg]
	if same {
		before, err := p.base.src.testdata(pkg)
		if err != nil {
			return nil, err
		}
		after, err := p.head.src.testdata(pkg)
		if err != nil {
			return nil, err
		}
		same = before == after
	}
	empty := newReport(output{}, nil)
	// the failure lines the comparison reads come from this probe alone, which asks for one iteration: at 1x the testing
	// package keeps the first run's result and runs nothing past it, so no failure line carries the -procs suffix a later
	// run's has, and each names the benchmark that printed it. The samples read results alone
	probe := func(s *set) *report {
		out, err := p.runner.run(s, pkg, pattern, "1x", probeTimeout)
		if err != nil {
			fmt.Fprintf(p.runner.log, "%s: probe at %s: %v\n", pkg, s.label, err)
		}
		return newReport(out, err)
	}
	base, head := empty, empty
	if inBase {
		base = probe(p.base)
	}
	if same {
		head = base
	} else if inHead {
		head = probe(p.head)
	}
	why := map[string]string{}
	for _, name := range names {
		why[name] = "small set"
	}
	if selected != "" {
		for _, name := range slices.Concat(base.names(), head.names()) {
			if why[name] == "" {
				why[name] = selected
			}
		}
		tops := map[string]bool{}
		for name := range why {
			tops[topLevel(name)] = true
		}
		// a benchmark the source declares or rootOnly names that reported no case is a case of its own, which can only be missing
		var declared []string
		for c := range p.rootOnly {
			if c.Package == pkg {
				declared = append(declared, c.Name)
			}
		}
		for _, src := range []*set{p.base, p.head} {
			if _, ok := src.binaries[pkg]; !ok {
				continue
			}
			names, err := src.src.benchmarks(pkg)
			if err != nil {
				return nil, err
			}
			declared = append(declared, names...)
		}
		for _, top := range declared {
			if !tops[top] {
				why[top], tops[top] = selected, true
			}
		}
	}
	// a case that printed nothing of its own under a benchmark whose failure line another case explains runs alone at 1x,
	// where that case is not selected, so a failure line of the benchmark there is its own or the case's
	alone := func(s *set, r *report, name string) *report {
		if r.broken || r.has(name) || r.failed[name] || r.skipped[name] || !r.failedByAnother(name) {
			return r
		}
		out, err := p.runner.run(s, pkg, exactPattern(name), "1x", probeTimeout)
		if err != nil {
			fmt.Fprintf(p.runner.log, "%s %s: alone at %s: %v\n", pkg, name, s.label, err)
		}
		return newReport(out, err)
	}
	fixtureChanged := sync.OnceValues(func() (bool, error) {
		before, err := p.base.src.fixture(pkg)
		if err != nil {
			return false, err
		}
		after, err := p.head.src.fixture(pkg)
		return before != after, err
	})
	var cases []Case
	for _, name := range slices.Sorted(maps.Keys(why)) {
		c := Case{caseName: caseName{pkg, name}, Selected: why[name]}
		b, h := base, head
		if inBase {
			b = alone(p.base, base, name)
		}
		if same {
			h = b
		} else if inHead {
			h = alone(p.head, head, name)
		}
		baseFailed, headFailed := b.failedAt(name), h.failedAt(name)
		switch {
		case baseFailed && headFailed:
			c.State = stateFailedAtBoth
		case headFailed:
			c.State = stateFailedAtHead
		case baseFailed:
			c.State = stateFailedAtBase
		case !b.ran(name) && !h.ran(name):
			c.State = stateMissing
		case !h.ran(name):
			c.State = stateMissingAtHead
		case p.rootOnly[caseName{pkg, topLevel(name)}]:
			c.State = stateLeftOut
		case b.skippedAt(name) || h.skippedAt(name):
			c.State = stateSkipped
		case !b.ran(name):
			c.State = stateNew
		case same:
			c.State = stateSameBinary
		default:
			changed, err := fixtureChanged()
			if err != nil {
				return nil, err
			}
			if changed {
				c.State = stateFixtureChanged
			} else {
				p.measure(&c)
			}
		}
		cases = append(cases, c)
	}
	return cases, nil
}

// errSkipped is a run of one case that reported its skip and no result, which leaves the case untimed
var errSkipped = errors.New("the case skipped")

// measure takes the samples of a case both revisions hold, at the iteration count the base's calibration run reaches in sampleTime
// the pairs alternate which revision runs first, so a drift of the machine falls on both alike
func (p plan) measure(c *Case) {
	pattern := exactPattern(c.Name)
	sample := func(s *set, benchtime string) (result, error) {
		out, err := p.runner.run(s, c.Package, pattern, benchtime, sampleTimeout)
		if err != nil {
			return result{}, err
		}
		if len(out.results) == 0 && under(newReport(out, nil).skipped, c.Name) {
			return result{}, errSkipped
		}
		if len(out.results) != 1 || out.results[0].name != c.Name {
			return result{}, fmt.Errorf("the run reported %d results, want the one of %s", len(out.results), c.Name)
		}
		return out.results[0], nil
	}
	start := time.Now()
	calibrated, err := sample(p.base, p.sampleTime.String())
	if err != nil {
		fmt.Fprintf(p.runner.log, "%s %s: calibration at base: %v\n", c.Package, c.Name, err)
		c.State = stateFailedAtBase
		if errors.Is(err, errSkipped) {
			c.State = stateSkipped
		}
		return
	}
	n := calibrated.iterations
	benchtime := strconv.Itoa(n) + "x"
	c.State, c.Iterations = stateCompared, n
	for i := range p.samples {
		order := []*set{p.base, p.head}
		if i%2 == 1 {
			order = []*set{p.head, p.base}
		}
		for _, s := range order {
			r, err := sample(s, benchtime)
			if err == nil && r.iterations != n {
				err = fmt.Errorf("ran %d iterations, want %d", r.iterations, n)
			}
			state := ""
			switch {
			case errors.Is(err, errSkipped):
				state = stateSkipped
			case err != nil && s == p.head:
				state = stateFailedAtHead
			case err != nil:
				state = stateFailedAtBase
			case r.metrics["ns/op"] == 0:
				state, err = stateNoTime, errors.New("the time of an operation reads 0 ns")
			}
			if state != "" {
				fmt.Fprintf(p.runner.log, "%s %s: sample %d at %s: %v\n", c.Package, c.Name, i+1, s.label, err)
				c.State, c.Iterations, c.Base, c.Head = state, 0, nil, nil
				return
			}
			if s == p.base {
				c.Base = append(c.Base, r.metrics)
			} else {
				c.Head = append(c.Head, r.metrics)
			}
		}
	}
	fmt.Fprintf(p.runner.log, "%s %s: %d samples a revision of %d iterations in %v\n", c.Package, c.Name, p.samples, n, time.Since(start).Round(time.Millisecond))
}

// benchmarks are the top-level benchmarks the test files of the package at pkg declare for linux on amd64
func (s *source) benchmarks(pkg string) ([]string, error) {
	files, err := s.files(pkg, true)
	if err != nil {
		return nil, err
	}
	return benchmarkFuncs(files)
}

// cpuModel is the first model name of cpuinfo, the text of /proc/cpuinfo
// Intel's ends in "@" and the clock, and "@" reads "at", since no field the publisher shows holds an "@"
func cpuModel(cpuinfo string) string {
	for line := range strings.SplitSeq(cpuinfo, "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "model name" {
			return strings.ReplaceAll(strings.TrimSpace(value), "@", "at")
		}
	}
	return ""
}

func hostInfo() Host {
	h := Host{CPUs: runtime.NumCPU()}
	if text, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		h.CPU = cpuModel(string(text))
	}
	if text, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(text))
	}
	h.Image = strings.TrimSpace(os.Getenv("ImageOS") + " " + os.Getenv("ImageVersion"))
	for _, field := range []*string{&h.CPU, &h.Kernel, &h.Image} {
		if !plainText.MatchString(*field) {
			*field = "unreadable"
		}
	}
	return h
}
