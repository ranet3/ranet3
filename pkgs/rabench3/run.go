// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"go/build"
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
	"syscall"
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
	var settings buildSettings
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
		var built buildSettings
		for _, setting := range info.Settings {
			switch setting.Key {
			case "CGO_ENABLED":
				built.cgo = setting.Value == "1"
			case "-tags":
				built.tags = setting.Value
			}
		}
		if s.goVersion == "" {
			s.goVersion, settings = info.GoVersion, built
		} else if s.goVersion != info.GoVersion {
			return fmt.Errorf("the %s binaries were built by %s and %s", label, s.goVersion, info.GoVersion)
		} else if settings != built {
			return fmt.Errorf("the %s binaries differ in cgo or build tags", label)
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
	if s.src, err = newSource(src, wireguard, s.goVersion, settings); err != nil {
		return nil, err
	}
	return s, nil
}

// runner runs test binaries, each in its package's source directory with an environment of its own
type runner struct {
	// ctx ends the run under way and every later one
	ctx   context.Context
	procs int
	env   []string
	log   io.Writer
	// outputDelay is that of the constants, which a test shortens
	outputDelay time.Duration
}

func newRunner(ctx context.Context, procs int, log io.Writer) *runner {
	env := []string{"GOMAXPROCS=" + strconv.Itoa(procs), "TMPDIR=" + os.TempDir()}
	for _, key := range []string{"PATH", "HOME"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return &runner{ctx: ctx, procs: procs, env: env, log: log, outputDelay: outputDelay}
}

// tail keeps at least the last maxOutputBytes of what is written to it
type tail struct {
	text    []byte
	written int
}

func (t *tail) Write(p []byte) (int, error) {
	t.written += len(p)
	t.text = append(t.text, p...)
	if len(t.text) > 2*maxOutputBytes {
		t.text = t.text[:copy(t.text, t.text[len(t.text)-maxOutputBytes:])]
	}
	return len(p), nil
}

// run runs the test binary of pkg in s once over the benchmarks pattern matches, for benchtime each
// it returns the output it could read, and an error for a run that did not end with status 0 or an output it cannot read
// the error of a run that did not end with status 0 quotes the end of its output
func (r *runner) run(s *set, pkg, pattern, benchtime string, timeout time.Duration) (output, error) {
	ctx, cancel := context.WithTimeoutCause(r.ctx, timeout, fmt.Errorf("stopped after %v", timeout))
	defer cancel()
	cmd := exec.CommandContext(ctx, s.binaries[pkg], "-test.run=^$", "-test.bench="+pattern, "-test.benchtime="+benchtime,
		"-test.benchmem", "-test.count=1", "-test.timeout=0", "-test.v")
	cmd.Dir = filepath.Join(s.src.dir, pkg)
	cmd.Env = r.env
	// the output's end, which a process the binary started and left running would otherwise hold back past any time limit
	cmd.WaitDelay = r.outputDelay
	// a group of its own, which a terminal's interrupt and hangup do not reach
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd.Process.Pid) }
	var printed tail
	cmd.Stdout, cmd.Stderr = &printed, &printed
	err := cmd.Run()
	switch {
	case ctx.Err() != nil:
		err = context.Cause(ctx)
	case printed.written > maxOutputBytes:
		err = fmt.Errorf("the run printed %d bytes, more than %d", printed.written, maxOutputBytes)
	}
	if cmd.Process != nil {
		// a process the binary left running would load the host during later runs. Where none is left, the binary's number is
		// free by now, and Linux and macOS share no simple way to kill the group before that
		if killErr := killGroup(cmd.Process.Pid); killErr != nil {
			err = errors.Join(err, fmt.Errorf("kill the binary's group: %w", killErr))
		}
	}
	text := printed.text
	read := text
	if printed.written > maxOutputBytes {
		// the kept end lacks what came before it and can start within a line, so no result and no name in it counts
		read = nil
	}
	out, parseErr := parseOutput(read, r.procs)
	if err != nil {
		err = fmt.Errorf("%w, its output ending in\n%s", err, lastLines(text))
	}
	startFailed := cmd.ProcessState == nil && ctx.Err() == nil
	out.processFailed = err != nil && !startFailed
	// a benchmark may exit before testing.M.Run writes its closing line and before later cases run
	end := bytes.TrimRight(text, "\r\n")
	last := string(end[bytes.LastIndexByte(end, '\n')+1:])
	if err == nil && last != "PASS" {
		parseErr = errors.Join(parseErr, errors.New("the run ended without PASS"))
	}
	out.closed = last == "FAIL"
	out.unreadable = parseErr != nil || startFailed
	return out, errors.Join(err, parseErr)
}

// killGroup kills every process of the group that pid leads or led, and takes a group with none left as killed
func killGroup(pid int) error {
	if err := syscall.Kill(-pid, syscall.SIGKILL); !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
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

type probeInterval struct{ first, last int }

// report holds the results, failures and skips of one revision's probe of a package
type report struct {
	results         map[string]result
	failed, skipped map[string]bool
	lines           map[string]probeLines
	spans           map[string][]probeEvent
	occurrences     map[string][]probeInterval
	failedGroups    map[string][]probeInterval
	groupStarts     map[string]bool
	openStarts      map[string]int
	// last is the last line that starts or ends a benchmark
	last int
	// a nested failure also produces a failure line for each parent
	ownFailures map[string]bool
	// broken is a probe that ended in an error no failure it reported explains, such as a crash, its time running out or a
	// status of its own after the last result, which fails every case of the package
	broken, unreadable bool
	refused            []string
}

func newReport(out output, err error) *report {
	// the testing package ends a run one of whose benchmarks failed with the line FAIL and status 1
	var exit *exec.ExitError
	explained := len(out.failed) > 0 && out.closed && errors.As(err, &exit) && exit.ExitCode() == 1
	r := &report{results: map[string]result{}, failed: map[string]bool{}, skipped: map[string]bool{}, ownFailures: map[string]bool{},
		broken: out.processFailed && !explained, unreadable: out.unreadable, refused: out.refused}
	r.lines = out.lines
	r.spans = map[string][]probeEvent{}
	r.occurrences = map[string][]probeInterval{}
	r.failedGroups = map[string][]probeInterval{}
	r.groupStarts = map[string]bool{}
	// Only the first terminal of each name lacks its kind in the event list.
	firstFailures := map[string]int{}
	for _, name := range out.failed {
		r.failed[name] = true
		firstFailures[name]++
	}
	for _, e := range out.extra {
		if e.kind == "failure" {
			firstFailures[e.name]--
		}
	}
	events := out.events()
	starts := map[string]int{}
	failureStarts := make([]int, len(events))
	for i, e := range events {
		r.last = e.line
		// contiguous slash paths are indistinguishable from nested runs until an outside observation
		left := i
		prefix := e.name + "/"
		for left > 0 && strings.HasPrefix(events[left-1].name, prefix) {
			left--
		}
		if _, seen := r.spans[e.name]; !seen {
			right := i + 1
			for right < len(events) && (events[right].name == e.name || strings.HasPrefix(events[right].name, prefix)) {
				right++
			}
			r.spans[e.name] = events[left:right]
		}
		start := starts[e.name]
		seen := r.occurrences[e.name]
		if e.kind == "start" || start == 0 {
			r.occurrences[e.name] = append(seen, probeInterval{e.line, e.line})
		} else {
			seen[len(seen)-1].last = e.line
		}
		if e.kind == "start" {
			starts[e.name] = e.line
			// A later boundary can separate the failure from children already seen under this start.
			if i+1 < len(events) && strings.HasPrefix(events[i+1].name, prefix) {
				r.groupStarts[e.name] = true
			}
			continue
		}
		if e.kind == "failure" || e.kind == "end" && firstFailures[e.name] != 0 {
			failureStarts[i] = cmp.Or(start, e.line)
			var boundary int
			if left > 0 {
				boundary = events[left-1].line
			}
			// A failing child and a silent additional failure of its parent print the same markers.
			if start != 0 && start != boundary ||
				!slices.ContainsFunc(failureStarts[left:i], func(first int) bool { return first > boundary }) {
				r.ownFailures[e.name] = true
				if left < i && (start == 0 || start == boundary) {
					children := probeInterval{events[left].line, events[i-1].line}
					r.failedGroups[e.name] = append(r.failedGroups[e.name], children)
				}
			}
		}
		delete(starts, e.name)
	}
	if r.unreadable || r.broken {
		r.openStarts = starts
	}
	for _, res := range out.results {
		r.results[res.name] = res
	}
	for _, name := range out.skipped {
		r.skipped[name] = true
	}
	return r
}

func (out output) events() []probeEvent {
	events := make([]probeEvent, 0, 2*len(out.lines)+len(out.extra))
	for name, lines := range out.lines {
		if lines.start != 0 {
			events = append(events, probeEvent{name, lines.start, "start"})
		}
		if lines.end != 0 {
			events = append(events, probeEvent{name, lines.end, "end"})
		}
	}
	events = append(events, out.extra...)
	slices.SortFunc(events, func(a, b probeEvent) int { return cmp.Compare(a.line, b.line) })
	return events
}

// Repeated evidence can establish a failure even when it cannot prove a successful group.
func (r *report) failedParent(parent, name string) bool {
	if len(r.occurrences[name]) == 0 {
		return r.ownFailures[parent]
	}
	for _, group := range r.failedGroups[parent] {
		for _, child := range r.occurrences[name] {
			if group.first <= child.first && child.last <= group.last {
				return true
			}
		}
	}
	return false
}

func (r *report) mayParent(prefix, name string) bool {
	parent, child := r.lines[prefix], r.lines[name]
	first := cmp.Or(child.start, child.end)
	last := cmp.Or(child.end, child.start)
	span := r.spans[prefix]
	if first == 0 || len(span) == 0 {
		return true
	}
	end := span[len(span)-1].line
	return len(r.occurrences[prefix]) == 1 && parent.start < first && (parent.end == 0 || last < parent.end) &&
		span[0].line <= first && last <= end && parent.end <= end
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

// a successful group can have only its start and the results below it
func unfinished(events []probeEvent, i int, lines map[string]probeLines) bool {
	e := events[i]
	return e.kind == "start" && lines[e.name].end == 0 &&
		(i+1 == len(events) || !strings.HasPrefix(events[i+1].name, e.name+"/"))
}

func (r *report) members(name string, root bool) map[string]bool {
	if len(r.occurrences[name]) > 1 && (len(r.failedGroups[name]) != 0 || root && r.groupStarts[name]) {
		return nil
	}
	span := r.spans[name]
	members := map[string]bool{}
	for i, e := range span {
		if e.name == name {
			continue
		}
		if !r.mayParent(name, e.name) {
			p := r.lines[name]
			if p.start < e.line && (p.end == 0 || e.line < p.end) {
				return nil
			}
			continue
		}
		if len(r.occurrences[e.name]) > 1 || unfinished(span, i, r.lines) {
			return nil
		}
		if e.kind == "start" {
			continue
		}
		if !r.has(e.name) && !(root && r.skipped[e.name]) {
			return nil
		}
		members[e.name] = true
	}
	return members
}

// childless is whether the run started name once, with no line of a benchmark between that start and its failure, or after a
// start that a broken run left open, and with none named under it
func (r *report) childless(name string) bool {
	if len(r.occurrences[name]) != 1 || r.openStarts[name] == 0 && len(r.spans[name]) != 2 {
		return false
	}
	if open := r.openStarts[name]; open != 0 && open != r.last {
		return false
	}
	for other := range r.lines {
		if strings.HasPrefix(other, name+"/") {
			return false
		}
	}
	return true
}

func (b *report) sharesChild(h *report, name string, before, after map[string]bool) bool {
	if b.lines[name].start == 0 || h.lines[name].start == 0 {
		return false
	}
	// a childless base ended before the group's first member and has none to share
	if b.childless(name) {
		return true
	}
	for child := range before {
		if after[child] && b.skipped[child] == h.skipped[child] {
			return true
		}
	}
	return false
}

// only a probe that could end early needs a start as evidence on its own
func (r *report) countsStart(name string) bool {
	return r.openStarts[name] != 0 || (r.unreadable || r.broken) && r.lines[name].start != 0
}

// a case's own result or an interrupted start rules out inheriting a failure above it
func (r *report) failedAt(name string) bool {
	return r.broken || r.ownFailures[name] ||
		!r.has(name) && !r.countsStart(name) && !slices.Contains(r.refused, name) && !under(r.skipped, name) && under(r.ownFailures, name)
}

// skippedAt is whether the case reported no result and it or a benchmark it runs under skipped
func (r *report) skippedAt(name string) bool { return !r.has(name) && under(r.skipped, name) }

// A nearer independent failure already accounts for the missing case.
func (r *report) failedByAnother(name string) bool {
	for i := strings.LastIndexByte(name, '/'); i >= 0; i = strings.LastIndexByte(name[:i], '/') {
		if r.failed[name[:i]] {
			return !r.ownFailures[name[:i]]
		}
	}
	return false
}

func (r *report) names() []string {
	all, parents := map[string]bool{}, map[string]bool{}
	maps.Copy(all, r.failed)
	maps.Copy(all, r.skipped)
	for name := range r.lines {
		if takesName(name) && r.countsStart(name) {
			all[name] = true
		}
	}
	for name := range r.results {
		all[name] = true
	}
	for name := range all {
		for i, c := range name {
			if c == '/' && r.mayParent(name[:i], name) {
				parents[name[:i]] = true
			}
		}
	}
	maps.DeleteFunc(all, func(name string, _ bool) bool {
		return (parents[name] || r.failed[name] && r.openStarts[name] == 0) &&
			!r.ownFailures[name] && !r.has(name) && !r.skipped[name]
	})
	for _, name := range r.refused {
		if takesName(name) {
			all[name] = true
		}
	}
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
	if p.set == "full" || p.set == "pr" {
		if err := p.base.src.addTestPackages(seen); err != nil {
			return nil, err
		}
	}
	switch p.set {
	case "small", "pr":
		if p.set == "pr" {
			candidates := slices.Sorted(maps.Keys(p.head.binaries))
			hit, err := affected(p.base.src, p.head.src, candidates)
			if err != nil {
				return nil, err
			}
			for _, pkg := range hit {
				whole[pkg] = "affected"
			}
			for pkg := range seen {
				if _, ok := p.head.binaries[pkg]; !ok {
					whole[pkg] = "affected"
				}
			}
		}
		for _, c := range p.small {
			explicit[c.Package] = append(explicit[c.Package], c.Name)
			seen[c.Package] = true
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
	// the probe at 1x attributes failures by name before later runs can add a -procs suffix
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
		if selected != "" {
			continue
		}
		for i, c := range name {
			if c != '/' {
				continue
			}
			parent := name[:i]
			if base.failedParent(parent, name) || head.failedParent(parent, name) {
				why[parent] = "small set"
			}
		}
	}
	var declaredBase []string
	if _, err := os.Stat(filepath.Join(p.base.src.dir, pkg)); inBase || !errors.Is(err, fs.ErrNotExist) {
		declaredBase, err = p.base.src.benchmarks(pkg)
		if _, noGo := errors.AsType[*build.NoGoError](err); err != nil && !noGo {
			return nil, err
		}
	}
	if !inBase && !inHead && len(declaredBase) == 0 && len(names) == 0 {
		return nil, nil
	}
	baseNames := base.names()
	silentBase := map[string]bool{}
	for _, top := range declaredBase {
		silentBase[top] = true
	}
	for _, name := range baseNames {
		delete(silentBase, topLevel(name))
	}
	if selected == "" {
		// a run of a subcase alone leaves out the others, so the start of its benchmark is all the base can show
		for _, name := range names {
			if top := topLevel(name); top != name && base.lines[top].start != 0 {
				delete(silentBase, top)
			}
		}
	}
	if selected != "" {
		for _, name := range slices.Concat(baseNames, head.names()) {
			if why[name] == "" {
				why[name] = selected
			}
		}
		tops := map[string]bool{}
		for name := range why {
			tops[topLevel(name)] = true
		}
		// a benchmark the source declares or rootOnly names that reported no case is a case of its own, which can only be missing
		declared := declaredBase
		for c := range p.rootOnly {
			if c.Package == pkg {
				declared = append(declared, c.Name)
			}
		}
		if inHead {
			names, err := p.head.src.benchmarks(pkg)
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
		if r.broken || r.unreadable || r.has(name) || r.failed[name] || r.skipped[name] || !r.failedByAnother(name) {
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
		root := p.rootOnly[caseName{pkg, topLevel(name)}]
		explicit := slices.Contains(names, name)
		// an isolated probe can hide the sibling that ended a group
		var group map[string]bool
		needsGroup := false
		// a crash prints no failure line, so the start of the group it came in stands open
		crashed := b.broken && b.openStarts[name] != 0 && !b.has(name)
		if (b.ownFailures[name] || crashed) && !b.unreadable && !h.failed[name] && !h.has(name) &&
			(root || !h.skippedAt(name)) && !explicit {
			group = b.members(name, root)
			// A parent skip suffices for a direct root leaf (empty members) but cannot repair invalid evidence (nil).
			needsGroup = len(group) != 0 || root && group == nil || b.childless(name) && len(h.members(name, root)) != 0
		}
		if inBase {
			b = alone(p.base, base, name)
		}
		if same {
			h = b
		} else if inHead && !needsGroup {
			h = alone(p.head, head, name)
		}
		baseFailed, headFailed := b.failedAt(name), h.failedAt(name)
		switch {
		case same && baseFailed:
			c.State = stateFailedSame
		case baseFailed && headFailed:
			c.State = stateFailedAtBoth
		case headFailed:
			c.State = stateFailedAtHead
		case !baseFailed && b.unreadable || h.unreadable:
			c.State = stateMissing
		case !baseFailed && !b.ran(name) && silentBase[topLevel(name)]:
			c.State = stateMissing
		case !baseFailed && !b.ran(name) && !h.ran(name):
			c.State = stateMissing
		case needsGroup:
			members := head.members(name, root)
			switch {
			case !base.sharesChild(head, name, group, members):
				c.State = stateMissingAtHead
			case root:
				c.State = stateFailedAtBase
			default:
				c.State = p.checkGroup(c, head, members, why)
			}
		case !h.ran(name) || root && !explicit && !h.has(name) && !h.skipped[name]:
			c.State = stateMissingAtHead
		case root && baseFailed:
			c.State = stateFailedAtBase
		case root:
			c.State = stateLeftOut
		case b.skippedAt(name) || h.skippedAt(name):
			c.State = stateSkipped
		case baseFailed:
			c.State = stateFailedAtBase
			if selected != "" || explicit {
				p.checkHead(&c, "calibration")
			}
		case !b.ran(name):
			c.State = stateNew
			p.checkHead(&c, "calibration")
		case same:
			c.State = stateSameBinary
		default:
			changed, err := fixtureChanged()
			if err != nil {
				return nil, err
			}
			if changed {
				c.State = stateFixtureChanged
				p.checkHead(&c, "calibration")
			} else {
				p.measure(&c)
			}
		}
		// what the base never reported and the head started is not gone there, only the evidence is
		if c.State == stateMissingAtHead && !b.has(name) && h.lines[name].start != 0 {
			c.State = stateMissing
		}
		if p.runner.ctx.Err() != nil {
			return nil, context.Cause(p.runner.ctx)
		}
		cases = append(cases, c)
	}
	return cases, context.Cause(p.runner.ctx)
}

func (p plan) checkGroup(c Case, head *report, members map[string]bool, selected map[string]string) string {
	// an exact selector still runs descendants, including any beyond the original group
	for name := range head.lines {
		for i, ch := range name {
			if ch == '/' && members[name[:i]] && !members[name] {
				return stateMissing
			}
		}
	}
	patterns := slices.Sorted(maps.Keys(members))
	for i, name := range patterns {
		if selected[name] == "" {
			return stateMissing
		}
		patterns[i] = exactPattern(name)
	}
	out, err := p.runner.run(p.head, c.Package, strings.Join(patterns, "|"), p.sampleTime.String(), sampleTimeout)
	if err != nil {
		fmt.Fprintf(p.runner.log, "%s %s: group at head: %v\n", c.Package, c.Name, err)
	}
	if out.processFailed || len(out.failed) != 0 {
		return stateFailedAtBoth
	}
	if err != nil || len(out.skipped) != 0 || len(out.extra) != 0 || len(out.results) != len(members) {
		return stateMissing
	}
	for _, res := range out.results {
		if _, ok := res.metrics["allocs/op"]; !ok || res.metrics["ns/op"] <= 0 || !members[res.name] {
			return stateMissing
		}
	}
	events := out.events()
	for i := range events {
		if unfinished(events, i, out.lines) {
			return stateMissing
		}
	}
	return stateFailedAtBase
}

func (p plan) sample(c *Case, s *set, phase string) (result, string) {
	benchtime := p.sampleTime.String()
	if c.Iterations != 0 {
		benchtime = strconv.Itoa(c.Iterations) + "x"
	}
	out, err := p.runner.run(s, c.Package, exactPattern(c.Name), benchtime, sampleTimeout)
	var state string
	switch {
	case out.unreadable && !out.processFailed && len(out.failed) == 0:
		state = stateMissing
	case err != nil || len(out.failed) != 0:
		state = stateFailedAtBase
		if s == p.head {
			state = stateFailedAtHead
		}
		if err == nil {
			err = fmt.Errorf("the run reported a failure of %s", out.failed[0])
		}
	case len(out.results) == 0 && under(newReport(out, nil).skipped, c.Name):
		state, err = stateSkipped, errors.New("the case skipped")
	case len(out.results) != 1 || out.results[0].name != c.Name:
		state, err = stateMissing, fmt.Errorf("the run reported %d results, want the one of %s", len(out.results), c.Name)
	case c.Iterations != 0 && out.results[0].iterations != c.Iterations:
		state, err = stateMissing, fmt.Errorf("ran %d iterations, want %d", out.results[0].iterations, c.Iterations)
	case out.results[0].metrics["ns/op"] == 0:
		state, err = stateNoTime, errors.New("the time of an operation reads 0 ns")
	default:
		if _, ok := out.results[0].metrics["allocs/op"]; ok {
			return out.results[0], ""
		}
		state, err = stateMissing, errors.New("the sample holds no allocs/op")
	}
	fmt.Fprintf(p.runner.log, "%s %s: %s at %s: %v\n", c.Package, c.Name, phase, s.label, err)
	return result{}, state
}

// the head must work past the first iteration even where there is no comparison
func (p plan) checkHead(c *Case, phase string) {
	_, state := p.sample(c, p.head, phase)
	if state == stateFailedAtHead && c.State == stateFailedAtBase {
		c.State = stateFailedAtBoth
	} else if state != "" {
		c.State = state
	}
}

func (p plan) measure(c *Case) {
	start := time.Now()
	calibrated, state := p.sample(c, p.base, "calibration")
	if state != "" {
		c.State = state
		if state == stateFailedAtBase {
			p.checkHead(c, "calibration")
		}
		return
	}
	c.State, c.Iterations = stateCompared, calibrated.iterations
	// the pairs alternate which revision runs first, so a drift of the machine falls on both alike
	for i := range p.samples {
		phase := fmt.Sprintf("sample %d", i+1)
		order := []*set{p.base, p.head}
		if i%2 == 1 {
			order = []*set{p.head, p.base}
		}
		var base, head result
		for k, s := range order {
			r, state := p.sample(c, s, phase)
			if state != "" {
				c.State = state
				if state == stateFailedAtBase && k == 0 {
					p.checkHead(c, phase)
				}
				if len(c.Base) == 0 {
					c.Iterations = 0
				}
				return
			}
			if s == p.base {
				base = r
			} else {
				head = r
			}
		}
		c.Base = append(c.Base, base.metrics)
		c.Head = append(c.Head, head.metrics)
	}
	fmt.Fprintf(p.runner.log, "%s %s: %d samples a revision of %d iterations in %v\n", c.Package, c.Name, p.samples, c.Iterations, time.Since(start).Round(time.Millisecond))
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
