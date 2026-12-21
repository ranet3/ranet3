// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// holderWait bounds the wait for a process that holds a pipe to start or to end
	holderWait = 30 * time.Second
	// holderLife outlasts holderWait, so a holder that ends within it was killed
	holderLife = 4 * holderWait
)

// heldPipe is a named pipe, which reads as ended once no process holds it open for writing
type heldPipe struct {
	path string
	fd   int
}

func newHeldPipe(t *testing.T) heldPipe {
	t.Helper()
	path := filepath.Join(t.TempDir(), "held")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return heldPipe{path, fd}
}

// wait returns once a process has written to the pipe, or with ended set once no process holds it
func (p heldPipe) wait(t *testing.T, ended bool) {
	t.Helper()
	text := make([]byte, 64)
	for end := time.Now().Add(holderWait); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		n, err := syscall.Read(p.fd, text)
		if err == nil && (n == 0) == ended {
			return
		}
		if err != nil && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
			t.Fatal(err)
		}
	}
	t.Fatalf("waited %v for a process to hold the pipe, or with %t to let go of it", holderWait, ended)
}

func TestRunEndsWhatItsBinaryLeftRunning(t *testing.T) {
	for _, c := range []struct {
		name, last string
		limit      time.Duration
		want       string
	}{
		{"binary that ends", goodResult, time.Minute, ""},
		{"binary past its time limit", fmt.Sprintf("sleep %d", int(holderLife.Seconds())), time.Second, "stopped after 1s"},
	} {
		t.Run(c.name, func(t *testing.T) {
			held := newHeldPipe(t)
			p := scriptedRuns(t, fmt.Sprintf("exec 3>'%s'\nsleep %d >/dev/null 2>&1 &\n%s", held.path, int(holderLife.Seconds()), c.last), "")
			_, err := p.runner.run(p.base, "p", ".", "1x", c.limit)
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("the run ended in %v, want %q", err, c.want)
			}
			held.wait(t, true)
		})
	}
}

// a process beside the binary holds its output, which would keep the run going for outputDelay past the binary's end. On a
// busy machine the time limit can end the binary before that process has started, which ends the run as soon
func TestStoppedRunWaitsForNoProcessThatHoldsItsOutput(t *testing.T) {
	for _, c := range []struct {
		name  string
		limit time.Duration
		want  string
	}{{"time limit", time.Second, "stopped after 1s"}, {"signal", time.Minute, "interrupted"}} {
		t.Run(c.name, func(t *testing.T) {
			held := newHeldPipe(t)
			p := scriptedRuns(t, fmt.Sprintf("sleep %[1]d &\nexec 3>'%[2]s'\necho started >&3\nsleep %[1]d", int(holderLife.Seconds()), held.path), "")
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			p.runner.ctx, p.runner.outputDelay = ctx, holderLife
			ended := make(chan error, 1)
			go func() {
				_, err := p.runner.run(p.base, "p", ".", "1x", c.limit)
				ended <- err
			}()
			if c.limit == time.Minute {
				held.wait(t, false)
				cancel(errors.New("interrupted"))
			}
			select {
			case err := <-ended:
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("the run ended in %v, want %q", err, c.want)
				}
			case <-time.After(holderWait):
				t.Fatalf("the run goes on after %v", holderWait)
			}
		})
	}
}

func TestNothingIsWrittenAfterASignal(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("interrupted"))
	p, out := scriptedRuns(t, "", ""), t.TempDir()
	p.runner.ctx = ctx
	if cases, err := p.collectPackage("p", nil, "affected"); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("a package without a case gave %v and %v, want an error that names the interrupt", cases, err)
	}
	// no case is compared, so no benchstat fails for the signal
	s := samplesOf(Case{caseName: caseName{"p", "BenchmarkA"}, State: stateSameBinary, Selected: "small set"})
	if _, _, err := writeResults(ctx, out, s); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("the results ended in %v, want an error that names the interrupt", err)
	}
	if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
		t.Errorf("wrote %v, %v", left, err)
	}
}

// instantBenchmarks is a test file whose benchmarks report a time and take none, so only processes hold up their comparison
func instantBenchmarks(names ...string) string {
	text := "package p\n\nimport \"testing\"\n"
	for _, name := range names {
		text += "\nfunc " + name + "(b *testing.B) { b.ReportMetric(float64(100+Work(0)), \"ns/op\") }\n"
	}
	return text
}

// startComparison compares the full sets of base and head and writes to out
func startComparison(base, head, out string) <-chan error {
	ended := make(chan error, 1)
	go func() {
		_, err := runCommand([]string{"-set", "full", "-base", base, "-base-commit", baseCommit, "-head", head, "-head-commit", headCommit, "-out", out})
		ended <- err
	}()
	return ended
}

// endsWithoutResults waits for a comparison to end with an error that names sent and to leave out empty
func endsWithoutResults(t *testing.T, ended <-chan error, out string, sent syscall.Signal) {
	t.Helper()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), sent.String()) {
			t.Errorf("the comparison ended in %v, want an error that names %v", err, sent)
		}
	case <-time.After(holderWait):
		t.Fatalf("the comparison goes on %v after %v", holderWait, sent)
	}
	if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
		t.Errorf("the comparison left %v, %v", left, err)
	}
}

// heedSignals ends an ignore of SIGINT and SIGHUP, the one the test process may have started with too
func heedSignals() {
	heard := make(chan os.Signal, 1)
	signal.Notify(heard, syscall.SIGINT, syscall.SIGHUP)
	signal.Stop(heard)
}

func TestSignalEndsTheRunWithoutVerdict(t *testing.T) {
	held := newHeldPipe(t)
	dir := buildSet(t, t.TempDir(), buildSettings{}, map[string]string{
		"go.mod":              "module example.org/fixture\n\ngo 1.27\n",
		"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
		"p/p_test.go": fmt.Sprintf(`package p

import (
	"os/exec"
	"testing"
)

func BenchmarkHangs(b *testing.B) {
	exec.Command("sh", "-c", "exec 3>\"$0\"; echo started >&3; sleep %d", %q).Run()
}
`, int(holderLife.Seconds()), held.path),
	})
	for _, c := range []struct {
		name    string
		ignored bool
		sent    []syscall.Signal
	}{
		{"interrupt", false, []syscall.Signal{syscall.SIGINT}},
		{"termination", false, []syscall.Signal{syscall.SIGTERM}},
		{"hangup", false, []syscall.Signal{syscall.SIGHUP}},
		{"termination after an ignored interrupt", true, []syscall.Signal{syscall.SIGINT, syscall.SIGTERM}},
		{"termination after an ignored hangup", true, []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM}},
	} {
		t.Run(c.name, func(t *testing.T) {
			heedSignals()
			if c.ignored {
				signal.Ignore(c.sent[0])
				t.Cleanup(heedSignals)
			}
			out := filepath.Join(t.TempDir(), "out")
			ended := startComparison(dir, dir, out)
			held.wait(t, false)
			for _, sent := range c.sent {
				if err := syscall.Kill(os.Getpid(), sent); err != nil {
					t.Fatal(err)
				}
			}
			endsWithoutResults(t, ended, out, c.sent[len(c.sent)-1])
			held.wait(t, true)
		})
	}
}

// the one benchmark of z, the last package, is for another system, so its run holds no case that could notice the signal
func TestSignalInAPackageWithoutACase(t *testing.T) {
	for _, c := range []struct {
		name        string
		interrupted bool
		life        time.Duration
	}{
		{"interrupted", true, holderLife},
		{"left alone", false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			heedSignals()
			held := newHeldPipe(t)
			dir := buildSet(t, t.TempDir(), buildSettings{}, map[string]string{
				"go.mod":              "module example.org/fixture\n\ngo 1.27\n",
				"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
				"a/a_test.go":         "package a\n\nimport \"testing\"\n\nfunc BenchmarkA(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n",
				"z/z_windows_test.go": "package z\n\nimport \"testing\"\n\nfunc BenchmarkZ(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n",
				"z/main_test.go": fmt.Sprintf(`package z

import (
	"os"
	"os/exec"
	"testing"
)

func TestMain(m *testing.M) {
	exec.Command("sh", "-c", "exec 3>\"$0\"; echo started >&3; sleep %d", %q).Run()
	os.Exit(m.Run())
}
`, int(c.life.Seconds()), held.path),
			})
			out := filepath.Join(t.TempDir(), "out")
			ended := startComparison(dir, dir, out)
			held.wait(t, false)
			if c.interrupted {
				if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
					t.Fatal(err)
				}
				endsWithoutResults(t, ended, out, syscall.SIGINT)
				held.wait(t, true)
				return
			}
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
			summary, err := os.ReadFile(filepath.Join(out, summaryFile))
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{"### Benchmarks: pass\n", "0 of 1 cases compared", "`a` `BenchmarkA` (same binary)"} {
				if !strings.Contains(string(summary), text) {
					t.Errorf("the summary lacks %q:\n%s", text, summary)
				}
			}
		})
	}
}

// the results before the kept end are lost, so nothing in that end is read. The last byte is the one that has the tail cut,
// which leaves no more than the bound
func TestOutputPastItsBoundFailsTheRun(t *testing.T) {
	const (
		first = "BenchmarkX\t10\t100 ns/op\t0 allocs/op\n"
		end   = "\n--- FAIL: BenchmarkY\nFAIL\n"
		total = 2*maxOutputBytes + 1
	)
	p := scriptedRuns(t, fmt.Sprintf("printf '%s'\nhead -c %d /dev/zero | tr '\\0' x\nprintf '%%s' '%s'\nexit 1", first, total-len(first)-len(end), end), "")
	out, err := p.runner.run(p.base, "p", ".", "1x", time.Minute)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("printed %d bytes, more than %d", total, maxOutputBytes)) ||
		!strings.Contains(err.Error(), "\n    --- FAIL: BenchmarkY\n    FAIL") {
		t.Errorf("the run ended in %v, want an error with the bound and the output's end", err)
	}
	if r := newReport(out, err); !r.failedAt("BenchmarkX") || len(r.names()) != 0 {
		t.Errorf("BenchmarkX, whose result was lost, reads failed %t, and the output names %q", r.failedAt("BenchmarkX"), r.names())
	}
}

// the kept end starts within a printed line, right before a word that reads as a start there
func TestOutputPastItsBoundNamesNoCase(t *testing.T) {
	const word = "BenchmarkCut"
	past := fmt.Sprintf("head -c %d /dev/zero | tr '\\0' x\necho %s\nhead -c %d /dev/zero | tr '\\0' x\nexit 3",
		maxOutputBytes+1, word, maxOutputBytes-len(word+"\n"))
	for name, c := range map[string]struct{ base, head, state, verdict string }{
		"at base": {past, goodResult, stateFailedAtBase, verdictWarning},
		"at head": {goodResult, past, stateFailedAtHead, verdictFail},
	} {
		t.Run(name, func(t *testing.T) {
			got, v := groupOutcome(t, scriptedRuns(t, c.base, c.head))
			if want := map[caseName]string{{"p", "BenchmarkX"}: c.state + ", affected"}; !maps.Equal(got, want) || v.Verdict != c.verdict {
				t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, c.verdict)
			}
		})
	}
}

func TestTailKeepsABoundedEnd(t *testing.T) {
	var kept tail
	var end []byte
	for i := range 40 {
		end = bytes.Repeat([]byte{byte(i)}, maxOutputBytes/8)
		if n, err := kept.Write(end); n != len(end) || err != nil {
			t.Fatalf("wrote %d of %d bytes, %v", n, len(end), err)
		}
	}
	if len(kept.text) < maxOutputBytes || len(kept.text) > 2*maxOutputBytes || !bytes.HasSuffix(kept.text, end) || kept.written != 40*len(end) {
		t.Errorf("kept %d bytes of %d", len(kept.text), kept.written)
	}
}

// the testing package prints FAIL as a failed run ends, which an exit from within a benchmark never reaches
func TestExitAfterFailureLineBreaksTheProbe(t *testing.T) {
	file := `package p

import (
	"os"
	"testing"
)

func BenchmarkA(b *testing.B) {
	b.Run("a", func(b *testing.B) { b.Fatal("broken") })
	b.Run("b", func(b *testing.B) {
		if Work(0) == 2 {
			os.Exit(1)
		}
		for b.Loop() {
			Work(1)
		}
	})
}
`
	s, v := comparePackage(t, file, file, nil)
	want := map[caseName]string{
		{"p", "BenchmarkA/a"}: "failed at both, full set",
		{"p", "BenchmarkA/b"}: "failed at head, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictFail {
		t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, verdictFail)
	}
}

// a base that exits partway leaves the head's cases uncompared, and the comment names each and says what that hides
func TestBaseThatExitsNamesEachCaseItLeft(t *testing.T) {
	file := `package p

import (
	"os"
	"testing"
)

var sink []byte

func BenchmarkA(b *testing.B) {
	head := Work(0) == 2
	b.Run("a", func(b *testing.B) {
		for b.Loop() {
			if head {
				sink = make([]byte, 64)
			}
		}
	})
	b.Run("b", func(b *testing.B) {
		if !head {
			b.Fatal("broken")
		}
		for b.Loop() {
		}
	})
	b.Run("c", func(b *testing.B) {
		if !head {
			os.Exit(1)
		}
		for b.Loop() {
		}
	})
}
`
	s, v := comparePackage(t, file, file, nil)
	want := map[caseName]string{
		{"p", "BenchmarkA/a"}: "failed at base, full set",
		{"p", "BenchmarkA/b"}: "failed at base, full set",
		{"p", "BenchmarkA/c"}: "failed at base, full set",
	}
	if got := statesOf(s); !maps.Equal(got, want) || v.Verdict != verdictWarning {
		t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, verdictWarning)
	}
	for _, compact := range []bool{false, true} {
		body := render(s, v, "", 0, compact)
		for _, text := range []string{"`BenchmarkA/a` failed at base", "`BenchmarkA/b` failed at base", "`BenchmarkA/c` failed at base",
			"allocations outside its completed pairs were not judged. A subcase not seen at the base may be lost at the head without a line here."} {
			if !strings.Contains(body, text) {
				t.Errorf("compact %t lacks %q:\n%s", compact, text, body)
			}
		}
	}
}

// the comparison reads the base's binary from a pipe, so the interrupt comes before the first run
func TestSignalWhileTheSetsLoadEndsTheRun(t *testing.T) {
	heard := make(chan os.Signal, 1)
	signal.Notify(heard, os.Interrupt)
	defer signal.Stop(heard)
	file := oneBenchmark("p", "BenchmarkA", "Work(1)")
	p := packagePlan(t, file, file, io.Discard)
	binary := p.base.binaries["p"]
	text, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(binary, binary+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(binary, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	ended := startComparison(filepath.Dir(p.base.src.dir), filepath.Dir(p.head.src.dir), out)
	pipe, err := os.OpenFile(binary, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	<-heard
	_, err = pipe.Write(text)
	if err := errors.Join(err, pipe.Close()); err != nil {
		t.Fatal(err)
	}
	endsWithoutResults(t, ended, out, syscall.SIGINT)
}

// replaceBenchstat has every later judgment of the test run script in place of the pinned benchstat
func replaceBenchstat(t *testing.T, script string) {
	t.Helper()
	pinned := benchstat
	t.Cleanup(func() { benchstat = pinned })
	benchstat = filepath.Join(t.TempDir(), "benchstat")
	if err := os.WriteFile(benchstat, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// benchstat first runs once every case is done. A terminal's interrupt reaches the driver's whole group, so benchstat needs
// one of its own to end by the driver alone
func TestSignalWhileBenchstatRunsEndsTheRun(t *testing.T) {
	// an interrupt that the comparison does not take ends no other test
	heard := make(chan os.Signal, 1)
	signal.Notify(heard, os.Interrupt)
	defer signal.Stop(heard)
	held := newHeldPipe(t)
	started := filepath.Join(t.TempDir(), "started")
	replaceBenchstat(t, fmt.Sprintf("echo $$ >>'%s'\nexec 3>'%s'\necho started >&3\nexec sleep %d\n", started, held.path, int(holderLife.Seconds())))
	file := instantBenchmarks("BenchmarkA", "BenchmarkB")
	p := packagePlan(t, file, file, io.Discard)
	out := filepath.Join(t.TempDir(), "out")
	ended := startComparison(filepath.Dir(p.base.src.dir), filepath.Dir(p.head.src.dir), out)
	held.wait(t, false)
	// nothing removes what a driver killed here has written
	if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
		t.Errorf("the comparison wrote %v before its verdict, %v", left, err)
	}
	// the number of the one benchstat that has started
	number := func() int {
		text, err := os.ReadFile(started)
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(text)))
		if err != nil {
			t.Fatalf("want one benchstat for the first of two cases: %v", err)
		}
		return pid
	}
	pid := number()
	if group, err := syscall.Getpgid(pid); err != nil || group != pid {
		t.Errorf("benchstat %d runs in the group %d, %v, want one of its own", pid, group, err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	endsWithoutResults(t, ended, out, syscall.SIGINT)
	held.wait(t, true)
	number()
}

// a signal to the whole session can end benchstat before the driver has noticed it
func TestComparisonWithoutVerdictLeavesNoResult(t *testing.T) {
	file := oneBenchmark("p", "BenchmarkA", "Work(1)")
	p := packagePlan(t, file, file, io.Discard)
	for name, script := range map[string]string{
		"benchstat fails":               "exit 1\n",
		"benchstat ends by a signal":    "kill -TERM $$\n",
		"the verdict cannot be written": "mkdir '%[1]s/" + verdictFile + "'\nexec '%[2]s' \"$@\"\n",
		"the summary cannot be written": "mkdir '%[1]s/" + summaryFile + "'\nexec '%[2]s' \"$@\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			if strings.Contains(script, "%") {
				script = fmt.Sprintf(script, out, benchstat)
			}
			replaceBenchstat(t, script)
			if err := <-startComparison(filepath.Dir(p.base.src.dir), filepath.Dir(p.head.src.dir), out); err == nil {
				t.Error("the comparison ended without an error")
			}
			if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
				t.Errorf("the comparison left %v, %v", left, err)
			}
		})
	}
}

// the verdict and its summary go into pipes, so the interrupt comes between the two, once benchstat has ended
func TestSignalWhileTheResultsAreWrittenLeavesNone(t *testing.T) {
	heard := make(chan os.Signal, 1)
	signal.Notify(heard, os.Interrupt)
	defer signal.Stop(heard)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := ""
	for _, name := range []string{verdictFile, summaryFile} {
		if err := syscall.Mkfifo(filepath.Join(dir, name), 0o600); err != nil {
			t.Fatal(err)
		}
		script += fmt.Sprintf("ln -s '%s' '%s'\n", filepath.Join(dir, name), filepath.Join(out, name))
	}
	replaceBenchstat(t, script+fmt.Sprintf("exec '%s' \"$@\"\n", benchstat))
	file := instantBenchmarks("BenchmarkA")
	p := packagePlan(t, file, file, io.Discard)
	ended := startComparison(filepath.Dir(p.base.src.dir), filepath.Dir(p.head.src.dir), out)
	// each end of a pipe waits for the other to open it
	verdict, err := os.Open(filepath.Join(dir, verdictFile))
	if err != nil {
		t.Fatal(err)
	}
	defer verdict.Close()
	// the goroutine that waits for the comparison's signal ends its context, and then itself
	waits := func() bool {
		stacks := make([]byte, 1<<20)
		return bytes.Contains(stacks[:runtime.Stack(stacks, true)], []byte("created by os/signal.NotifyContext"))
	}
	if !waits() {
		t.Fatal("no goroutine of the comparison waits for a signal")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(holderWait); waits(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the interrupt has not reached the comparison after %v", holderWait)
		}
	}
	summary, err := os.Open(filepath.Join(dir, summaryFile))
	if err != nil {
		t.Fatal(err)
	}
	defer summary.Close()
	endsWithoutResults(t, ended, out, syscall.SIGINT)
}
