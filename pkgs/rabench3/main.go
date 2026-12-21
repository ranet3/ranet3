// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Command rabench3 compares the Go benchmarks of two revisions of ranet3 and writes the comparison on a pull request.
//
//	rabench3 run -set small|pr|full -base <dir> -base-commit <sha> -head <dir> -head-commit <sha> -out <dir>
//	rabench3 publish
//
// run takes two sets of test binaries as pkgs/ranet3-benchmarks builds them, runs the set's cases of both in alternation,
// and writes the samples, the verdict and its summary under -out. It ends with status 0 for a pass or a warning, 1 for a
// failure, 2 for an incomplete comparison and 3 where it reached no verdict.
//
// publish runs on the workflow_run event of a finished comparison and writes it on the pull request it ran, reading
// GITHUB_EVENT_PATH, GITHUB_REPOSITORY, GITHUB_API_URL and GITHUB_TOKEN as GitHub Actions sets them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rabench3 run|publish [flags]")
		os.Exit(3)
	}
	var code int
	var err error
	switch os.Args[1] {
	case "run":
		code, err = runCommand(os.Args[2:])
	case "publish":
		err = publishCommand()
	default:
		err = fmt.Errorf("no command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(3)
	}
	os.Exit(code)
}

func runCommand(args []string) (int, error) {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	setName := flags.String("set", "", "the cases to run: small, pr or full")
	baseDir := flags.String("base", "", "the test binaries of the base")
	headDir := flags.String("head", "", "the test binaries of the head")
	baseCommit := flags.String("base-commit", "", "the commit the base binaries were built from")
	headCommit := flags.String("head-commit", "", "the commit the head binaries were built from")
	out := flags.String("out", "", "the directory the samples, the verdict and the summary go to, which must not exist")
	if err := flags.Parse(args); err != nil {
		return 0, err
	}
	if flags.NArg() != 0 || *setName == "" || *baseDir == "" || *headDir == "" || *out == "" {
		return 0, errors.New("run takes -set, -base, -base-commit, -head, -head-commit and -out, and no argument")
	}
	procs := 1
	if *setName == "full" {
		procs = runtime.NumCPU()
	}
	signals := []os.Signal{syscall.SIGTERM}
	// a comparison started by nohup outlives its terminal, and one in the background of a script outlives an interrupt
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			signals = append(signals, s)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()
	base, err := loadSet("base", *baseDir, *baseCommit)
	if err != nil {
		return 0, err
	}
	head, err := loadSet("head", *headDir, *headCommit)
	if err != nil {
		return 0, err
	}
	if err := os.Mkdir(*out, 0o755); err != nil {
		return 0, err
	}
	start := time.Now()
	samples, err := collect(plan{
		set: *setName, base: base, head: head,
		runner:  newRunner(ctx, procs, os.Stderr),
		samples: samplesPerArm, sampleTime: sampleTime,
		small: smallSet, rootOnly: rootOnly,
	})
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(os.Stderr, "the cases took %v\n", time.Since(start).Round(time.Second))
	verdict, summary, err := writeResults(ctx, *out, samples)
	if ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		// what a run without a verdict left would pass for the results of one
		for _, name := range []string{samplesFile, verdictFile, summaryFile} {
			err = errors.Join(err, os.RemoveAll(filepath.Join(*out, name)))
		}
		return 0, err
	}
	stop()
	fmt.Print(summary)
	return exitCode(verdict), nil
}

// writeResults writes the samples, their verdict and its summary under out, and returns the last two
func writeResults(ctx context.Context, out string, samples *Samples) (string, string, error) {
	verdict, err := judge(ctx, samples)
	if err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		return "", "", err
	}
	if err := writeJSON(filepath.Join(out, samplesFile), samples); err != nil {
		return "", "", err
	}
	if err := writeJSON(filepath.Join(out, verdictFile), verdict); err != nil {
		return "", "", err
	}
	summary := render(samples, verdict, "", 0, false)
	return verdict.Verdict, summary, os.WriteFile(filepath.Join(out, summaryFile), []byte(summary), 0o644)
}

func writeJSON(path string, v any) error {
	text, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(text, '\n'), 0o644)
}

func publishCommand() error {
	env := map[string]string{}
	for _, key := range []string{"GITHUB_EVENT_PATH", "GITHUB_REPOSITORY", "GITHUB_API_URL", "GITHUB_TOKEN"} {
		if env[key] = os.Getenv(key); env[key] == "" {
			return fmt.Errorf("%s is not set", key)
		}
	}
	text, err := os.ReadFile(env["GITHUB_EVENT_PATH"])
	if err != nil {
		return err
	}
	var event struct {
		WorkflowRun *workflowRun `json:"workflow_run"`
	}
	if err := json.Unmarshal(text, &event); err != nil {
		return err
	}
	if event.WorkflowRun == nil {
		return errors.New("the event holds no workflow run")
	}
	p := &publisher{
		api: env["GITHUB_API_URL"], repo: env["GITHUB_REPOSITORY"], token: env["GITHUB_TOKEN"],
		client: &http.Client{Timeout: apiTimeout}, log: os.Stderr, small: smallSet,
	}
	body, err := p.publish(*event.WorkflowRun)
	if err != nil {
		return err
	}
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" && body != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, err = f.WriteString(body)
		return errors.Join(err, f.Close())
	}
	return nil
}
