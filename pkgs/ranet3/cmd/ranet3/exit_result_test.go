// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

func checkExitReport(t *testing.T, result control.Result, callErr, wantErr error, text, json string) {
	t.Helper()
	for _, tc := range []struct {
		asJSON bool
		want   string
	}{{false, text}, {true, json}} {
		var out, stderr bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&stderr)
		r := reader{asJSON: tc.asJSON}
		err := r.report(cmd, result, callErr)
		if err != wantErr || out.String() != tc.want || stderr.Len() != 0 {
			t.Errorf("report(exit=%+v, json=%t) returned %v, stdout %q, stderr %q, want %v, stdout %q, empty stderr",
				result.Exit, tc.asJSON, err, out.String(), stderr.String(), wantErr, tc.want)
		}
	}
}

func TestReportExitResult(t *testing.T) {
	for _, tc := range []struct {
		state, record string
		want          error
	}{
		{"applied", "saved", nil},
		{"applied", "ended", nil},
		{"applied", "saved, durability unknown", exitCode(1)},
		{"applied", "removed, durability unknown", exitCode(1)},
		{"saved", "saved", nil},
		{"saved", "ended", nil},
		{"saved", "saved, durability unknown", exitCode(1)},
		{"saved", "removed, durability unknown", exitCode(1)},
		{"pending", "saved", exitCode(1)},
		{"pending", "ended", exitCode(1)},
		{"pending", "saved, durability unknown", exitCode(1)},
		{"pending", "removed, durability unknown", exitCode(1)},
		{"replaced", "saved", exitCode(1)},
		{"replaced", "ended", exitCode(1)},
		{"replaced", "saved, durability unknown", exitCode(1)},
		{"replaced", "removed, durability unknown", exitCode(1)},
		{"", "", exitCode(1)},
		{"", "saved", exitCode(1)},
		{"applied", "", exitCode(1)},
		{"unknown", "saved", exitCode(1)},
		{"applied", "unknown", exitCode(1)},
		{"Applied", "saved", exitCode(1)},
		{"applied", "Saved", exitCode(1)},
		{"applied ", "saved", exitCode(1)},
		{"applied", " ended", exitCode(1)},
	} {
		for _, detail := range []string{"Exit applied.", "Exit pending."} {
			result := control.Result{
				Detail: detail,
				Exit:   &control.ExitResult{State: tc.state, Record: tc.record},
			}
			want := fmt.Sprintf(`{
  "detail": %q,
  "exit": {
    "state": %q,
    "record": %q
  }
}
`, detail, tc.state, tc.record)
			checkExitReport(t, result, nil, tc.want, detail+"\n", want)
		}
	}
}

// An exit command ends by the state in its answer, and prints an answer beside the error that it is incomplete.
func TestExitCommandsReportTheirAnswer(t *testing.T) {
	socket, sink := serveWritingStub(t)
	for _, tc := range []struct {
		state string
		want  error
	}{{"applied", nil}, {"saved", nil}, {"pending", writeMissed}, {"replaced", writeMissed}} {
		sink.mu.Lock()
		sink.exit = &control.ExitResult{State: tc.state, Record: "saved"}
		sink.mu.Unlock()
		for _, args := range [][]string{{"exit", "use", "west"}, {"exit", "clear"}} {
			out, err := execute(t, append(args, "--control", socket)...)
			if err != tc.want || !strings.Contains(out, "the daemon took exit "+args[1]) {
				t.Errorf("%v answered %s ended with %v and printed %q, want %v and the answer", args, tc.state, err, out, tc.want)
			}
		}
	}

	incomplete := errors.New("the answer is incomplete")
	for _, state := range []string{"applied", "pending"} {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		r := reader{}
		result := &control.Result{Detail: "Done.", Exit: &control.ExitResult{State: state, Record: "saved"}}
		if err := r.reportExit(cmd, result, incomplete); err != incomplete || out.String() != "Done.\n" {
			t.Errorf("an incomplete answer of %s ended with %v and printed %q, want its error and the detail", state, err, out.String())
		}
		out.Reset()
		if err := r.reportExit(cmd, nil, incomplete); err != incomplete || out.Len() != 0 {
			t.Errorf("no answer ended with %v and printed %q, want its error alone", err, out.String())
		}
	}
}

func TestReportMissedWithAndWithoutExit(t *testing.T) {
	result := control.Result{Detail: "Done."}
	checkExitReport(t, result, nil, nil, "Done.\n", "{\n  \"detail\": \"Done.\"\n}\n")

	result.Acted = []string{"table"}
	result.Missed = []control.Missed{{Entry: "egress", Reason: "disabled"}}
	const text = "Done.\n  table\n  egress: disabled\n"
	const prefix = `{
  "acted": [
    "table"
  ],
  "missed": [
    {
      "entry": "egress",
      "reason": "disabled"
    }
  ],
  "detail": "Done."`
	checkExitReport(t, result, nil, writeMissed, text, prefix+"\n}\n")

	result.Exit = &control.ExitResult{State: "applied", Record: "saved"}
	checkExitReport(t, result, nil, writeMissed, text, prefix+`,
  "exit": {
    "state": "applied",
    "record": "saved"
  }
}
`)
}

func TestReportCallError(t *testing.T) {
	refused := errors.New("refused")
	checkExitReport(t, control.Result{}, refused, refused, "", "")

	partial := control.Result{Detail: "Done.", Exit: &control.ExitResult{State: "pending"}}
	checkExitReport(t, partial, io.ErrUnexpectedEOF, io.ErrUnexpectedEOF, "", "")
}

type failedReportWriter struct{}

func (failedReportWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReportExitWriteError(t *testing.T) {
	for _, tc := range []struct {
		state string
		want  error
	}{{"applied", nil}, {"pending", writeMissed}} {
		result := control.Result{
			Detail: "Done.",
			Exit:   &control.ExitResult{State: tc.state, Record: "saved"},
		}
		cmd := &cobra.Command{}
		cmd.SetOut(failedReportWriter{})
		r := reader{asJSON: true}
		if err := r.report(cmd, result, nil); err != io.ErrClosedPipe {
			t.Errorf("JSON report for %s returned %v, want %v", tc.state, err, io.ErrClosedPipe)
		}

		w := &outputWriter{writer: failedReportWriter{}}
		cmd.SetOut(w)
		r.asJSON = false
		if err := r.report(cmd, result, nil); err != tc.want || w.err != io.ErrClosedPipe {
			t.Errorf("text report for %s returned %v, writer error %v, want %v and %v", tc.state, err, w.err, tc.want, io.ErrClosedPipe)
		}
	}
}
