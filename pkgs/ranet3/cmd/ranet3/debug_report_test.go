// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// the report carries every subsystem in one object, and --json changes nothing about it
func TestDebugReportCarriesEverySubsystem(t *testing.T) {
	socket := serveMesh(t)
	for name, args := range map[string][]string{
		"plain":  {"debug", "report", "--control", socket},
		"--json": {"debug", "report", "--control", socket, "--json"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := execute(t, args...)
			if err != nil {
				t.Fatalf("debug report failed: %v", err)
			}
			var report debugReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("debug report is not json: %v in %q", err, out)
			}
			switch {
			case report.Status == nil || report.Status.Node != "example/laptop":
				t.Errorf("the report carries no status: %+v", report.Status)
			case len(report.Neighbors) == 0:
				t.Error("the report carries no neighbors")
			case len(report.Routes) == 0:
				t.Error("the report carries no routes")
			case len(report.Sessions) == 0:
				t.Error("the report carries no sessions")
			case len(report.Peers) == 0:
				t.Error("the report carries no peers")
			case !strings.Contains(report.Metrics, "ranet3_sessions"):
				t.Errorf("the report carries no scrape: %q", report.Metrics)
			case report.Socket != socket:
				t.Errorf("the report names %q as the socket it read", report.Socket)
			case len(report.Refused) != 0:
				t.Errorf("a node that answered everything refused %v", report.Refused)
			}
		})
	}
}

// a node that answers nothing still produces a report, naming each read that did not answer
func TestDebugReportSurvivesADaemonThatIsNotThere(t *testing.T) {
	out, err := execute(t, "debug", "report", "--control", socketPath(t))
	if err != nil {
		t.Fatalf("debug report failed against a node that is not running: %v", err)
	}
	var report debugReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("debug report is not json: %v in %q", err, out)
	}
	if len(report.Refused) != 6 {
		t.Errorf("%d reads were named as refused, want all six: %v", len(report.Refused), report.Refused)
	}
	if report.Status != nil {
		t.Errorf("a status that never arrived is reported as %+v", report.Status)
	}
	if report.Binary == "" {
		t.Error("the report does not say which binary took it")
	}
}

func TestDebugReportHelpSaysItPrintsJSONEitherWay(t *testing.T) {
	out, err := execute(t, "debug", "report", "--help")
	if err != nil {
		t.Fatal(err)
	}
	help := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"one JSON object", "with or without --json", "ranet3 debug report [flags]", "--control"} {
		if !strings.Contains(help, want) {
			t.Errorf("debug report --help reads %q, want it to carry %q", help, want)
		}
	}
}
