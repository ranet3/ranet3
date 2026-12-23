// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// reloadAsked is when the fixtures' reload was requested, and reloadEnded is when it ended.
var (
	reloadAsked = time.Date(2026, 10, 12, 21, 4, 5, 0, time.UTC)
	reloadEnded = reloadAsked.Add(42 * time.Second)
)

// reloadFixtures is a reload that outlasted its wait for the reconciler at each place it can stand
func reloadFixtures() map[string]*ReloadStatus {
	const path = "/etc/ranet3/config.yaml"
	return map[string]*ReloadStatus{
		"pending": {Path: path, Since: reloadAsked, State: ReloadPending},
		"restoring": {Path: path, Since: reloadAsked, State: ReloadRestoring,
			Error: "the antispoof filter did not read back the new policy\nread rules:\r\npermission denied\rread counters: timed out"},
		"refused": {Path: path, Since: reloadAsked, State: ReloadRefused, At: reloadEnded,
			Error: "kernel: sourced reload failed and owned kernel state could not be restored:\r\nwrite the mirror: no buffer space available\n\nrestore routes:\rpermission denied"},
		"applied": {Path: path, Since: reloadAsked, State: ReloadApplied, At: reloadEnded},
		"applied-error": {Path: path, Since: reloadAsked, State: ReloadApplied, At: reloadEnded,
			Error: "config: the reload is applied, but the saved exit choice did not end: exit choice not removed"},
	}
}

func TestStatusOfAReloadThatOutlastedItsWaitRendersAsTheGoldenFiles(t *testing.T) {
	for name, reload := range reloadFixtures() {
		t.Run(name, func(t *testing.T) {
			status := Status{Version: "v0.1.0", Node: "example/gateway", Port: 13000, Endpoints: []string{"192.0.2.10:13000", "[2001:db8::10]:13000"},
				TUN: "ranet3", MTU: 1400, Queues: 4, Reload: reload, Exit: ExitStatus{Traffic: ExitTrafficUplink}}
			var out, long strings.Builder
			RenderStatus(&out, status)
			golden(t, "status-reload-"+name+".txt", []byte(out.String()))
			RenderStatusLong(&long, status)
			golden(t, "status-reload-"+name+"-long.txt", []byte(long.String()))
			goldenJSON(t, "status-reload-"+name+".json", status.Reload)
			// the row holds the state alone, and the file and the reason stand in the line below the rows or in the long view
			row := "Reload"
			for line := range strings.SplitSeq(out.String(), "\n") {
				if strings.HasPrefix(line, "Reload ") {
					row = line
				}
			}
			if got := strings.Fields(row); len(got) != 2 || got[1] != reload.State {
				t.Errorf("the reload's row reads %q, want the state %q alone", row, reload.State)
			}
			if !strings.Contains(long.String(), "Reload: "+reload.Path+", asked ") {
				t.Errorf("the long view names no file for the reload:\n%s", long.String())
			}
		})
	}
}

func checkReloadText(t *testing.T, status Status, want ...string) {
	t.Helper()
	var out, long strings.Builder
	RenderStatus(&out, status)
	RenderStatusLong(&long, status)
	for view, text := range map[string]string{"summary": out.String(), "long": long.String()} {
		var lines []string
		for line := range strings.SplitSeq(text, "\n") {
			if strings.Contains(line, "Reload") {
				lines = append(lines, line)
			}
		}
		if !slices.Equal(lines, want) {
			t.Errorf("%s reload lines = %q, want %q", view, lines, want)
		}
	}
}

func statusJSONFields(t *testing.T, status Status) map[string]any {
	t.Helper()
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestStatusWhileReloadIsPendingOrRestoring(t *testing.T) {
	const path = "/a\r\nb\rc\nd"
	const note = "Reload: /a b c d, asked 2026-10-12 21:04:05 UTC"
	for _, test := range []struct {
		state, reason, suffix string
	}{
		{ReloadPending, "", ", no result recorded yet for the requested cap.table"},
		{ReloadRestoring, "e\nf\r\ng\rh", ", refused, no result recorded yet for restoring the previous cap.table: e f g h"},
	} {
		t.Run(test.state, func(t *testing.T) {
			status := Status{Reload: &ReloadStatus{
				Path:  path,
				Since: reloadAsked.In(time.FixedZone("", 3600)),
				State: test.state,
				Error: test.reason,
			}}
			checkReloadText(t, status, "Reload      "+test.state, note+test.suffix)
			want := map[string]any{
				"path":  path,
				"since": "2026-10-12T22:04:05+01:00",
				"state": test.state,
			}
			if test.reason != "" {
				want["error"] = test.reason
			}
			field := statusJSONFields(t, status)["reload"]
			if reload, ok := field.(map[string]any); !ok || !maps.Equal(reload, want) {
				t.Errorf("status JSON reload = %#v, want %#v", field, want)
			}
		})
	}
}

func TestStatusWithUnknownReloadState(t *testing.T) {
	status := Status{Reload: &ReloadStatus{
		Path:  "/etc/ranet3/config.yaml",
		Since: reloadAsked.In(time.FixedZone("", 3600)),
		State: "future",
		At:    reloadEnded,
	}}
	checkReloadText(t, status, "Reload      future", "Reload: /etc/ranet3/config.yaml, asked 2026-10-12 21:04:05 UTC")
	field := statusJSONFields(t, status)["reload"]
	if reload, ok := field.(map[string]any); !ok || reload["state"] != "future" {
		t.Errorf("status JSON reload = %v, want state future", field)
	}
}

func TestStatusWithoutALateReloadShowsNoReloadRow(t *testing.T) {
	status := Status{Node: "example/gateway"}
	checkReloadText(t, status)
	if field, ok := statusJSONFields(t, status)["reload"]; ok {
		t.Errorf("status JSON contains reload = %v, want no reload member", field)
	}
}

func TestPassWaitBelowWriteTimeout(t *testing.T) {
	if PassWait >= writeTimeout {
		t.Errorf("PassWait = %v, want less than writeTimeout = %v", PassWait, writeTimeout)
	}
}
