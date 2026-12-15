// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"strings"
	"testing"
	"time"
)

// reloadAsked is when the fixtures' reload answered that it was pending, and reloadEnded when the reconciler answered it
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
			Error: "the antispoof filter did not read back the new policy"},
		"refused": {Path: path, Since: reloadAsked, State: ReloadRefused, At: reloadEnded,
			Error: "kernel: sourced reload failed and owned kernel state could not be restored: write the mirror: no buffer space available"},
		"applied": {Path: path, Since: reloadAsked, State: ReloadApplied, At: reloadEnded},
	}
}

func TestStatusOfAReloadThatOutlastedItsWaitRendersAsTheGoldenFiles(t *testing.T) {
	for name, reload := range reloadFixtures() {
		t.Run(name, func(t *testing.T) {
			status := Status{Version: "v0.1.0", Node: "example/gateway", Port: 13000, Endpoints: []string{"192.0.2.10:13000", "[2001:db8::10]:13000"},
				TUN: "ranet3", MTU: 1400, Queues: 4, Reload: reload}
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

// A status with no reload that outlasted its wait shows no row for one and carries no member
func TestStatusWithoutALateReloadShowsNoReloadRow(t *testing.T) {
	var out strings.Builder
	RenderStatus(&out, Status{Node: "example/gateway"})
	if strings.Contains(out.String(), "Reload") {
		t.Errorf("the status of a node no reload outlasted its wait on reads:\n%s", out.String())
	}
}
