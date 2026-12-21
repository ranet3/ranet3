// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/json"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestExitChangeSwitch(t *testing.T) {
	const change = 1
	auto, uplink := "auto", "uplink"
	file := exitchoice.File{Default: &auto}
	paths := `{"east":["` + prepareExitMatrixAddr(2).String() + `"]}`
	if err := json.Unmarshal([]byte(paths), &file.Paths); err != nil {
		t.Fatal(err)
	}
	withUplink := file
	withUplink.Fallback = &uplink

	for _, tc := range []struct {
		name  string
		file  *exitchoice.File
		saved *exitchoice.Choice
		state string
		asked bool
	}{
		{"auto", &file, nil, "auto", true},
		{"none", &file, &exitchoice.Choice{Kind: "clear"}, "none", false},
		{"held", &file, &exitchoice.Choice{Kind: "path", Name: "gone"}, "held", true},
		{"off", nil, nil, "off", false},
		{"named", &file, &exitchoice.Choice{Kind: "path", Name: "east"}, "path", true},
		{"uplink", &withUplink, nil, "auto", false},
		{"held with uplink", &withUplink, &exitchoice.Choice{Kind: "path", Name: "gone"}, "held", false},
		{"named with uplink", &withUplink, &exitchoice.Choice{Kind: "path", Name: "east"}, "path", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requested, err := prepareExit(prepareExitMatrixConfig(tc.file), tc.saved, nil, change)
			if err != nil {
				t.Fatal(err)
			}
			if state := requested.resolution.State; state != tc.state {
				t.Fatalf("exit state = %q, want %q", state, tc.state)
			}
			exitChangeSwitchReports(t, requested, change, tc.asked)

			dir := t.TempDir()
			if tc.saved != nil {
				if ok, err := exitchoice.Save(dir, *tc.saved, time.Now()); !ok || err != nil {
					t.Fatalf("saving the choice returned %t, %v", ok, err)
				}
			}
			if asks, err := StartAsksForSwitch(prepareExitMatrixConfig(tc.file), dir); err != nil || asks != tc.asked {
				t.Errorf("a start asks for the switch %t, %v, want %t", asks, err, tc.asked)
			}
		})
	}
}

func exitChangeSwitchReports(t *testing.T, requested exitSelection, change uint64, asked bool) {
	t.Helper()
	check := func(name string, report kernel.ExitReport, want bool) {
		t.Run(name, func(t *testing.T) {
			c := &Client{requested: requested, exitChange: change}
			c.SetReconciler(Reconciler{
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					return report, change, nil, nil
				},
			})
			c.reloadMu.Lock()
			got := c.readExit()
			c.reloadMu.Unlock()
			if !got.applied || got.verified != want {
				t.Errorf("applied = %t, verified = %t, want true, %t", got.applied, got.verified, want)
			}
		})
	}

	match := kernel.ExitReport{
		Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: asked, Switch: kernel.ExitSwitchDeleted,
	}
	if asked {
		match.Switch = kernel.ExitSwitchHolding
	}
	for _, tc := range []struct {
		result   kernel.ExitSwitch
		verified bool
	}{
		{kernel.ExitSwitchHolding, asked},
		{kernel.ExitSwitchPassing, asked},
		{kernel.ExitSwitchDeleted, !asked},
		{kernel.ExitSwitchNotHolding, false},
		{kernel.ExitSwitchDeletionFailed, false},
	} {
		r := match
		r.Switch = tc.result
		check(string(tc.result), r, tc.verified)
		r.Asked = !asked
		check("wrong request/"+string(tc.result), r, false)
	}

	unknown := match
	unknown.AskedKnown = false
	check("unknown request", unknown, false)

	for _, tc := range []struct {
		name     string
		blocked  uint64
		err      string
		verified bool
	}{
		{"current change blocked", change, "refused", false},
		{"other change blocked", change + 1, "refused", true},
		{"error without blocked change", 0, "refused", false},
		{"blocked change without error", change + 1, "", false},
	} {
		r := match
		r.Blocked, r.AdoptionError = tc.blocked, tc.err
		check(tc.name, r, tc.verified)
	}
}
