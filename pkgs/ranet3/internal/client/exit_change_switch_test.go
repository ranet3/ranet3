// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/json"
	"os"
	"path/filepath"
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

// The start that asks ahead of New reads a state directory New has yet to make as one that holds no choice, as New does once it has made it.
// Any other read that fails holds the choice, and that asks for the switch.
func TestStartWithoutAStateDirectoryAsksAsItsFileDoes(t *testing.T) {
	auto := "auto"
	var file exitchoice.File
	if err := json.Unmarshal([]byte(`{"east":["`+prepareExitMatrixAddr(2).String()+`"]}`), &file.Paths); err != nil {
		t.Fatal(err)
	}
	chosen := file
	chosen.Default = &auto
	writes := func(name, text string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name  string
		file  *exitchoice.File
		makes func(*testing.T, string)
		state string
		asked bool
	}{
		{"no directory and no exit chosen", &file, nil, "none", false},
		{"no directory and a default", &chosen, nil, "auto", true},
		{"no directory and no cap.exit", nil, nil, "off", false},
		{"a directory with no choice in it", &file, writes("other", ""), "none", false},
		{"a choice that does not read", &file, writes("exit", "{"), "held", true},
		{"a file in the directory's place", &file, writes("", ""), "held", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if tc.makes != nil {
				tc.makes(t, dir)
			}
			cfg := prepareExitMatrixConfig(tc.file)
			if asks, err := StartAsksForSwitch(cfg, dir); err != nil || asks != tc.asked {
				t.Errorf("the start asks for the switch %t, %v, want %t", asks, err, tc.asked)
			}
			if tc.makes == nil {
				if err := os.Mkdir(dir, stateDirMode); err != nil {
					t.Fatalf("the read ahead of New left something at the directory's path: %v", err)
				}
			}
			selected, _, err := prepareStartup(cfg, dir)
			if err != nil || selected.resolution.State != tc.state || selected.switched() != tc.asked {
				t.Errorf("New comes to %q with the switch %t, %v, want %q with it %t", selected.resolution.State, selected.switched(), err, tc.state, tc.asked)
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
