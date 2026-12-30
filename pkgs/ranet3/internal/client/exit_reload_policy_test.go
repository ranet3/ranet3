// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReloadTablePolicy(t *testing.T) {
	type input struct {
		file             *exitchoice.File
		saved            *exitchoice.Choice
		readErr          error
		reverseAddresses bool
	}
	prepare := func(t *testing.T, in input, change uint64) (*config.Config, exitSelection) {
		t.Helper()
		cfg := prepareExitMatrixConfig(in.file)
		if in.reverseAddresses {
			slices.Reverse(cfg.Cap.Table.Addresses)
		}
		s, err := prepareExit(cfg, in.saved, in.readErr, change)
		if err != nil {
			t.Fatal(err)
		}
		return cfg, s
	}

	rules := input{file: &exitchoice.File{
		Default: new("auto"),
		Forward: []string{"lan*", "br*"},
		Inbound: []string{"81/tcp", "80/tcp"},
	}}
	merged := input{file: &exitchoice.File{
		Default:  new("auto"),
		Fallback: new("none"),
		Forward:  []string{"br*", "lan*"},
		Inbound:  []string{"80-81/tcp"},
	}}
	changed := *merged.file
	changed.Inbound = []string{"80/tcp"}
	clearChoice := &exitchoice.Choice{Kind: "clear"}
	inactive := input{file: merged.file, saved: clearChoice}
	inactiveChange := input{file: &changed, saved: clearChoice}

	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	paths := func(name string, first, second netip.Addr) *exitchoice.File {
		return &exitchoice.File{
			Default: &name,
			Paths: map[string][]schema.Addr{
				"east": {{Addr: first}, {Addr: second}},
				"west": {{Addr: a}, {Addr: b}},
			},
		}
	}
	auto := input{file: paths("auto", a, b)}
	uplink := input{file: paths("auto", a, b)}
	uplink.file.Fallback = new("uplink")
	named := input{file: paths("east", a, b)}
	reversed := input{file: paths("east", b, a)}
	otherSource := input{file: named.file, reverseAddresses: true}
	uplinkPath := input{file: paths("east", a, b)}
	uplinkPath.file.Fallback = new("uplink")
	held := input{file: auto.file, readErr: errors.New("unreadable")}
	missing := input{file: auto.file, saved: &exitchoice.Choice{Kind: "path", Name: "missing"}}
	cleared := input{file: auto.file, saved: clearChoice}
	saved := input{file: auto.file, saved: &exitchoice.Choice{Kind: "path", Name: "east"}}
	alias := input{file: auto.file, saved: &exitchoice.Choice{Kind: "path", Name: "west"}}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{a, b}}
	savedAuto := input{file: named.file, saved: &exitchoice.Choice{Kind: "auto"}}
	pinned := input{file: named.file, saved: list}
	stillPinned := input{file: reversed.file, saved: list}
	off := input{}
	none := input{file: &exitchoice.File{}}

	for _, tc := range []struct {
		name      string
		old, next input
		reason    string
		apart     bool
	}{
		{name: "normalized active rules", old: rules, next: merged},
		{name: "active inbound change", old: merged, next: input{file: &changed}, reason: "cap.exit"},
		{name: "inactive inbound change", old: inactive, next: inactiveChange},
		{name: "active fallback change", old: uplink, next: auto, reason: "cap.exit"},
		{name: "refusal alone", old: held, next: auto, reason: "cap.exit"},
		{name: "add inactive block", old: off, next: none},
		{name: "refusal without mode", old: none, next: held, reason: "cap.exit"},
		{name: "remove inactive block", old: none, next: off, reason: "cap.exit"},
		{name: "held instead of clear", old: cleared, next: held, reason: "cap.exit"},
		{name: "held reason", old: held, next: missing},
		{name: "auto to name", old: auto, next: named, reason: "cap.exit"},
		{name: "path order", old: named, next: reversed, reason: "cap.exit"},
		{name: "source alone", old: named, next: otherSource, reason: "cap.segment source"},
		{name: "order and source", old: reversed, next: otherSource, reason: "cap.exit"},
		{name: "policy and source", old: uplinkPath, next: otherSource, reason: "cap.exit"},
		{name: "unused source", old: auto, next: input{file: auto.file, reverseAddresses: true}},
		{name: "saved path", old: auto, next: saved, reason: "cap.exit"},
		{name: "saved alias", old: saved, next: alias},
		{name: "saved list matches name", old: saved, next: input{file: auto.file, saved: list}},
		{name: "saved list masks file order", old: pinned, next: stillPinned},
		{name: "saved auto removes path", old: named, next: savedAuto, reason: "cap.exit"},
		{name: "forced replay", old: saved, next: saved, apart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const accepted, issued uint64 = 3, 5
			old, requested := prepare(t, tc.old, accepted)
			next, selected := prepare(t, tc.next, 0)
			c := &Client{requested: requested, exitChange: issued}
			if tc.reason != "" {
				got, err := c.planReloadTable(old, next, selected, false)
				want := "config: " + tc.reason + " changed and no reconciler is running to take it, restart to apply"
				if err == nil || err.Error() != want {
					t.Fatalf("without Table got %v, want %q", err, want)
				}
				if c.exitChange != issued || !reflect.DeepEqual(got, reloadTable{}) {
					t.Fatal("missing Table returned a proposal or issued a change")
				}
			}

			c.SetReconciler(reloadTablePolicyReconciler(t))
			got, err := c.planReloadTable(old, next, selected, tc.apart)
			if err != nil {
				t.Fatal(err)
			}
			move := tc.reason != "" || tc.apart
			stamp, counter := accepted, issued
			if move {
				stamp, counter = issued+1, issued+1
			}
			if c.exitChange != counter {
				t.Errorf("last issued change = %d, want %d", c.exitChange, counter)
			}
			if (got.first != nil) != move {
				t.Errorf("first table present = %t, want %t", got.first != nil, move)
			}
			removed := tc.old.file != nil && tc.next.file == nil
			if (got.final != nil) != removed {
				t.Errorf("final handoff present = %t, want %t", got.final != nil, removed)
			}
			_, want := prepare(t, tc.next, stamp)
			if !reflect.DeepEqual(got.selected.resolution, want.resolution) {
				t.Errorf("resolution = %+v, want %+v", got.selected.resolution, want.resolution)
			}
			if !reflect.DeepEqual(got.selected.table, want.table) {
				t.Errorf("selected table = %+v, want %+v", got.selected.table, want.table)
			}
			if move && !removed && !reflect.DeepEqual(got.first, want.table) {
				t.Errorf("first table = %+v, want %+v", got.first, want.table)
			}
			if !reflect.DeepEqual(c.requested, requested) {
				t.Error("reload replaced the accepted request")
			}
			if requested.table.ExitChange() != accepted || selected.table.ExitChange() != 0 {
				t.Error("reload changed an input stamp")
			}
		})
	}
}

func reloadTablePolicyReconciler(t *testing.T) Reconciler {
	submit := func() (<-chan error, error) {
		t.Fatal("reload submitted a table during preparation")
		return nil, nil
	}
	return Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			return submit()
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			return submit, nil
		},
	}
}
