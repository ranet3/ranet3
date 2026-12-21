// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestPreviewTupleResolution(t *testing.T) {
	a, b, d := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(5)
	east := "east"
	old := &exitchoice.File{Paths: map[string][]schema.Addr{"west": {{Addr: d}}}}
	next := &exitchoice.File{
		Paths:   map[string][]schema.Addr{"east": {{Addr: a}}, "west": {{Addr: b}}},
		Default: &east,
	}
	fresh := exitchoice.Resolution{State: "path", Name: east, SIDs: []netip.Addr{a}}
	none := exitchoice.Resolution{State: "none"}
	off := exitchoice.Resolution{State: "off"}
	missing := exitchoice.Resolution{State: "held", Reason: "path no longer defined"}
	unreadable := exitchoice.Resolution{State: "held", Reason: "unreadable choice"}
	readErr := errors.New("cannot read choice")
	outcomes := []string{"not removed", "removed, durability unknown"}
	path := &exitchoice.Choice{Kind: "path", Name: "west"}
	cleared := &exitchoice.Choice{Kind: "clear"}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{d, a}}
	at := time.Unix(123, 456).UTC()

	check := func(name string, before, after *exitchoice.File, record exitRecord, want exitchoice.Resolution) {
		t.Run(name, func(t *testing.T) {
			oldCfg := prepareExitMatrixConfig(before)
			nextCfg := prepareExitMatrixConfig(after)
			c := previewTupleClient(t, oldCfg, record, 7)

			// Start at the expected final size so no platform has to resize the device.
			from := nextCfg.Link.SessionMTU()
			if len(want.SIDs) != 0 {
				from -= srv6.Overhead(len(want.SIDs))
			}
			got, _, err := c.previewReload(oldCfg, nextCfg, from, false, false, false)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.resolution, want) {
				t.Errorf("resolution = %+v, want %+v", got.resolution, want)
			}
			if got.table == nil || got.table.ExitChange() != 0 {
				t.Error("expected an unstamped table")
			}
		})
	}

	for _, tc := range []struct {
		name    string
		saved   *exitchoice.Choice
		readErr error
		want    exitchoice.Resolution
	}{
		{"absent", nil, nil, fresh},
		{"path", path, nil, exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{b}}},
		{"clear", cleared, nil, none},
		{"auto", &exitchoice.Choice{Kind: "auto"}, nil, exitchoice.Resolution{State: "auto"}},
		{"missing path", &exitchoice.Choice{Kind: "path", Name: "gone"}, nil, missing},
		{"list", list, nil, exitchoice.Resolution{State: "list", SIDs: []netip.Addr{d, a}}},
		{"read error", nil, readErr, unreadable},
		{"path with read error", path, readErr, unreadable},
	} {
		record := exitRecord{dir: "state", saved: tc.saved, readErr: tc.readErr}
		if tc.saved != nil || tc.readErr != nil {
			record.at = at
		}
		check("present/"+tc.name, old, next, record, tc.want)
		check("return/"+tc.name, nil, next, record, fresh)
		for _, outcome := range outcomes {
			record.outcome = outcome
			check("return/"+outcome+"/"+tc.name, nil, next, record, fresh)
		}
	}

	check("removal/clear", old, nil, exitRecord{dir: "state", saved: cleared, at: at}, off)
	unread := exitRecord{dir: "state", saved: list, at: at, readErr: readErr}
	check("removal/read error", old, nil, unread, off)
	for _, outcome := range outcomes {
		record := exitRecord{dir: "state", saved: path, at: at, outcome: outcome}
		check("return without default/"+outcome, nil, &exitchoice.File{Paths: next.Paths}, record, none)
		unread.outcome = outcome
		check("stay off/"+outcome, nil, nil, unread, off)
	}
}

func TestPreviewTupleMissingStartup(t *testing.T) {
	old := prepareExitMatrixConfig(nil)
	next := prepareExitMatrixConfig(nil)
	record := exitRecord{
		dir:     "state",
		saved:   &exitchoice.Choice{Kind: "clear"},
		at:      time.Unix(123, 456).UTC(),
		readErr: errors.New("cannot read choice"),
		outcome: "not removed",
	}
	c := previewTupleClient(t, old, record, 0)
	const want = "client: missing startup exit change"
	got, tun, err := c.previewReload(old, next, next.Link.SessionMTU(), false, false, false)
	if err == nil || err.Error() != want {
		t.Errorf("previewReload error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(got, exitSelection{}) || tun != (tunPlan{}) {
		t.Error("previewReload returned a selection or device change on failure")
	}

	selected, err := prepareExit(next, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	table, err := c.planReloadTable(old, next, selected, false)
	if err == nil || err.Error() != want {
		t.Errorf("planReloadTable error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(table, reloadTable{}) {
		t.Error("planReloadTable returned a table change on failure")
	}
}

func previewTupleClient(t *testing.T, old *config.Config, record exitRecord, stamp uint64) *Client {
	t.Helper()
	saved := record.saved
	if saved != nil {
		choice := *saved
		choice.SIDs = slices.Clone(saved.SIDs)
		record.saved = &choice
	}
	requested, err := prepareExit(old, record.saved, record.readErr, stamp)
	if err != nil {
		t.Fatal(err)
	}
	replaced := make(chan struct{})
	c := &Client{
		Mesh:       netstack.NewRoutesOnly(),
		record:     record,
		requested:  requested,
		replaced:   replaced,
		exitChange: 9,
	}
	requested.resolution.SIDs = slices.Clone(requested.resolution.SIDs)
	c.Mesh.SetSteering(requested.steering)
	c.SetReconciler(Reconciler{
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			t.Error("unexpected report lookup")
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("unexpected table offer")
			return nil, nil
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			t.Error("unexpected final table preparation")
			return nil, nil
		},
	})

	c.reloadMu.Lock()
	t.Cleanup(func() {
		defer c.reloadMu.Unlock()
		if c.record != record || !reflect.DeepEqual(c.record.saved, saved) {
			t.Errorf("record = %+v, saved = %+v, want %+v, saved = %+v", c.record, c.record.saved, record, saved)
		}
		if c.exitChange != 9 || c.requested.table != requested.table || c.requested.table.ExitChange() != stamp {
			t.Error("exit identity changed")
		}
		if !reflect.DeepEqual(c.requested, requested) || c.Mesh.Steering() != requested.steering {
			t.Error("requested selection or installed steering changed")
		}
		if c.replaced != replaced {
			t.Error("replacement signal changed")
		}
		select {
		case <-replaced:
			t.Error("replacement signal closed")
		default:
		}
	})
	return c
}
