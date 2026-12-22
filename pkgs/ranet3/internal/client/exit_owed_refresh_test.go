// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/srv6"
)

func owedRefreshSelection(t *testing.T, cfg *config.Config, record exitRecord, change uint64) exitSelection {
	t.Helper()
	s, err := prepareExit(cfg, record.saved, record.readErr, change)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func owedRefreshReverse(t *testing.T, cfg *config.Config, change uint64) exitSelection {
	t.Helper()
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(3), prepareExitMatrixAddr(5)}}
	return owedRefreshSelection(t, cfg, exitRecord{saved: list}, change)
}

func owedRefreshPreview(t *testing.T, c *Client, old, next *config.Config, wait bool, want tunPlan) (exitSelection, tunPlan) {
	t.Helper()
	fresh := owedRefreshSelection(t, next, c.record, 0)
	selected, tun, err := c.previewReload(old, next, c.tunBudget, old.Cap.Table != nil, c.steeringPending, c.tableApart)
	if check := c.Mesh.CheckMTU(); check != nil && want.from != want.final {
		refusal := fmt.Sprintf("config: tun mtu %d to %d: %v", want.from, want.final, check)
		if err == nil || err.Error() != refusal ||
			!reflect.DeepEqual(selected, exitSelection{}) || !reflect.DeepEqual(tun, tunPlan{}) {
			t.Fatalf("preview = %+v, %+v, %v, want empty values and %q", selected, tun, err, refusal)
		}
		selected = owedRefreshSelection(t, next, c.record, 0)
		tun, err = planTUN(old, next, selected, c.Mesh.Steering(), want.from, wait, func() error { return nil })
	}
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(selected, fresh) || !reflect.DeepEqual(tun, want) {
		t.Fatalf("preview = %+v, %+v, want %+v, %+v", selected, tun, fresh, want)
	}
	return selected, tun
}

func TestExitOwedRefresh(t *testing.T) {
	const accepted, issued = 4, 7
	for _, tc := range []struct {
		name                   string
		pending, held, noTable bool
		lastApplied            uint64
	}{
		{name: "pending alias", pending: true, lastApplied: issued},
		{name: "completed alias", lastApplied: accepted},
		{name: "held reason", pending: true, held: true, lastApplied: accepted},
		{name: "no table", pending: true, noTable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := previewPendingConfig("east"), previewPendingConfig("west")
			stamp, counter := uint64(accepted), uint64(issued)
			var previous, record exitRecord
			switch {
			case tc.held:
				next = previewPendingConfig("east")
				previous.readErr = errors.New("unreadable")
				record.saved = &exitchoice.Choice{Kind: "path", Name: "missing"}
			case tc.noTable:
				old, next = previewPendingConfig(""), previewPendingConfig("")
				stamp, counter = 0, 0
			}
			if !tc.held {
				next.Link.MTU += 64
			}

			r := previewPendingReconciler(t, !tc.noTable)
			var reads int
			r.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
				reads++
				return kernel.ExitReport{}, tc.lastApplied, nil, nil
			}
			c := &Client{Mesh: netstack.NewRoutesOnly()}
			c.SetReconciler(r)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			view := &servingState{cfg: old}
			c.serving.Store(view)
			c.requested = owedRefreshSelection(t, old, previous, stamp)
			c.exitChange, c.steeringPending, c.record = counter, tc.pending, record
			if record.saved != nil {
				c.record.saved = new(*record.saved)
			}
			prior := owedRefreshSelection(t, old, previous, stamp)
			want := owedRefreshSelection(t, next, record, stamp)
			switch {
			case tc.held:
				if prior.resolution.State != "held" || prior.resolution.Reason != "unreadable choice" ||
					want.resolution.State != "held" || want.resolution.Reason != "path no longer defined" {
					t.Fatalf("held choices = %+v and %+v", prior.resolution, want.resolution)
				}
			case tc.noTable:
				if prior.table != nil || want.table != nil || want.resolution.State != "off" {
					t.Fatalf("unexpected selection without a table: %+v", want)
				}
			default:
				if prior.resolution.Name != "east" || want.resolution.Name != "west" {
					t.Fatalf("aliases = %+v and %+v", prior.resolution, want.resolution)
				}
			}
			if !tc.noTable && !sameSteeringDefault(prior.steering, want.steering) {
				t.Fatal("refresh changed the requested default")
			}

			current := prior
			if tc.pending && !tc.held {
				current = owedRefreshReverse(t, previewPendingConfig("east"), 1)
			}
			c.Mesh.SetSteering(current.steering)
			from, err := steeredMTU(old.Link.SessionMTU(), current.steering)
			if err != nil {
				t.Fatal(err)
			}
			c.tunBudget = from
			before := c.readExit()
			applied := stamp != 0 && tc.lastApplied == stamp
			if before.change != stamp || before.applied != applied || (before.replaced == nil) != tc.noTable {
				t.Fatalf("initial change = %d, applied = %t, signal missing = %t", before.change, before.applied, before.replaced == nil)
			}
			samples := reads

			wait := tc.pending && !tc.noTable
			if owesSteering(old, next, want.table != nil, false, c.steeringPending) != wait {
				t.Fatalf("want pending = %t without a handoff", wait)
			}
			final := next.Link.SessionMTU()
			if !tc.held && !tc.noTable {
				final -= srv6.Overhead(2)
			}
			wantTUN := tunPlan{from: from, to: final, final: final, steering: want.steering}
			if wait {
				wantTUN.to, wantTUN.steering = from, current.steering
			}
			if tc.noTable {
				wantTUN.tables, wantTUN.segments = true, want.local
			}

			selected, tun := owedRefreshPreview(t, c, old, next, wait, wantTUN)
			table, err := c.planReloadTable(old, next, selected, c.tableApart)
			if err != nil {
				t.Fatal(err)
			}
			if table.first != nil || table.final != nil || !reflect.DeepEqual(table.selected, want) {
				t.Fatalf("unexpected handoff or selection = %+v, want %+v", table.selected, want)
			}
			if !reflect.DeepEqual(c.requested, prior) || c.exitChange != counter ||
				c.tunBudget != from || c.steeringPending != tc.pending {
				t.Fatal("planning changed the accepted request, counter, budget or obligation")
			}

			run := &reloadRun{oldView: view, cfg: next, tun: tun, table: table}
			c.commitReloadExit(run)
			got := c.requested
			if !reflect.DeepEqual(got, want) || got.table != table.selected.table || got.entries != table.selected.entries ||
				got.local != table.selected.local || got.steering != table.selected.steering {
				t.Fatalf("committed selection = %+v, want the approved selection %+v", got, table.selected)
			}
			if c.tunBudget != wantTUN.to || c.steeringPending != wait || c.exitChange != counter {
				t.Fatalf("budget, pending, issued = %d, %t, %d, want %d, %t, %d",
					c.tunBudget, c.steeringPending, c.exitChange, wantTUN.to, wait, counter)
			}
			if c.replaced != before.replaced || reads != samples {
				t.Fatal("refresh replaced the signal or sampled reports")
			}
			select {
			case <-before.replaced:
				t.Fatal("refresh closed the replacement signal")
			default:
			}
			if c.serving.Load() != view || !reflect.DeepEqual(c.record, record) ||
				!reflect.DeepEqual(c.Mesh.Steering(), current.steering) {
				t.Fatal("refresh changed the served view, saved choice or installed steering")
			}
			after := c.readExit()
			if after.change != stamp || after.applied != applied || after.replaced != before.replaced {
				t.Fatalf("change, applied = %d, %t, want %d, %t with the same signal", after.change, after.applied, stamp, applied)
			}
		})
	}
}

func TestExitOwedRefreshEntries(t *testing.T) {
	const accepted, issued = 4, 7
	for _, pending := range []bool{false, true} {
		t.Run(fmt.Sprintf("pending %t", pending), func(t *testing.T) {
			old, next := previewEntriesConfig(), previewEntriesConfig()
			previewEntriesReplace(next)
			record := exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "east"}}
			c := &Client{Mesh: netstack.NewRoutesOnly(), record: record}
			c.SetReconciler(previewPendingReconciler(t, true))
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			view := &servingState{cfg: old}
			c.serving.Store(view)
			c.requested = owedRefreshSelection(t, old, record, accepted)
			c.exitChange, c.steeringPending = issued, pending
			c.Mesh.SetSteering(c.requested.steering)
			from, err := steeredMTU(old.Link.SessionMTU(), c.requested.steering)
			if err != nil {
				t.Fatal(err)
			}
			c.tunBudget = from
			signal := make(chan struct{})
			c.replaced = signal

			selected, tun, err := c.previewReload(old, next, from, true, pending, false)
			if err != nil {
				t.Fatal(err)
			}
			table, err := c.planReloadTable(old, next, selected, false)
			if err != nil {
				t.Fatal(err)
			}
			if table.first != nil || table.final != nil {
				t.Fatal("explicit entries alone handed the reconciler a table")
			}
			c.commitReloadExit(&reloadRun{oldView: view, cfg: next, tun: tun, table: table})

			got, want := c.requested, owedRefreshSelection(t, next, record, accepted)
			if !reflect.DeepEqual(got.resolution, want.resolution) || !reflect.DeepEqual(got.table, want.table) ||
				!reflect.DeepEqual(got.steering.Default(), want.steering.Default()) {
				t.Fatalf("committed selection = %+v, want %+v", got, want)
			}
			previewEntriesLookups(t, "committed entries", c.requested.entries, true)
			previewEntriesLookups(t, "committed steering", c.requested.steering, true)
			previewEntriesLookups(t, "planned steering", tun.steering, true)
			if c.replaced != signal || c.exitChange != issued || c.steeringPending != pending || c.tunBudget != from || !tun.tables {
				t.Fatalf("issued, pending, budget, tables = %d, %t, %d, %t, want %d, %t, %d, true with the same signal",
					c.exitChange, c.steeringPending, c.tunBudget, tun.tables, issued, pending, from)
			}
			select {
			case <-signal:
				t.Fatal("refresh closed the replacement signal")
			default:
			}
		})
	}
}

func TestExitOwedRefreshPath(t *testing.T) {
	const accepted, issued = 4, 7
	old, next := previewPendingConfig("east"), previewPendingConfig("east")
	c := &Client{Mesh: netstack.NewRoutesOnly()}
	c.SetReconciler(previewPendingReconciler(t, true))
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	c.requested = owedRefreshReverse(t, old, accepted)
	c.exitChange = issued
	selected := owedRefreshSelection(t, next, exitRecord{}, 0)
	want := owedRefreshSelection(t, next, exitRecord{}, issued+1)
	if !sameExitPolicy(c.requested, selected) || sameExitPath(c.requested.steering, selected.steering) {
		t.Fatal("expected different paths under the same policy")
	}
	table, err := c.planReloadTable(old, next, selected, false)
	if err != nil {
		t.Fatal(err)
	}
	if table.first == nil || c.exitChange != issued+1 || !reflect.DeepEqual(table.selected, want) {
		t.Fatalf("path change needs a handoff with change %d, got %+v and counter %d", issued+1, table.selected, c.exitChange)
	}
}
