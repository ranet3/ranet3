// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewOwedHandoff(t *testing.T, c *Client, old, next *config.Config, want exitSelection, budget tunPlan) (exitSelection, tunPlan) {
	t.Helper()
	from := c.tunBudget
	selected, tun, err := c.previewReload(old, next, from, true, c.steeringPending, c.tableApart)
	if check := c.Mesh.CheckMTU(); check != nil {
		target := budget.to
		if target == from {
			target = budget.final
		}
		msg := fmt.Sprintf("config: tun mtu %d to %d: %v", from, target, check)
		if err == nil || err.Error() != msg || !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
			t.Fatalf("preview = %+v, %+v, %v, want empty results and %q", selected, tun, err, msg)
		}

		// A refused preview supplies no inputs to commit.
		selected, err = prepareExit(next, c.record.saved, c.record.readErr, 0)
		if err != nil {
			t.Fatal(err)
		}
		wait := owesSteering(old, next, selected.table != nil, true, c.steeringPending)
		tun, err = planTUN(old, next, selected, c.Mesh.Steering(), from, wait, func() error { return nil })
	}
	if err != nil || !reflect.DeepEqual(selected, want) || !reflect.DeepEqual(tun, budget) {
		t.Fatalf("preview = %+v, %+v, %v, want %+v, %+v", selected, tun, err, want, budget)
	}
	return selected, tun
}

func TestExitOwedHandoffRemoval(t *testing.T) {
	const accepted, issued = 7, 10
	files := func() [3]*config.Config {
		old := reloadTableFinalConfig("none", false)
		off := reloadTableFinalConfig("", true)
		moved := reloadTableFinalConfig("", true)
		old.Link.MTU += 16
		moved.Link.MTU += 16
		moved.Cap.Table.ID++
		return [3]*config.Config{old, off, moved}
	}
	record := func() exitRecord {
		return exitRecord{dir: "state", saved: &exitchoice.Choice{Kind: "path", Name: "west"}, at: time.Unix(1, 0)}
	}
	prepare := func(cfg *config.Config, rec exitRecord, change uint64) exitSelection {
		t.Helper()
		s, err := prepareExit(cfg, rec.saved, rec.readErr, change)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	var reserved bool
	var offers []kernel.Table
	r := previewPendingReconciler(t, true)
	r.Reserve = func() (func(), <-chan struct{}, error) {
		if reserved {
			t.Fatal("duplicate reservation")
		}
		reserved = true
		return func() { reserved = false }, nil, nil
	}
	r.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
		if reserved {
			t.Fatal("unexpected report read during reload")
		}
		return kernel.ExitReport{}, 0, nil, nil
	}
	r.Table = func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (<-chan error, error) {
		if !reserved {
			t.Fatal("offer without reservation")
		}
		offers = append(offers, table)
		answer := make(chan error, 1)
		answer <- nil
		return answer, nil
	}
	r.PrepareFinal = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
		if !reserved || offers != nil {
			t.Fatal("unexpected final preparation")
		}
		return func() (<-chan error, error) { return r.Table(table, overlay, announced) }, nil
	}
	confirm := func(answer <-chan error, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		select {
		case err, ok := <-answer:
			if !ok || err != nil {
				t.Fatalf("table answer = %v, received = %t", err, ok)
			}
		default:
			t.Fatal("missing table answer")
		}
	}

	cfg, wantCfg := files(), files()
	c := &Client{Mesh: netstack.NewRoutesOnly()}
	c.SetReconciler(r)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.record = record()
	c.requested = prepare(cfg[0], c.record, accepted)
	c.exitChange, c.settled = issued, true
	c.Mesh.SetSteering(c.requested.steering)
	c.tunBudget = cfg[0].Link.SessionMTU() - srv6.Overhead(2)

	wantRecord := record()
	prior := prepare(wantCfg[0], wantRecord, accepted)
	installed := prior.steering
	low := wantCfg[1].Link.SessionMTU() - srv6.Overhead(2)
	for i, next := range cfg[1:] {
		old := cfg[i]
		delayed := i == 0
		stamp := uint64(issued + i + 1)
		view := &servingState{cfg: old}
		c.serving.Store(view)
		observer := c.readExit()
		if observer.change != prior.table.ExitChange() || observer.replaced == nil {
			t.Fatalf("missing observer for change %d", prior.table.ExitChange())
		}

		offers = nil
		release, wait, err := c.reconcilerNow().Reserve()
		if err != nil || wait != nil || release == nil {
			t.Fatalf("reservation failed for change %d", stamp)
		}
		from, pending := c.tunBudget, c.steeringPending
		fresh := prepare(wantCfg[i+1], wantRecord, 0)
		want := prepare(wantCfg[i+1], wantRecord, stamp)
		wantTUN, err := planTUN(wantCfg[i], wantCfg[i+1], fresh, installed, from, true, func() error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		// The settled path carries on, behind the second file without a block too.
		wantTUN.carries = "path"
		if wantTUN.to != low || wantTUN.final != next.Link.SessionMTU() || low >= wantTUN.final || delayed && low >= from {
			t.Fatalf("change %d has no distinct waiting budget %d in %+v", stamp, low, wantTUN)
		}
		selected, tun := previewOwedHandoff(t, c, old, next, fresh, wantTUN)
		table, err := c.planReloadTable(old, next, selected, c.tableApart)
		if err != nil {
			t.Fatal(err)
		}
		first, _ := want.table.FirstForReload(*prior.table, delayed)
		if !reflect.DeepEqual(table.first, &first) || (table.final != nil) != delayed || !reflect.DeepEqual(table.selected, want) {
			t.Fatalf("change %d got %+v, want first %+v, selected %+v, delayed = %t", stamp, table, first, want, delayed)
		}
		wantOffers := []kernel.Table{*want.table}
		if delayed {
			if first.ExitChange() != 0 || reflect.DeepEqual(first, *want.table) {
				t.Fatalf("removal first = %+v, final = %+v", first, *want.table)
			}
			wantOffers = []kernel.Table{first, *want.table}
		}
		run := &reloadRun{oldView: view, cfg: next, tun: tun, table: table}
		c.refuseAhead(run)
		confirm(c.reconcilerNow().Table(*run.table.first, next.Overlay, next.Routes().Announced()))
		run.retabled, run.judged = true, true
		if delayed {
			offer := run.table.final
			run.table.final = nil
			confirm(offer())
		}
		if !reflect.DeepEqual(offers, wantOffers) {
			t.Fatalf("change %d offers = %+v, want %+v", stamp, offers, wantOffers)
		}
		if !reflect.DeepEqual(c.requested, prior) || c.exitChange != stamp || c.tunBudget != from ||
			c.steeringPending != pending || c.replaced != observer.replaced || !reflect.DeepEqual(c.record, wantRecord) {
			t.Fatalf("unexpected state before accepting change %d", stamp)
		}
		select {
		case <-observer.replaced:
			t.Fatalf("change %d replaced its predecessor before commit", stamp)
		default:
		}

		c.commitReloadExit(run)

		select {
		case _, open := <-observer.replaced:
			if open {
				t.Fatal("replacement signal received a value")
			}
		default:
			t.Fatalf("change %d left its predecessor open", stamp)
		}
		if c.replaced != nil || c.exitChange != stamp || !c.steeringPending || c.tunBudget != low {
			t.Fatalf("change %d has replaced = %v, issued = %d, pending = %t, budget = %d, want nil, %d, true, %d",
				stamp, c.replaced, c.exitChange, c.steeringPending, c.tunBudget, stamp, low)
		}
		if !reflect.DeepEqual(c.requested, want) || c.requested.table.ExitChange() != stamp {
			t.Fatalf("change %d requested %+v, want %+v", stamp, c.requested, want)
		}
		if !reserved || c.serving.Load() != view || !reflect.DeepEqual(c.record, wantRecord) || !reflect.DeepEqual(c.Mesh.Steering(), installed) {
			t.Fatalf("change %d altered caller state, reserved = %t, record = %+v, want %+v", stamp, reserved, c.record, wantRecord)
		}
		wantTable := reloadTable{selected: want, first: &first}
		if !reflect.DeepEqual(offers, wantOffers) || !reflect.DeepEqual(run.table, wantTable) || !reflect.DeepEqual(run.tun, wantTUN) {
			t.Fatalf("change %d altered the handoff or the waiting settings", stamp)
		}
		release()
		if delayed {
			// The record ends before the pending removal finishes publication.
			outcome, err := c.record.afterFile(old, next, func(string) (bool, error) { return true, nil })
			if err != nil || outcome != "ended" {
				t.Fatalf("ending saved choice = %q, %v", outcome, err)
			}
			wantRecord = exitRecord{dir: wantRecord.dir}
		}
		prior = want
	}
}
