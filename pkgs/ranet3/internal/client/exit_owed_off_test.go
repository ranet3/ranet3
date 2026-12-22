// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitOwedOffGrowth(t *testing.T) {
	for _, tc := range []struct {
		name          string
		move, apart   bool
		record        exitRecord
		pending, path bool
		noTable, auto bool
		owed          bool
	}{
		{name: "ordinary table move", move: true},
		{name: "forced replay", apart: true},
		{name: "stale saved choice", move: true, record: exitRecord{
			saved:   &exitchoice.Choice{Kind: "path", Name: "west"},
			at:      time.Unix(1, 0),
			outcome: "not removed",
		}},
		{name: "unreadable choice", move: true, record: exitRecord{
			readErr: errors.New("unreadable choice"),
			outcome: "not removed",
		}},
		{name: "removal outstanding", pending: true, owed: true},
		{name: "removal complete"},
		{name: "replacement during removal", move: true, pending: true, owed: true},
		{name: "replay with old path during removal", apart: true, pending: true, path: true, owed: true},
		{name: "no table with pending input", noTable: true, pending: true},
		{name: "running auto table move", auto: true, move: true, owed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := func(next bool) *config.Config {
				var cfg *config.Config
				switch {
				case tc.noTable:
					cfg = previewPendingConfig("")
				case tc.auto:
					cfg = previewPendingConfig("auto")
				default:
					cfg = prepareExitMatrixConfig(nil)
				}
				if cfg.Cap.Table != nil {
					cfg.Cap.Table.ID = 1000
					if next && tc.move {
						cfg.Cap.Table.ID = 2000
					}
				}
				if next {
					cfg.Link.MTU += 128
				}
				return cfg
			}
			prepare := func(cfg *config.Config, stamp uint64) exitSelection {
				t.Helper()
				s, err := prepareExit(cfg, nil, nil, stamp)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}

			old, next := file(false), file(true)
			wantOld, wantNext := file(false), file(true)
			accepted, issued := uint64(4), uint64(7)
			var signal chan struct{}
			if tc.noTable {
				accepted, issued = 0, 0
			} else {
				signal = make(chan struct{})
			}
			requested, prior := prepare(old, accepted), prepare(wantOld, accepted)
			fresh := prepare(wantNext, 0)
			state := "off"
			if tc.auto {
				state = "auto"
			}
			if prior.resolution.State != state || fresh.resolution.State != state {
				t.Fatalf("exit states = %q and %q, want %q", prior.resolution.State, fresh.resolution.State, state)
			}
			current, wantCurrent := requested.steering, prior.steering
			refuses := tc.pending && !tc.path && !tc.noTable
			if refuses {
				// A node without an exit waits for the refusal's end alone.
				current, wantCurrent = current.WithRefusal(), wantCurrent.WithRefusal()
			}
			if tc.path {
				current = prepare(previewPendingConfig("west"), 1).steering
				wantCurrent = previewPendingWant(t, previewPendingConfig("west")).steering
			}

			from, final := old.Link.SessionMTU(), next.Link.SessionMTU()
			if final <= from {
				t.Fatalf("link did not grow from %d to %d", from, final)
			}
			if tc.pending {
				from -= srv6.Overhead(3)
			}
			wantTUN := tunPlan{steering: fresh.steering, from: from, to: final, final: final}
			if tc.owed {
				wantTUN.steering = wantCurrent
			}
			if tc.owed && !refuses {
				wantTUN.to = from
			}
			hand := tc.move || tc.apart
			stamp, wantIssued := accepted, issued
			if hand {
				wantIssued++
				stamp = wantIssued
			}
			wantTable := reloadTable{selected: prepare(wantNext, stamp)}
			if hand {
				wantTable.first = wantTable.selected.table
			}

			c := &Client{Mesh: netstack.NewRoutesOnly()}
			c.SetReconciler(previewPendingReconciler(t, !tc.noTable))
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			view := &servingState{cfg: old}
			c.serving.Store(view)
			c.Mesh.SetSteering(current)
			c.requested, c.exitChange, c.replaced = requested, issued, signal
			c.tunBudget, c.steeringPending, c.tableApart = from, tc.pending, tc.apart
			c.record = tc.record
			if tc.record.saved != nil {
				c.record.saved = new(*tc.record.saved)
			}

			check := func(want exitSelection, counter uint64, budget int, pending, replaced bool) {
				t.Helper()
				if !reflect.DeepEqual(c.requested, want) || c.exitChange != counter {
					t.Fatalf("request = %+v, issued = %d, want %+v and %d", c.requested, c.exitChange, want, counter)
				}
				if c.tunBudget != budget || c.steeringPending != pending {
					t.Fatalf("budget = %d, pending = %t, want %d and %t", c.tunBudget, c.steeringPending, budget, pending)
				}
				if replaced && c.replaced != nil || !replaced && c.replaced != signal {
					t.Fatal("wrong replacement signal")
				}
				select {
				case _, open := <-signal:
					if open || !replaced {
						t.Fatal("unexpected replacement notification")
					}
				default:
					if replaced {
						t.Fatal("old replacement signal still open")
					}
				}
				if !reflect.DeepEqual(old, wantOld) || !reflect.DeepEqual(next, wantNext) ||
					c.serving.Load() != view || view.cfg != old {
					t.Fatal("configuration or serving view changed")
				}
				if !reflect.DeepEqual(requested, prior) || !reflect.DeepEqual(c.record, tc.record) ||
					c.tableApart != tc.apart || !reflect.DeepEqual(c.Mesh.Steering(), wantCurrent) {
					t.Fatal("prior selection, record, table divergence or installed steering changed")
				}
			}

			owed := owesSteering(old, next, fresh.table != nil, hand, tc.pending)
			if owed != tc.owed {
				t.Fatalf("owesSteering = %t, want %t", owed, tc.owed)
			}
			checkErr := c.Mesh.CheckMTU()
			selected, tun, err := c.previewReload(old, next, c.tunBudget, true, c.steeringPending, c.tableApart)
			check(prior, issued, from, tc.pending, false)
			if checkErr != nil {
				want := fmt.Sprintf("config: tun mtu %d to %d: %v", from, final, checkErr)
				if err == nil || err.Error() != want || !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
					t.Fatalf("refused preview = %+v, %+v, %v, want zero values and %q", selected, tun, err, want)
				}
				// Exercise bookkeeping separately with a successful MTU check.
				selected = prepare(next, 0)
				tun, err = planTUN(old, next, selected, current, from, owed, func() error { return nil })
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(selected, fresh) || !reflect.DeepEqual(tun, wantTUN) {
				t.Fatalf("preview = %+v, %+v, want %+v, %+v", selected, tun, fresh, wantTUN)
			}

			table, err := c.planReloadTable(old, next, selected, c.tableApart)
			if err != nil {
				t.Fatal(err)
			}
			check(prior, wantIssued, from, tc.pending, false)
			if !reflect.DeepEqual(table, wantTable) || !reflect.DeepEqual(selected, fresh) {
				t.Fatalf("table = %+v, selection = %+v, want %+v and %+v", table, selected, wantTable, fresh)
			}
			run := &reloadRun{oldView: view, cfg: next, tun: tun, table: table}
			c.commitReloadExit(run)
			check(wantTable.selected, wantIssued, wantTUN.to, tc.owed, hand)
			if run.oldView != view || run.cfg != next || !reflect.DeepEqual(run.table, wantTable) ||
				!reflect.DeepEqual(run.tun, wantTUN) || !reflect.DeepEqual(selected, fresh) {
				t.Fatal("approved reload or preview selection changed")
			}
		})
	}
}
