// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/srv6"
)

func owedEqualSelection(t *testing.T, cfg *config.Config, name string, change uint64) exitSelection {
	t.Helper()
	s, err := prepareExit(cfg, &exitchoice.Choice{Kind: "path", Name: name}, nil, change)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExitOwedEqual(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		complete, disabled, down, wait bool
	}{
		{name: "unobserved", wait: true},
		{name: "completed", complete: true},
		{name: "disabled", disabled: true, wait: true},
		{name: "down", down: true, wait: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prior, current = 1, 2
			old := reloadTableFinalConfig("uplink", false)
			active := reloadTableFinalConfig("none", false)
			larger := reloadTableFinalConfig("none", false)
			larger.Link.MTU += 64
			low := old.Link.SessionMTU() - srv6.Overhead(2)
			high := larger.Link.SessionMTU() - srv6.Overhead(2)

			c := &Client{
				Mesh:    netstack.NewRoutesOnly(),
				running: map[control.Subsystem]bool{control.SubsystemReconciler: true},
			}
			c.SetReconciler(previewPendingReconciler(t, true))
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			c.record.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
			c.requested = owedEqualSelection(t, old, "west", prior)
			c.exitChange, c.tunBudget = prior, low
			c.Mesh.SetSteering(c.requested.steering)

			var signal chan struct{}
			check := func(want exitSelection, budget int, pending bool) {
				t.Helper()
				stamp := want.table.ExitChange()
				if !reflect.DeepEqual(c.requested, want) || c.exitChange != stamp {
					t.Fatalf("request %+v, issued %d, want %+v, issued %d", c.requested, c.exitChange, want, stamp)
				}
				if c.tunBudget != budget || c.steeringPending != pending {
					t.Fatalf("budget %d, pending %t, want %d, %t", c.tunBudget, c.steeringPending, budget, pending)
				}
				if c.replaced != signal {
					t.Fatal("unexpected replacement signal")
				}
				select {
				case <-signal:
					t.Fatal("current request was replaced")
				default:
				}
				if !reflect.DeepEqual(c.Mesh.Steering(), want.steering) ||
					!reflect.DeepEqual(c.record, exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "west"}}) {
					t.Fatal("steering or saved choice changed")
				}
			}

			before := owedEqualSelection(t, reloadTableFinalConfig("uplink", false), "west", prior)
			want := owedEqualSelection(t, reloadTableFinalConfig("none", false), "west", current)
			fresh := owedEqualSelection(t, reloadTableFinalConfig("none", false), "west", 0)
			if want.resolution.State != "path" || !reflect.DeepEqual(c.requested.steering, want.steering) || high <= low {
				t.Fatal("expected unchanged active path and room for link growth")
			}
			selected, tun, err := c.previewReload(old, active, c.tunBudget, true, c.steeringPending, c.tableApart)
			if err != nil {
				t.Fatal(err)
			}
			check(before, low, false)
			steady := tunPlan{tables: true, segments: fresh.local, steering: want.entries.WithRefusal(), refuse: true, from: low, to: low, final: low}
			if !reflect.DeepEqual(selected, fresh) || !reflect.DeepEqual(tun, steady) {
				t.Fatalf("fallback change selected %+v with %+v, want %+v with %+v", selected, tun, fresh, steady)
			}
			table, err := c.planReloadTable(old, active, selected, c.tableApart)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(table, reloadTable{selected: want, first: want.table}) {
				t.Fatalf("fallback change got %+v, want immediate handoff of %+v", table, want)
			}
			c.commitReloadExit(&reloadRun{
				oldView: &servingState{cfg: old}, cfg: active, tun: tun, table: table,
			})
			check(want, low, true)
			// The unchanged path is settled once a report has, and the request behind it asks for the same.
			c.settled = tc.complete

			signal = make(chan struct{})
			c.replaced = signal
			if tc.complete {
				// Publication can finish at the original size before the link grows.
				c.steeringPending = false
			}
			if tc.disabled {
				c.runningMu.Lock()
				c.setRunning(control.SubsystemReconciler, false)
				c.runningMu.Unlock()
			}
			if tc.down {
				c.downSince.Store(new(time.Unix(1, 0)))
			}

			pending := !tc.complete
			owed := owesSteering(active, larger, true, false, c.steeringPending)
			if owed != pending {
				t.Fatalf("equal reload owes steering = %t, want %t", owed, pending)
			}
			growth := tunPlan{steering: want.steering, from: low, to: high, final: high}
			if tc.wait {
				growth.to = low
			}
			selected, tun, err = c.previewFile(active, larger)
			check(want, low, pending)
			if c.Mesh.CheckMTU() != nil {
				const refusal = "netstack: this platform sets the tun mtu only when the mesh opens it, restart to apply"
				wantErr := fmt.Sprintf("config: tun mtu %d to %d: %s", low, high, refusal)
				if err == nil || err.Error() != wantErr || !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
					t.Fatalf("growth returned %+v, %+v, %v, want empty values and %q", selected, tun, err, wantErr)
				}
				// The pure sizing and commit checks do not require platform support.
				selected = owedEqualSelection(t, larger, "west", 0)
				tun, err = planTUN(active, larger, selected, c.Mesh.Steering(), low, owed, func() error { return nil })
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(selected, fresh) || !reflect.DeepEqual(tun, growth) {
				t.Fatalf("growth selected %+v with %+v, want %+v with %+v", selected, tun, fresh, growth)
			}
			table, err = c.planReloadTable(active, larger, selected, c.tableApart)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(table, reloadTable{selected: want}) {
				t.Fatalf("equal reload got %+v, want unchanged request %+v", table, want)
			}
			check(want, low, pending)
			c.commitReloadExit(&reloadRun{
				oldView: &servingState{cfg: active}, cfg: larger, tun: tun, table: table,
			})
			check(want, growth.to, pending)
		})
	}
}

func TestExitOwedEqualHeld(t *testing.T) {
	c := &Client{Mesh: netstack.NewRoutesOnly()}
	// Without a reconciler that takes tables the hold is direct.
	c.SetReconciler(previewPendingReconciler(t, false))
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	const current = 2
	old := reloadTableFinalConfig("uplink", false)
	next := reloadTableFinalConfig("uplink", false)
	// Dropping the path frees exactly the space lost to the smaller link.
	old.Link.MTU += uint16(srv6.Overhead(2))
	from := old.Link.SessionMTU() - srv6.Overhead(2)
	wantOld := reloadTableFinalConfig("uplink", false)
	wantOld.Link.MTU = old.Link.MTU
	installed := owedEqualSelection(t, wantOld, "west", 1)
	want := owedEqualSelection(t, reloadTableFinalConfig("uplink", false), "missing", 0)
	if from != next.Link.SessionMTU() || installed.steering.Default() == nil ||
		want.resolution.State != "held" || !want.steering.RefusesDefault() {
		t.Fatal("expected a held choice replacing a path at the same device MTU")
	}
	c.Mesh.SetSteering(owedEqualSelection(t, old, "west", 1).steering)
	c.record.saved = &exitchoice.Choice{Kind: "path", Name: "missing"}
	c.requested = owedEqualSelection(t, old, "missing", current)
	c.exitChange, c.tunBudget, c.steeringPending = current, from, true
	prior := owedEqualSelection(t, wantOld, "missing", current)
	selected, tun, err := c.previewFile(old, next)
	if err != nil {
		t.Fatal(err)
	}
	direct := tunPlan{
		tables: true, segments: want.local, steering: want.steering,
		from: from, to: from, final: from,
	}
	if !reflect.DeepEqual(selected, want) || !reflect.DeepEqual(tun, direct) {
		t.Fatalf("direct held choice selected %+v with %+v, want %+v with %+v", selected, tun, want, direct)
	}
	if !reflect.DeepEqual(c.record, exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "missing"}}) ||
		!reflect.DeepEqual(c.requested, prior) || c.exitChange != current || c.replaced != nil ||
		!c.steeringPending || c.tunBudget != from || !reflect.DeepEqual(c.Mesh.Steering(), installed.steering) {
		t.Fatal("held preview changed the request, budget or steering")
	}
}
