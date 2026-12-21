// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitBaseBudget(t *testing.T) {
	source := prepareExitMatrixAddr(9)
	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	file := func() *config.Config {
		return prepareExitMatrixConfig(&exitchoice.File{
			Default: new("auto"),
			Paths:   map[string][]schema.Addr{"west": {{Addr: a}}},
		})
	}
	// The device still has the budget for three SIDs after an earlier change.
	low := srv6.MinimumIPv6MTU
	final := low + srv6.Overhead(3) - srv6.Overhead(1)
	for _, tc := range []struct {
		name     string
		from     int
		disabled bool
		to       int
	}{
		{"zero", 0, false, 0},
		{"negative", -1, false, 0},
		{"direct", low, true, final},
		{"deferred", low, false, low},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := file(), file()
			saved := exitchoice.Choice{Kind: "path", Name: "west"}
			record := exitRecord{saved: new(saved)}
			requested, err := prepareExit(old, record.saved, nil, 7)
			if err != nil {
				t.Fatal(err)
			}
			current := []netip.Addr{b, a}
			installed, err := requested.entries.WithDefault(source, current)
			if err != nil {
				t.Fatal(err)
			}
			mesh := netstack.NewRoutesOnly()
			defer mesh.Close()
			mesh.SetSteering(installed)
			if got := mesh.MTU(); got != 0 {
				t.Fatalf("device reported %d, want 0", got)
			}

			running := startedSubsystems()
			running[control.SubsystemReconciler] = !tc.disabled
			replaced := make(chan struct{})
			view := &servingState{cfg: old}
			c := &Client{
				Mesh: mesh, running: running, record: record,
				requested: requested, replaced: replaced, exitChange: 11,
				tunBudget: tc.from, steeringPending: true,
			}
			c.serving.Store(view)
			var reports, reservations, offers, preparations int
			c.SetReconciler(Reconciler{
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					reports++
					var report kernel.ExitReport
					return report, 7, nil, nil
				},
				Reserve: func() (func(), <-chan struct{}, error) {
					reservations++
					return func() {}, nil, nil
				},
				Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					offers++
					return nil, nil
				},
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					preparations++
					return nil, nil
				},
			})

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			selected, tun, err := c.previewFile(old, next)
			if tc.from <= 0 && err != nil {
				// A missing candidate exposes any attempt to prepare it before rejecting the budget.
				if _, _, early := c.previewFile(old, nil); early == nil || early.Error() != err.Error() {
					t.Errorf("budget refusal depends on the candidate: %v, want %v", early, err)
				}
			}
			if reports+reservations+offers+preparations != 0 {
				t.Errorf("reports = %d, reservations = %d, offers = %d, preparations = %d",
					reports, reservations, offers, preparations)
			}
			if c.serving.Load() != view || view.cfg != old ||
				!reflect.DeepEqual(old, file()) || !reflect.DeepEqual(next, file()) {
				t.Error("preview changed the serving state or a file")
			}
			if c.record != record || !reflect.DeepEqual(*record.saved, saved) {
				t.Error("preview changed the saved choice")
			}
			if !reflect.DeepEqual(c.requested, requested) || requested.table.ExitChange() != 7 || c.exitChange != 11 {
				t.Error("preview changed the request or counter")
			}
			if c.replaced != replaced || c.pending != nil || c.tableApart {
				t.Error("preview changed the replacement signal or reload state")
			}
			select {
			case <-replaced:
				t.Error("preview signaled replacement")
			default:
			}
			if c.tunBudget != tc.from || !c.steeringPending || mesh.Steering() != installed {
				t.Error("preview changed the budget, publication state or installed steering")
			}

			move := fmt.Sprintf("config: tun mtu %d to %d: ", tc.from, final)
			if tc.from <= 0 {
				if err == nil || !strings.HasPrefix(err.Error(), "config: ") || strings.HasPrefix(err.Error(), move) {
					t.Errorf("budget %d gave %v, want a configuration error before MTU preflight", tc.from, err)
				}
				if !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
					t.Error("invalid budget returned a selection or device change")
				}
				return
			}
			if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && mesh.CheckMTU() != nil {
				if err == nil || !strings.HasPrefix(err.Error(), move) {
					t.Errorf("MTU preflight gave %v, want prefix %q", err, move)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tun.from != tc.from || tun.to != tc.to || tun.final != final {
				t.Errorf("sizes = %d, %d, %d, want %d, %d, %d", tun.from, tun.to, tun.final, tc.from, tc.to, final)
			}
			want := exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{a}}
			table := requested.table.WithExitChange(0)
			if !reflect.DeepEqual(selected.resolution, want) || !reflect.DeepEqual(selected.table, &table) {
				t.Errorf("unexpected selection %v with table %v", selected.resolution, selected.table)
			}
			devicePlanBudgetDefault(t, "selected", selected.steering, source, want.SIDs)
			first := want.SIDs
			if !tc.disabled {
				first = current
			}
			devicePlanBudgetDefault(t, "first", tun.steering, source, first)
			if tun.tables != tc.disabled || tun.segments != nil {
				t.Errorf("tables = %t, segments = %v, want %t and no segments", tun.tables, tun.segments, tc.disabled)
			}
		})
	}
}
