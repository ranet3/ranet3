// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitBaseApartReplay(t *testing.T) {
	const accepted, issued = 7, 9
	addr := prepareExitMatrixAddr
	source := addr(9)
	path := []netip.Addr{addr(2)}
	installed := []netip.Addr{addr(3)}
	link := srv6.MinimumIPv6MTU + srv6.Overhead(3)
	final := link - srv6.Overhead(1)
	from := final
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		installed = append(installed, addr(4))
		from = srv6.MinimumIPv6MTU
	}

	for _, tc := range []struct {
		name               string
		apart, bound, wait bool
	}{
		{"unchanged", false, true, false},
		{"replay", true, true, true},
		{"apart without callback", true, false, false},
		{"unchanged without callback", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := devicePlanBudgetConfig(link), devicePlanBudgetConfig(link)
			saved := &exitchoice.Choice{Kind: "list", SIDs: slices.Clone(path)}
			record := exitRecord{saved: saved, at: time.Unix(1, 0)}
			requested, err := prepareExit(old, saved, nil, accepted)
			if err != nil {
				t.Fatal(err)
			}
			current, err := requested.entries.WithDefault(source, slices.Clone(installed))
			if err != nil {
				t.Fatal(err)
			}
			mesh := netstack.NewRoutesOnly()
			defer mesh.Close()
			mesh.SetSegments(requested.local)
			mesh.SetSteering(current)
			replaced := make(chan struct{})
			c := &Client{
				Mesh: mesh, running: startedSubsystems(),
				requested: requested, record: record, replaced: replaced,
				exitChange: issued, tableApart: tc.apart, tunBudget: from,
			}
			view := &servingState{cfg: old}
			c.serving.Store(view)
			var status *control.ReloadStatus
			if tc.apart {
				status = &control.ReloadStatus{State: control.ReloadRefused}
				c.lateReload.Store(status)
			}
			var calls int
			r := Reconciler{
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					calls++
					var report kernel.ExitReport
					return report, 0, nil, nil
				},
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					calls++
					return nil, nil
				},
			}
			if tc.bound {
				r.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					calls++
					return nil, nil
				}
			}
			c.SetReconciler(r)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			selected, tun, err := c.previewFile(old, next)
			if err != nil {
				t.Fatal(err)
			}
			want := exitchoice.Resolution{State: "list", SIDs: path}
			table := old.WrittenTable().WithExit(&kernel.ExitMode{Fallback: kernel.FallbackNone}, source, path, false, 0)
			if !reflect.DeepEqual(selected.resolution, want) || !reflect.DeepEqual(selected.table, &table) || selected.local == nil {
				t.Errorf("preview selected %+v with table %+v", selected.resolution, selected.table)
			}
			devicePlanBudgetDefault(t, "selected", selected.steering, source, path)
			first, to, segments := path, final, selected.local
			if tc.wait {
				first, to, segments = installed, from, nil
			}
			devicePlanBudgetDefault(t, "first", tun.steering, source, first)
			if tun.from != from || tun.to != to || tun.final != final {
				t.Errorf("MTUs = %d, %d, %d, want %d, %d, %d", tun.from, tun.to, tun.final, from, to, final)
			}
			if tun.tables == tc.wait || tun.segments != segments {
				t.Errorf("tables = %t, segments = %p, want %t, %p", tun.tables, tun.segments, !tc.wait, segments)
			}

			if calls != 0 {
				t.Errorf("preview called the reconciler %d times", calls)
			}
			if c.tableApart != tc.apart || c.lateReload.Load() != status || c.pending != nil {
				t.Error("preview changed the reload state")
			}
			if c.tunBudget != from || c.steeringPending || c.Mesh != mesh || mesh.Steering() != current {
				t.Error("preview changed the device budget or steering")
			}
			devicePlanBudgetDefault(t, "installed", mesh.Steering(), source, installed)
			if c.record != record || !reflect.DeepEqual(saved, &exitchoice.Choice{Kind: "list", SIDs: path}) {
				t.Error("preview changed the saved record")
			}
			devicePlanBudgetDefault(t, "requested", c.requested.steering, source, path)
			if c.requested.table != requested.table || c.requested.steering != requested.steering ||
				c.requested.local != requested.local || c.requested.entries != requested.entries ||
				!reflect.DeepEqual(c.requested.resolution, want) ||
				!reflect.DeepEqual(c.requested.table, new(table.WithExitChange(accepted))) {
				t.Error("preview changed the accepted selection")
			}
			if c.exitChange != issued || c.replaced != replaced {
				t.Error("preview changed the counter or replacement channel")
			}
			select {
			case <-replaced:
				t.Error("preview signaled replacement")
			default:
			}
			file := devicePlanBudgetConfig(link)
			if c.serving.Load() != view || view.cfg != old || !reflect.DeepEqual(old, file) || !reflect.DeepEqual(next, file) {
				t.Error("preview changed the served state or a file")
			}
		})
	}
}
