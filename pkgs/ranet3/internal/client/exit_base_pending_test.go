// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"runtime"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitBasePendingPublication(t *testing.T) {
	const accepted, issued = 7, 9
	const link = 1500
	budget := link - srv6.Overhead(3)
	final := link - srv6.Overhead(1)
	source := prepareExitMatrixAddr(9)
	east := []netip.Addr{prepareExitMatrixAddr(2)}
	west := []netip.Addr{prepareExitMatrixAddr(4), prepareExitMatrixAddr(3)}
	file := func() *config.Config {
		cfg := devicePlanBudgetConfig(link)
		cfg.Cap.Exit.Default = new("west")
		cfg.Cap.Exit.Fallback = new("none")
		cfg.Cap.Exit.Paths = map[string][]schema.Addr{
			"east": {{Addr: east[0]}},
			"west": {{Addr: west[0]}, {Addr: west[1]}},
		}
		return cfg
	}

	for _, tc := range []struct {
		name    string
		older   bool
		pending bool
		to      int
		first   []netip.Addr
		tables  bool
	}{
		{"same/pending", false, true, budget, east, false},
		{"same/noPending", false, false, final, east, false},
		{"longer/pending", true, true, budget, west, false},
		{"longer/noPending", true, false, final, east, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mesh := netstack.NewRoutesOnly()
			defer mesh.Close()
			old, next := file(), file()
			choice := exitchoice.Choice{Kind: "path", Name: "east"}
			record := exitRecord{saved: new(choice), at: time.Unix(123, 0)}
			requested, err := prepareExit(old, record.saved, nil, accepted)
			if err != nil {
				t.Fatal(err)
			}
			table := requested.table.WithExitChange(0)
			installed := requested.steering
			if tc.older {
				previous, err := prepareExit(old, nil, nil, accepted-1)
				if err != nil {
					t.Fatal(err)
				}
				installed = previous.steering
			}
			mesh.SetSteering(installed)

			var calls int
			c := &Client{Mesh: mesh, running: startedSubsystems()}
			c.SetReconciler(Reconciler{
				Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					calls++
					return nil, nil
				},
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					calls++
					var report kernel.ExitReport
					return report, 0, nil, nil
				},
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					calls++
					return nil, nil
				},
			})
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			view := &servingState{cfg: old}
			c.serving.Store(view)
			signal := make(chan struct{})
			c.requested, c.record, c.replaced = requested, record, signal
			c.exitChange, c.tunBudget, c.steeringPending = issued, budget, tc.pending

			selected, tun, err := c.previewFile(old, next)
			if unsupported := c.Mesh.CheckMTU(); unsupported != nil && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
				want := fmt.Sprintf("config: tun mtu %d to %d: %s", budget, final, unsupported)
				if err == nil || err.Error() != want || !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
					t.Fatalf("unsupported size change returned %+v, %+v, %v, want zero plans and %q", selected, tun, err, want)
				}
				if c.tunBudget != budget || c.Mesh.Steering() != installed || c.exitChange != issued {
					t.Fatal("refusal changed budget, steering or counter")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := exitchoice.Resolution{State: "path", Name: "east", SIDs: east}
			if !reflect.DeepEqual(selected.resolution, want) || !reflect.DeepEqual(selected.table, &table) {
				t.Errorf("selection = %+v, table = %+v", selected.resolution, selected.table)
			}
			devicePlanBudgetDefault(t, "selected", selected.steering, source, east)
			devicePlanBudgetDefault(t, "first", tun.steering, source, tc.first)
			if tun.from != budget || tun.to != tc.to || tun.final != final {
				t.Errorf("MTUs = %d, %d, %d, want %d, %d, %d", tun.from, tun.to, tun.final, budget, tc.to, final)
			}
			if tun.tables != tc.tables || (tun.segments != nil) != tc.tables || tc.tables && tun.segments != selected.local {
				t.Errorf("tables = %t, segments = %p, want tables = %t", tun.tables, tun.segments, tc.tables)
			}

			if calls != 0 {
				t.Errorf("preview called the reconciler %d times", calls)
			}
			if c.pending != nil || c.exitChange != issued || c.replaced != signal {
				t.Error("preview changed the reload, counter or replacement signal")
			}
			select {
			case <-signal:
				t.Error("preview closed the replacement signal")
			default:
			}
			if c.record != record || !reflect.DeepEqual(*record.saved, choice) ||
				c.requested.table != requested.table || requested.table.ExitChange() != accepted ||
				c.requested.steering != requested.steering || !reflect.DeepEqual(c.requested.resolution, want) {
				t.Error("preview changed the record or accepted selection")
			}
			if c.serving.Load() != view || view.cfg != old || !reflect.DeepEqual(old, file()) || !reflect.DeepEqual(next, file()) {
				t.Error("preview changed the served or proposed file")
			}
			if c.tunBudget != budget || c.steeringPending != tc.pending || mesh.Steering() != installed {
				t.Error("preview changed the device budget, pending publication or installed steering")
			}
		})
	}
}
