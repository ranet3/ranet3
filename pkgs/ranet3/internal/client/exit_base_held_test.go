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

func TestExitBaseHeldMissingPath(t *testing.T) {
	const accepted, issued = 7, 9
	budget := srv6.MinimumIPv6MTU
	link := budget + srv6.Overhead(3)
	addr := prepareExitMatrixAddr
	files := func(fallback string) (*config.Config, *config.Config) {
		old, next := devicePlanBudgetConfig(link), devicePlanBudgetConfig(link)
		old.Cap.Exit.Fallback = new("uplink")
		old.Cap.Exit.Paths = map[string][]schema.Addr{"west": {{Addr: addr(4)}}}
		next.Cap.Exit.Fallback = &fallback
		return old, next
	}

	for _, tc := range []struct {
		fallback string
		refuse   bool
	}{
		{"none", true},
		{"uplink", false},
	} {
		t.Run(tc.fallback, func(t *testing.T) {
			old, next := files(tc.fallback)
			saved := exitchoice.Choice{Kind: "path", Name: "west"}
			record := exitRecord{saved: new(saved), at: time.Unix(123, 0).UTC()}
			requested, err := prepareExit(old, record.saved, nil, accepted)
			if err != nil {
				t.Fatal(err)
			}
			source := addr(1)
			path := []netip.Addr{addr(2), addr(3)}
			installed, err := requested.entries.WithDefault(source, path)
			if err != nil {
				t.Fatal(err)
			}
			mode, err := next.ExitPolicy()
			if err != nil {
				t.Fatal(err)
			}
			wantTable := next.WrittenTable().WithExit(mode, netip.Addr{}, nil, true, 0)

			c := &Client{Mesh: netstack.NewRoutesOnly(), running: startedSubsystems()}
			defer c.Mesh.Close()
			c.Mesh.SetSegments(requested.local)
			c.Mesh.SetSteering(installed)
			var calls int
			c.SetReconciler(Reconciler{
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					calls++
					return kernel.ExitReport{}, 0, nil, nil
				},
				Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					calls++
					return nil, nil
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
			replaced := make(chan struct{})
			c.requested, c.record, c.replaced, c.exitChange = requested, record, replaced, issued
			c.tunBudget, c.steeringPending, c.settled = budget, true, true

			selected, tun, err := c.previewFile(old, next)
			if unsupported := c.Mesh.CheckMTU(); unsupported != nil && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
				want := fmt.Sprintf("config: tun mtu %d to %d: %s", budget, link, unsupported)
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
			want := exitchoice.Resolution{State: "held", Reason: "path no longer defined"}
			if !reflect.DeepEqual(selected.resolution, want) || !reflect.DeepEqual(selected.table, &wantTable) {
				t.Errorf("selection = %+v, table = %+v, want %+v and %+v", selected.resolution, selected.table, want, wantTable)
			}
			devicePlanBudgetDefault(t, "selected", selected.steering, netip.Addr{}, nil)
			if tun.from != budget || tun.to != budget || tun.final != link {
				t.Errorf("MTUs = %d, %d, %d, want %d, %d, %d", tun.from, tun.to, tun.final, budget, budget, link)
			}
			if tc.refuse {
				devicePlanBudgetDefault(t, "waiting", tun.steering, netip.Addr{}, nil)
				if !tun.tables || selected.local == nil || tun.segments != selected.local {
					t.Error("immediate refusal did not carry the selected local segments")
				}
			} else {
				devicePlanBudgetDefault(t, "waiting", tun.steering, source, path)
				if tun.tables || tun.segments != nil {
					t.Error("uplink replaced tables before publication")
				}
			}

			devicePlanBudgetDefault(t, "installed", c.Mesh.Steering(), source, path)
			devicePlanBudgetDefault(t, "requested", c.requested.steering, addr(9), []netip.Addr{addr(4)})
			wantOld, wantNext := files(tc.fallback)
			if c.serving.Load() != view || view.cfg != old || !reflect.DeepEqual(old, wantOld) || !reflect.DeepEqual(next, wantNext) {
				t.Error("preview changed the served state or a file")
			}
			if c.record != record || !reflect.DeepEqual(*record.saved, saved) {
				t.Errorf("preview changed the saved choice or record to %+v, %+v", c.record.saved, c.record)
			}
			if !reflect.DeepEqual(c.requested, requested) || c.requested.table.ExitChange() != accepted || c.exitChange != issued {
				t.Error("preview changed the accepted request or issued a change")
			}
			if c.tunBudget != budget || !c.steeringPending || c.tableApart || c.pending != nil || c.replaced != replaced {
				t.Error("preview changed the budget or reload markers")
			}
			select {
			case <-replaced:
				t.Error("preview signaled replacement")
			default:
			}
			if calls != 0 {
				t.Errorf("preview called the reconciler %d times", calls)
			}
		})
	}
}
