// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"runtime"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitBaseRunning(t *testing.T) {
	source := prepareExitMatrixAddr(9)
	before := []netip.Addr{prepareExitMatrixAddr(5), prepareExitMatrixAddr(3)}
	after := []netip.Addr{prepareExitMatrixAddr(2)}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		after = append(after, prepareExitMatrixAddr(3))
	}
	file := func(path []netip.Addr) *config.Config {
		sids := make([]schema.Addr, len(path))
		for i, addr := range path {
			sids[i] = schema.Addr{Addr: addr}
		}
		return prepareExitMatrixConfig(&exitchoice.File{
			Default: new("auto"),
			Paths:   map[string][]schema.Addr{"west": sids},
		})
	}

	for _, tc := range []struct {
		name                          string
		down, disabled, unbound, wait bool
	}{
		{name: "running", wait: true},
		// A stopped reconciler withdraws in its own time, and says when it has.
		{name: "down", down: true, wait: true},
		{name: "disabled", disabled: true, wait: true},
		{name: "missing callback", unbound: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := file(before), file(after)
			saved := exitchoice.Choice{Kind: "path", Name: "west"}
			record := exitRecord{saved: new(saved), at: time.Unix(1, 0)}
			requested, err := prepareExit(old, record.saved, nil, 7)
			if err != nil {
				t.Fatal(err)
			}
			link := int(old.Link.MTU)
			from, final := link-srv6.Overhead(2), link-srv6.Overhead(len(after))
			running := startedSubsystems()
			running[control.SubsystemReconciler] = !tc.disabled
			replaced := make(chan struct{})
			c := &Client{
				Mesh: netstack.NewRoutesOnly(), running: running,
				requested: requested, record: record, replaced: replaced,
				exitChange: 9, tunBudget: from,
			}
			defer c.Mesh.Close()
			c.Mesh.SetSteering(requested.steering)
			view := &servingState{cfg: old}
			c.serving.Store(view)
			var reports, offers int
			r := Reconciler{
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					reports++
					return kernel.ExitReport{}, 0, nil, nil
				},
			}
			if !tc.unbound {
				r.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					offers++
					return nil, nil
				}
			}
			c.SetReconciler(r)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			if tc.down {
				c.downSince.Store(new(time.Unix(2, 0)))
			}

			selected, tun, err := c.previewFile(old, next)
			if err != nil {
				t.Fatal(err)
			}
			want := exitchoice.Resolution{State: "path", Name: "west", SIDs: after}
			table := next.WrittenTable().WithExit(&kernel.ExitMode{Fallback: kernel.FallbackNone}, source, after, false, 0)
			if !reflect.DeepEqual(selected.resolution, want) || !reflect.DeepEqual(selected.table, &table) {
				t.Errorf("selected %+v with table %+v, want %+v with %+v", selected.resolution, selected.table, want, table)
			}
			devicePlanBudgetDefault(t, "selected", selected.steering, source, after)
			to := final
			if tc.wait {
				to = from
				devicePlanBudgetDefault(t, "first", tun.steering, netip.Addr{}, nil)
			} else {
				devicePlanBudgetDefault(t, "first", tun.steering, source, after)
			}
			if tun.refuse != tc.wait || !tun.tables || tun.segments != nil {
				t.Errorf("refuses %t, tables = %t with segments %v, want %t and tables without segments", tun.refuse, tun.tables, tun.segments, tc.wait)
			}
			if tun.from != from || tun.to != to || tun.final != final {
				t.Errorf("MTU = %d to %d then %d, want %d to %d then %d", tun.from, tun.to, tun.final, from, to, final)
			}

			if reports != 0 || offers != 0 {
				t.Errorf("preview read %d reports and offered %d tables", reports, offers)
			}
			if !reflect.DeepEqual(c.requested, requested) || c.requested.table.ExitChange() != 7 || c.exitChange != 9 {
				t.Error("preview changed the accepted selection or counter")
			}
			if c.replaced != replaced {
				t.Error("preview changed the replacement signal")
			}
			select {
			case <-replaced:
				t.Error("preview closed the replacement signal")
			default:
			}
			devicePlanBudgetDefault(t, "installed", c.Mesh.Steering(), source, before)
			if c.record != record || !reflect.DeepEqual(*record.saved, saved) || c.tunBudget != from || c.steeringPending {
				t.Error("preview changed the record, budget or publication state")
			}
			if c.serving.Load() != view || view.cfg != old ||
				!reflect.DeepEqual(old, file(before)) || !reflect.DeepEqual(next, file(after)) {
				t.Error("preview changed the served configuration or an input file")
			}
		})
	}
}

func TestExitBaseRunningWithoutTable(t *testing.T) {
	old, next := prepareExitMatrixConfig(nil), prepareExitMatrixConfig(nil)
	old.Cap.Table, next.Cap.Table = nil, nil
	next.Cap.Segment = &srv6.Segments{
		Local: []srv6.Segment{{SID: schema.Addr{Addr: prepareExitMatrixAddr(6)}, Behavior: srv6.BehaviorEnd}},
	}
	requested, err := prepareExit(old, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	link := int(old.Link.MTU)
	c := &Client{Mesh: netstack.NewRoutesOnly(), running: startedSubsystems(), requested: requested, tunBudget: link}
	defer c.Mesh.Close()
	c.Mesh.SetSteering(requested.steering)
	c.serving.Store(&servingState{cfg: old})
	var offers int
	c.SetReconciler(Reconciler{Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
		offers++
		return nil, nil
	}})
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	selected, tun, err := c.previewFile(old, next)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(selected.resolution, exitchoice.Resolution{State: "off"}) || selected.table != nil {
		t.Errorf("selected %+v with table %+v, want off without a table", selected.resolution, selected.table)
	}
	if !tun.tables || selected.local == nil || tun.segments != selected.local {
		t.Error("first step omitted the new local segment")
	}
	if tun.steering != selected.steering || tun.steering.Default() != nil || tun.steering.RefusesDefault() {
		t.Error("first step must use the selected steering without a default or refusal")
	}
	if tun.from != link || tun.to != link || tun.final != link {
		t.Errorf("MTU = %d to %d then %d, want %d throughout", tun.from, tun.to, tun.final, link)
	}
	if offers != 0 || c.exitChange != 0 || c.tunBudget != link || c.steeringPending {
		t.Error("preview offered a table or changed exit or device state")
	}
}
