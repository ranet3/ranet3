// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewHeldClient(t *testing.T, record exitRecord, fallback *string, change uint64) (*Client, *config.Config, *config.Config) {
	t.Helper()
	addr := prepareExitMatrixAddr
	makeConfig := func() *config.Config {
		name := "east"
		cfg := prepareExitMatrixConfig(&exitchoice.File{
			Paths:    map[string][]schema.Addr{"east": {{Addr: addr(2)}}},
			Default:  &name,
			Fallback: fallback,
		})
		cfg.Cap.Segment = &srv6.Segments{
			Local: []srv6.Segment{{SID: schema.Addr{Addr: addr(8)}, Behavior: srv6.BehaviorEnd}},
			Steer: []srv6.Steer{{
				To:     schema.Prefix{Prefix: netip.PrefixFrom(addr(12), 128)},
				Source: schema.Addr{Addr: addr(9)},
				Via:    []schema.Addr{{Addr: addr(5)}},
			}},
		}
		return cfg
	}
	old, next := makeConfig(), makeConfig()
	if record.saved != nil && record.saved.Kind == "path" {
		old.Cap.Exit.Paths["west"] = []schema.Addr{{Addr: addr(3)}}
	}
	requested, err := prepareExit(old, record.saved, record.readErr, change)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{
		Mesh:       netstack.NewRoutesOnly(),
		requested:  requested,
		exitChange: 9,
		record:     record,
		replaced:   make(chan struct{}),
	}
	c.SetReconciler(Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Fatal("unexpected table offer")
			return nil, nil
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			t.Fatal("unexpected final table preparation")
			return nil, nil
		},
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			t.Fatal("unexpected application check")
			return kernel.ExitReport{}, 0, nil, nil
		},
	})
	return c, old, next
}

func previewHeldSteering(t *testing.T, name string, got *srv6.SteerTable, refuse bool, want *srv6.Policy) {
	t.Helper()
	addr := prepareExitMatrixAddr
	if got == nil {
		t.Fatalf("%s has no steering", name)
	}
	if got.RefusesDefault() != refuse {
		t.Errorf("%s refusal = %t, want %t", name, got.RefusesDefault(), refuse)
	}
	p := got.Default()
	if want == nil {
		if p != nil {
			t.Errorf("%s has unexpected default %v", name, p)
		}
	} else if p == nil || p.Source != want.Source || !slices.Equal(p.Path, want.Path) {
		t.Errorf("%s default = %v, want %v via %v", name, p, want.Source, want.Path)
	}
	entry := got.Lookup(addr(10), addr(12))
	if entry == nil || entry.Source != addr(9) || !slices.Equal(entry.Path, []netip.Addr{addr(5)}) {
		t.Errorf("%s changed the explicit entry to %v", name, entry)
	}
}

func TestPreviewHeldFirstPublication(t *testing.T) {
	addr := prepareExitMatrixAddr
	named := exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "west"}}
	unreadable := exitRecord{readErr: errors.New("cannot read choice")}
	clear := exitRecord{saved: &exitchoice.Choice{Kind: "clear"}}
	missing := exitchoice.Resolution{State: "held", Reason: "path no longer defined"}
	failed := exitchoice.Resolution{State: "held", Reason: "unreadable choice"}
	none := exitchoice.Resolution{State: "none"}
	uplink := "uplink"
	block := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	allow := &kernel.ExitMode{Fallback: kernel.FallbackUplink}
	original := &srv6.Policy{Source: addr(9), Path: []netip.Addr{addr(3)}}
	other := &srv6.Policy{Source: addr(1), Path: []netip.Addr{addr(7)}}
	longer := &srv6.Policy{Source: addr(1), Path: []netip.Addr{addr(7), addr(4)}}

	for _, tc := range []struct {
		name      string
		record    exitRecord
		fallback  *string
		installed *srv6.Policy
		refusing  bool
		pending   bool
		settled   bool
		low       bool
		want      exitchoice.Resolution
		mode      *kernel.ExitMode
		first     *srv6.Policy
		tables    bool
		change    uint64
	}{
		{
			name: "removed saved path", record: named, installed: original,
			want: missing, mode: block, tables: true, change: 10,
		},
		{
			name: "unrelated default", record: named, installed: other, pending: true,
			want: missing, mode: block, tables: true, change: 10,
		},
		{
			name: "unreadable record", record: unreadable, refusing: true, pending: true,
			want: failed, mode: block, change: 7,
		},
		{
			name: "low budget", record: named, installed: longer, pending: true, low: true,
			want: missing, mode: block, tables: true, change: 10,
		},
		{
			name: "no installed default", record: named, pending: true,
			want: missing, mode: block, change: 10,
		},
		{
			name: "already refusing", record: named, refusing: true, pending: true,
			want: missing, mode: block, change: 10,
		},
		{
			name: "explicit uplink", record: named, fallback: &uplink, installed: other, pending: true, settled: true,
			want: missing, mode: allow, first: other, change: 10,
		},
		{
			name: "saved clear", record: clear, installed: other, pending: true,
			want: none, first: other, change: 7,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, old, next := previewHeldClient(t, tc.record, tc.fallback, 7)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			local, err := srv6.NewLocalTable(next.Cap.Segment.Local, next.Overlay)
			if err != nil {
				t.Fatal(err)
			}
			current := c.requested.entries
			if tc.refusing {
				current = current.WithRefusal()
			} else if tc.installed != nil {
				current, err = current.WithDefault(tc.installed.Source, slices.Clone(tc.installed.Path))
				if err != nil {
					t.Fatal(err)
				}
			}
			c.Mesh.SetSteering(current)
			c.settled = tc.settled
			final := next.Link.SessionMTU() - srv6.Overhead(1)
			from := final
			if tc.low {
				from = srv6.MinimumIPv6MTU
			}
			requested, replaced := c.requested, c.replaced
			held := tc.want.State == "held"
			wantTable := next.WrittenTable().WithExit(tc.mode, netip.Addr{}, nil, held, 0)

			got, tun, err := c.previewReload(old, next, from, true, tc.pending, false)
			if c.exitChange != 9 || !reflect.DeepEqual(c.requested, requested) || c.requested.table.ExitChange() != 7 ||
				c.record != tc.record || c.Mesh.Steering() != current || c.replaced != replaced {
				t.Fatal("preview changed client state")
			}
			select {
			case <-replaced:
				t.Fatal("preview signaled replacement")
			default:
			}
			previewHeldSteering(t, "installed", current, tc.refusing, tc.installed)
			if check := c.Mesh.CheckMTU(); tc.low && check != nil {
				want := fmt.Sprintf("config: tun mtu %d to %d: %v", from, final, check)
				if err == nil || err.Error() != want {
					t.Fatalf("preview error = %v, want %q", err, want)
				}
				if !reflect.DeepEqual(got, exitSelection{}) || !reflect.DeepEqual(tun, tunPlan{}) {
					t.Error("device refusal returned a selection or device changes")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.resolution, tc.want) || !reflect.DeepEqual(got.table, &wantTable) {
				t.Fatalf("selection = %+v with table %+v, want %+v with %+v", got.resolution, got.table, tc.want, wantTable)
			}
			if local == nil || !reflect.DeepEqual(got.local, local) {
				t.Error("selection lost local segments")
			}
			previewHeldSteering(t, "entries", got.entries, false, nil)
			previewHeldSteering(t, "final", got.steering, held, nil)
			previewHeldSteering(t, "first", tun.steering, tc.first == nil, tc.first)
			if tun.from != from || tun.to != from || tun.final != final {
				t.Errorf("MTU = %d to %d then %d, want %d to %d then %d", tun.from, tun.to, tun.final, from, from, final)
			}
			var segments *srv6.LocalTable
			if tc.tables {
				segments = local
			}
			if tun.tables != tc.tables || !reflect.DeepEqual(tun.segments, segments) {
				t.Errorf("tables = %t with segments %v, want %t with %v", tun.tables, tun.segments, tc.tables, segments)
			}

			reload, err := c.planReloadTable(old, next, got, false)
			if err != nil {
				t.Fatal(err)
			}
			stamped := wantTable.WithExitChange(tc.change)
			var first *kernel.Table
			if tc.change != 7 {
				first = &stamped
			}
			if !reflect.DeepEqual(reload.selected.table, &stamped) {
				t.Errorf("reload selected %+v, want %+v", reload.selected.table, stamped)
			}
			if !reflect.DeepEqual(reload.first, first) || reload.final != nil {
				t.Errorf("first table = %+v, want %+v without a delayed handoff", reload.first, first)
			}
			if got.table.ExitChange() != 0 {
				t.Error("table planning stamped the preview in place")
			}
		})
	}
}

func TestPreviewHeldMissingStartupChange(t *testing.T) {
	record := exitRecord{readErr: errors.New("cannot read choice")}
	c, old, next := previewHeldClient(t, record, nil, 0)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.Mesh.SetSteering(c.requested.steering)
	from := next.Link.SessionMTU() - srv6.Overhead(1)
	const want = "client: missing startup exit change"
	got, tun, err := c.previewReload(old, next, from, true, false, false)
	if err == nil || err.Error() != want {
		t.Errorf("preview error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(got, exitSelection{}) || !reflect.DeepEqual(tun, tunPlan{}) {
		t.Error("missing identity returned a selection or device changes")
	}
	candidate, err := prepareExit(next, record.saved, record.readErr, 0)
	if err != nil {
		t.Fatal(err)
	}
	table, err := c.planReloadTable(old, next, candidate, false)
	if err == nil || err.Error() != want {
		t.Errorf("table error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(table, reloadTable{}) || c.exitChange != 9 {
		t.Error("missing identity produced a table or issued a change")
	}
}
