// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"math"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewReasonPrepare(t *testing.T, cfg *config.Config, change uint64) exitSelection {
	t.Helper()
	s, err := prepareExit(cfg, nil, nil, change)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func previewReasonClient(t *testing.T, cfg *config.Config, installed *srv6.SteerTable, accepted, issued uint64, adapter bool) (*Client, func(uint64)) {
	t.Helper()
	requested := previewReasonPrepare(t, cfg, accepted)
	replaced := make(chan struct{})
	c := &Client{
		Mesh:       netstack.NewRoutesOnly(),
		requested:  previewReasonPrepare(t, cfg, accepted),
		exitChange: issued,
		replaced:   replaced,
	}
	c.Mesh.SetSteering(installed)

	var offers, reports, prepares, reserves int
	r := Reconciler{
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			reports++
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			prepares++
			return nil, nil
		},
		Reserve: func() (func(), <-chan struct{}, error) {
			reserves++
			return func() {}, nil, nil
		},
	}
	if adapter {
		r.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			offers++
			return nil, nil
		}
	}
	c.SetReconciler(r)
	c.reloadMu.Lock()
	t.Cleanup(c.reloadMu.Unlock)
	return c, func(want uint64) {
		t.Helper()
		if offers != 0 || reports != 0 || prepares != 0 || reserves != 0 {
			t.Fatalf("Table calls = %d, Reports = %d, PrepareFinal = %d, Reserve = %d", offers, reports, prepares, reserves)
		}
		if c.exitChange != want {
			t.Fatalf("last issued change = %d, want %d", c.exitChange, want)
		}
		if !reflect.DeepEqual(c.requested, requested) || c.Mesh.Steering() != installed || c.replaced != replaced || c.record != (exitRecord{}) {
			t.Fatal("requested selection, installed steering, record or replacement signal changed")
		}
		select {
		case <-replaced:
			t.Fatal("replacement signal closed")
		default:
		}
	}
}

func TestPreviewReasonMove(t *testing.T) {
	type edit func(*config.Config)
	prefix := func(last byte) schema.Prefix {
		return schema.Prefix{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(last), 128)}
	}
	base := func(edits ...edit) *config.Config {
		path := []schema.Addr{{Addr: prepareExitMatrixAddr(5)}, {Addr: prepareExitMatrixAddr(8)}}
		cfg := prepareExitMatrixConfig(&exitchoice.File{
			Paths:    map[string][]schema.Addr{"east": path, "west": slices.Clone(path)},
			Default:  new("east"),
			Fallback: new("uplink"),
		})
		cfg.Cap.Table.ID = 1000
		cfg.Cap.Table.Sourced = &kernel.Sourced{To: []schema.Prefix{prefix(2)}}
		cfg.Cap.Route = &babel.Routes{Announce: []schema.Announce{
			{Prefix: prefix(7)},
			{Prefix: prefix(3), From: prefix(4)},
		}}
		for _, change := range edits {
			change(cfg)
		}
		return cfg
	}

	alias := func(c *config.Config) { c.Cap.Exit.Default = new("west") }
	source := func(c *config.Config) { slices.Reverse(c.Cap.Table.Addresses) }
	path := func(c *config.Config) { slices.Reverse(c.Cap.Exit.Paths["east"]) }
	policy := func(c *config.Config) { c.Cap.Exit.Fallback = new("none") }
	announce := func(c *config.Config) { c.Cap.Route.Announce[0].Prefix = prefix(6) }
	role := func(c *config.Config) {
		c.Cap.Route.Announce = append(c.Cap.Route.Announce, schema.Announce{
			Prefix: schema.Prefix{Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0)},
		})
	}
	overlay := func(c *config.Config) {
		c.Overlay[0].Prefix = netip.PrefixFrom(prepareExitMatrixAddr(0), 65)
	}
	table := func(c *config.Config) {
		c.Cap.Table.Reconcile = schema.Duration(2 * kernel.DefaultReconcileInterval)
	}
	installed := func(c *config.Config) {
		c.Cap.Exit.Paths["east"][0].Addr = prepareExitMatrixAddr(2)
	}

	// Each edit that asks for another state of the exit has the tun refuse.
	for _, tc := range []struct {
		name   string
		edits  []edit
		reason string
		apart  bool
		same   bool
	}{
		{"equal", nil, "", false, true},
		{"replay", nil, "", true, true},
		{"alias", []edit{alias}, "", false, true},
		{"source alone", []edit{source}, "cap.segment source", false, false},
		{"path order", []edit{path}, "cap.exit", false, false},
		{"policy alone", []edit{policy}, "cap.exit", false, false},
		{"table alone", []edit{table}, "cap.table", false, true},
		{"overlay alone", []edit{overlay}, "overlay", false, true},
		{"role alone", []edit{role}, "cap.route announce", false, true},
		{"source before role", []edit{role, source}, "cap.segment source", false, false},
		{"announcement alone", []edit{announce}, "cap.route announce", false, true},
		{"source before announcement", []edit{source, announce}, "cap.segment source", false, false},
		{"path before source", []edit{path, source, announce}, "cap.exit", false, false},
		{"policy before source", []edit{policy, source, announce}, "cap.exit", false, false},
		{"overlay before exit", []edit{overlay, policy, source, announce}, "overlay", false, false},
		{"table before overlay", []edit{table, overlay, policy, source, announce}, "cap.table", false, false},
		{"source while apart", []edit{source}, "cap.segment source", true, false},
	} {
		for _, adapter := range []bool{false, true} {
			name := "missing"
			if adapter {
				name = "ready"
			}
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				const accepted, issued = 3, 5
				old, next := base(), base(tc.edits...)
				wantOld, wantNext := base(), base(tc.edits...)
				current := previewReasonPrepare(t, base(installed), 1).steering
				c, check := previewReasonClient(t, old, current, accepted, issued, adapter)

				// Equal costs make the first default show whether the device waits.
				from := next.Link.SessionMTU() - srv6.Overhead(2)
				selected, tun, err := c.previewReload(old, next, from, true, false, tc.apart)
				check(issued)
				if err != nil {
					t.Fatal(err)
				}
				want := previewReasonPrepare(t, wantNext, 0)
				if selected.table == nil || selected.table.ExitChange() != 0 ||
					selected.resolution.Name != *wantNext.Cap.Exit.Default || !reflect.DeepEqual(selected, want) {
					t.Fatalf("preview selection = %+v, want %+v", selected, want)
				}
				if p := selected.steering.Default(); p == nil || p.Source != wantNext.Cap.Table.Addresses[0].Prefix.Addr() {
					t.Fatalf("selected default = %+v, want the first configured source", p)
				}
				move := tc.reason != "" || tc.apart && adapter
				first := []netip.Addr{prepareExitMatrixAddr(5), prepareExitMatrixAddr(8)}
				if move {
					first[0] = prepareExitMatrixAddr(2)
				}
				p := tun.steering.Default()
				if tun.refuse != !tc.same || tun.steering.RefusesDefault() != tun.refuse {
					t.Fatalf("the tun refuses %t ahead of the table and then steers to %v, want a refusal %t", tun.refuse, p, !tc.same)
				}
				if tc.same && (p == nil || p.Source != prepareExitMatrixAddr(9) || !slices.Equal(p.Path, first)) {
					t.Fatalf("first default = %+v, want path %v with original source, move = %t", p, first, move)
				}
				tables := !move || !tc.same || !slices.Equal(wantOld.Overlay, wantNext.Overlay)
				if tun.tables != tables || tun.segments != nil || tun.from != from || tun.to != from || tun.final != from {
					t.Fatalf("device = %+v, want tables = %t and unchanged size %d", tun, tables, from)
				}

				got, err := c.planReloadTable(old, next, selected, tc.apart)
				if !reflect.DeepEqual(selected, want) || !reflect.DeepEqual(old, wantOld) || !reflect.DeepEqual(next, wantNext) {
					t.Fatal("prepared selection or configuration changed")
				}
				if move && !adapter {
					check(issued)
					message := "config: " + tc.reason + " changed and no reconciler is running to take it, restart to apply"
					if err == nil || err.Error() != message || !reflect.DeepEqual(got, reloadTable{}) {
						t.Fatalf("result = %+v, error = %v, want empty result and %q", got, err, message)
					}
					return
				}

				change := uint64(accepted)
				if move {
					check(issued + 1)
					change = issued + 1
				} else {
					check(issued)
				}
				want.table = new(want.table.WithExitChange(change))
				result := reloadTable{selected: want}
				if move {
					result.first = want.table
				}
				if err != nil || !reflect.DeepEqual(got, result) {
					t.Fatalf("result = %+v, error = %v, want change %d and move %t", got, err, change, move)
				}
			})
		}
	}
}

func TestPreviewReasonIdentity(t *testing.T) {
	const (
		presence  = "client: inconsistent cap.table presence on reload"
		startup   = "client: missing startup exit change"
		exhausted = "client: exit change numbers exhausted"
	)
	configured := func(table bool) *config.Config {
		cfg := prepareExitMatrixConfig(nil)
		if !table {
			cfg.Cap.Table = nil
		}
		return cfg
	}
	for _, tc := range []struct {
		name                 string
		requested, old, next bool
		accepted, issued     uint64
		early, late          string
	}{
		{"no table", false, false, false, 0, 0, "", ""},
		{"missing request", false, true, true, 0, 0, presence, presence},
		{"missing old table", true, false, true, 3, 5, presence, presence},
		{"missing next table", true, true, false, 3, 5, presence, presence},
		{"presence before stamp", true, false, false, 0, 5, presence, presence},
		{"unstamped request", true, true, true, 0, 5, startup, startup},
		{"uninitialized counter", true, true, true, 3, 0, "", startup},
		{"exhausted counter", true, true, true, 3, math.MaxUint64, "", exhausted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := configured(tc.old), configured(tc.next)
			installed := previewReasonPrepare(t, prepareExitMatrixConfig(&exitchoice.File{}), 1).steering
			c, check := previewReasonClient(t, configured(tc.requested), installed, tc.accepted, tc.issued, true)
			from := next.Link.SessionMTU()
			// The installed refusal is left from an exit block whose removal is still to be published.
			selected, tun, err := c.previewReload(old, next, from, true, true, true)
			check(tc.issued)
			want := previewReasonPrepare(t, configured(tc.next), 0)
			if tc.early != "" {
				if err == nil || err.Error() != tc.early || !reflect.DeepEqual(selected, exitSelection{}) || !reflect.DeepEqual(tun, tunPlan{}) {
					t.Fatalf("preview = %+v, %+v, %v, want zero values and %q", selected, tun, err, tc.early)
				}
				selected = previewReasonPrepare(t, next, 0)
			} else {
				device := tunPlan{from: from, to: from, final: from, steering: installed}
				if !tc.next {
					device.steering = want.steering
					device.tables = true
				}
				if err != nil || !reflect.DeepEqual(selected, want) || !reflect.DeepEqual(tun, device) {
					t.Fatalf("preview = %+v, %+v, %v, want %+v and %+v", selected, tun, err, want, device)
				}
			}

			got, err := c.planReloadTable(old, next, selected, true)
			check(tc.issued)
			if !reflect.DeepEqual(selected, want) || !reflect.DeepEqual(old, configured(tc.old)) || !reflect.DeepEqual(next, configured(tc.next)) {
				t.Fatal("prepared selection or configuration changed")
			}
			if tc.late != "" {
				if err == nil || err.Error() != tc.late || !reflect.DeepEqual(got, reloadTable{}) {
					t.Fatalf("result = %+v, error = %v, want empty result and %q", got, err, tc.late)
				}
			} else if err != nil || !reflect.DeepEqual(got, reloadTable{selected: want}) {
				t.Fatalf("result = %+v, error = %v, want only the selection", got, err)
			}
		})
	}
}
