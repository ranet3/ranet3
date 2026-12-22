// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReloadTableMove(t *testing.T) {
	prefix := func(last byte) schema.Prefix {
		return schema.Prefix{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(last), 128)}
	}
	base := func(sourced bool) *config.Config {
		c := prepareExitMatrixConfig(nil)
		c.Cap.Table.ID = 1000
		c.Cap.Route = &babel.Routes{Announce: []schema.Announce{
			{Prefix: prefix(7)},
			{Prefix: prefix(3)},
		}}
		if sourced {
			c.Cap.Table.Sourced = &kernel.Sourced{To: []schema.Prefix{prefix(2)}}
			c.Cap.Route.Announce[1].From = prefix(4)
		}
		return c
	}

	interval := func(c *config.Config) {
		c.Cap.Table.Reconcile = schema.Duration(2 * kernel.DefaultReconcileInterval)
	}
	overlay := func(c *config.Config) {
		c.Overlay[0].Prefix = netip.PrefixFrom(prepareExitMatrixAddr(0), 65)
	}
	role := func(c *config.Config) {
		c.Cap.Route.Announce = append(c.Cap.Route.Announce, schema.Announce{
			Prefix: schema.Prefix{Prefix: netip.MustParsePrefix("::/0")},
		})
	}
	own := func(c *config.Config) {
		c.Cap.Route.Announce[0].Prefix = prefix(6)
	}
	reorder := func(c *config.Config) {
		slices.Reverse(c.Cap.Route.Announce)
	}

	type differences struct {
		table, overlay, role, inputs bool
	}
	for _, tc := range []struct {
		name    string
		sourced bool
		edit    func(*config.Config)
		diff    differences
		reason  string
	}{
		{"unchanged", false, nil, differences{}, ""},
		{"interval", false, interval, differences{table: true, inputs: true}, "cap.table"},
		{"sourced ID", true, func(c *config.Config) {
			c.Cap.Table.Sourced.ID = c.Cap.Table.ID + 2
		}, differences{table: true, inputs: true}, "cap.table"},
		{"overlay", false, overlay, differences{overlay: true}, "overlay"},
		{"own exit role", false, role, differences{role: true, inputs: true}, "cap.route announce"},
		{"unsourced announcement", false, own, differences{inputs: true}, ""},
		{"sourced announcement", true, own, differences{inputs: true}, "cap.route announce"},
		{"ownership only", true, func(c *config.Config) {
			c.Cap.Route.Announce[0].From = prefix(5)
		}, differences{inputs: true}, "cap.route announce"},
		{"qualified destination", true, func(c *config.Config) {
			c.Cap.Route.Announce[1].Prefix = prefix(6)
		}, differences{inputs: true}, "cap.route announce"},
		{"qualified source", true, func(c *config.Config) {
			c.Cap.Route.Announce[1].From = prefix(5)
		}, differences{}, ""},
		{"unsourced order", false, reorder, differences{}, ""},
		{"sourced order", true, reorder, differences{}, ""},
		{"address order", true, func(c *config.Config) {
			slices.Reverse(c.Cap.Table.Addresses)
		}, differences{}, ""},
		{"explicit defaults", true, func(c *config.Config) {
			c.Cap.Table.Reconcile = schema.Duration(kernel.DefaultReconcileInterval)
			c.Cap.Table.Sourced.ID = c.Cap.Table.ID + 1
		}, differences{}, ""},
		{"own exit role of a sourced table", true, role, differences{role: true, inputs: true}, "cap.route announce"},
		{"overlay before role", true, func(c *config.Config) {
			overlay(c)
			role(c)
		}, differences{overlay: true, role: true, inputs: true}, "overlay"},
		{"table before overlay", true, func(c *config.Config) {
			interval(c)
			overlay(c)
			role(c)
		}, differences{table: true, overlay: true, role: true, inputs: true}, "cap.table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := func() (*config.Config, *config.Config) {
				old, next := base(tc.sourced), base(tc.sourced)
				if tc.edit != nil {
					tc.edit(next)
				}
				return old, next
			}
			old, next := pair()
			diff := differences{
				table:   !sameTable(old, next),
				overlay: !sameOverlay(old, next),
				role:    !sameExit(old, next),
				inputs:  !sameSourcedInputs(old, next),
			}
			if diff != tc.diff {
				t.Fatalf("fixture differences = %+v, want %+v", diff, tc.diff)
			}

			for _, adapter := range []struct {
				name         string
				table, apart bool
			}{
				{"ready", true, false},
				{"missing", false, false},
				{"apart", true, true},
				{"apart missing", false, true},
			} {
				t.Run(adapter.name, func(t *testing.T) {
					reloadTableMoveCheck(t, pair, tc.reason, adapter.table, adapter.apart)
				})
			}
		})
	}
}

func reloadTableMoveCheck(t *testing.T, pair func() (*config.Config, *config.Config), reason string, table, apart bool) {
	t.Helper()
	prepare := func(cfg *config.Config, change uint64) exitSelection {
		t.Helper()
		s, err := prepareExit(cfg, nil, nil, change)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	old, next := pair()
	wantOld, wantNext := pair()
	const accepted, issued = 3, 5
	replaced := make(chan struct{})
	c := &Client{requested: prepare(old, accepted), exitChange: issued, replaced: replaced}
	selected := prepare(next, 0)
	var offers, reports int
	r := Reconciler{
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			reports++
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
	}
	if table {
		r.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			offers++
			return nil, nil
		}
	}
	c.SetReconciler(r)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	got, err := c.planReloadTable(old, next, selected, apart)

	wantIssued := uint64(issued)
	var want reloadTable
	if !table && reason != "" {
		message := "config: " + reason + " changed and no reconciler is running to take it, restart to apply"
		if err == nil || err.Error() != message {
			t.Errorf("error = %v, want %q", err, message)
		}
	} else {
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if table && (reason != "" || apart) {
			wantIssued++
			want.selected = prepare(wantNext, wantIssued)
			want.first = want.selected.table
		} else {
			want.selected = prepare(wantNext, accepted)
		}
	}
	if !reflect.DeepEqual(got.selected, want.selected) {
		t.Errorf("selection = %+v, table = %+v, want %+v, table = %+v",
			got.selected, got.selected.table, want.selected, want.selected.table)
	}
	if !reflect.DeepEqual(got.first, want.first) || got.final != nil {
		t.Errorf("first = %+v, final present = %t, want first = %+v and no final", got.first, got.final != nil, want.first)
	}
	if c.exitChange != wantIssued || offers != 0 || reports != 0 {
		t.Errorf("issued = %d, want %d, Table calls = %d, Reports calls = %d", c.exitChange, wantIssued, offers, reports)
	}
	if !reflect.DeepEqual(c.requested, prepare(wantOld, accepted)) || c.replaced != replaced {
		t.Error("accepted request or replacement signal changed")
	}
	select {
	case <-replaced:
		t.Error("replacement signal closed")
	default:
	}
	if !reflect.DeepEqual(selected, prepare(wantNext, 0)) {
		t.Error("prepared selection changed")
	}
	if !reflect.DeepEqual(old, wantOld) || !reflect.DeepEqual(next, wantNext) {
		t.Error("configuration changed")
	}
}
