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
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func reloadTableFinalConfig(fallback string, next bool) *config.Config {
	prefix := func(last byte) schema.Prefix {
		return schema.Prefix{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(last), 128)}
	}
	cfg := prepareExitMatrixConfig(nil)
	cfg.Cap.Table.ID = 1000
	cfg.Cap.Table.Sourced = &kernel.Sourced{To: []schema.Prefix{prefix(8)}}
	cfg.Cap.Route = &babel.Routes{Announce: []schema.Announce{{Prefix: prefix(7)}}}
	if fallback != "" {
		cfg.Cap.Exit = &exitchoice.File{
			Default:  new("auto"),
			Fallback: &fallback,
			Forward:  []string{"lan*", "br*"},
			Paths: map[string][]schema.Addr{
				"west": {{Addr: prepareExitMatrixAddr(2)}, {Addr: prepareExitMatrixAddr(3)}},
			},
		}
	}
	if next {
		cfg.Cap.Table.ID = 2000
		slices.Reverse(cfg.Cap.Table.Addresses)
		cfg.Overlay = append(cfg.Overlay, schema.Prefix{Prefix: netip.MustParsePrefix("192.0.2.0/24")})
		cfg.Cap.Route.Announce = append(cfg.Cap.Route.Announce, schema.Announce{Prefix: prefix(6)})
		if cfg.Cap.Exit != nil {
			slices.Reverse(cfg.Cap.Exit.Paths["west"])
			if fallback == "none" {
				cfg.Cap.Exit.Inbound = []string{"81/tcp", "80/tcp"}
			}
		}
	}
	return cfg
}

func TestReloadTableFinal(t *testing.T) {
	path := exitchoice.Choice{Kind: "path", Name: "west"}
	held := exitchoice.Choice{Kind: "path", Name: "missing"}
	cleared := exitchoice.Choice{Kind: "clear"}
	for _, tc := range []struct {
		name, from, to     string
		saved              exitchoice.Choice
		delayed, noPrepare bool
	}{
		{"keep switch", "none", "none", path, false, false},
		{"keep uplink", "uplink", "uplink", path, false, false},
		{"inactive switch", "none", "uplink", cleared, false, false},
		{"enable switch without preparation", "uplink", "none", path, false, true},
		{"release switch", "none", "uplink", path, true, false},
		{"release held switch", "none", "uplink", held, true, false},
		{"remove with switch", "none", "", path, true, false},
		{"remove with uplink", "uplink", "", path, true, false},
		{"remove cleared exit", "uplink", "", cleared, true, false},
		{"release without preparation", "none", "uplink", path, true, true},
		{"remove without preparation", "uplink", "", path, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prepare := func(cfg *config.Config, change uint64) exitSelection {
				t.Helper()
				s, err := prepareExit(cfg, &tc.saved, nil, change)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			const accepted, issued = 7, 10
			old, next := reloadTableFinalConfig(tc.from, false), reloadTableFinalConfig(tc.to, true)
			c := &Client{requested: prepare(old, accepted), exitChange: issued}
			selected := prepare(next, 0)
			wantOld, wantNext := reloadTableFinalConfig(tc.from, false), reloadTableFinalConfig(tc.to, true)
			prior := prepare(wantOld, accepted)
			fresh := prepare(wantNext, 0)
			want := prepare(wantNext, issued+1)

			type calls struct{ reports, table, prepare, final int }
			var seen calls
			answer := make(chan error)
			r := Reconciler{
				Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
					seen.reports++
					return kernel.ExitReport{}, accepted - 1, nil, nil
				},
				Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					seen.table++
					return nil, nil
				},
			}
			if !tc.noPrepare {
				r.PrepareFinal = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
					seen.prepare++
					if !reflect.DeepEqual(table, *want.table) {
						t.Errorf("prepared table = %+v, want %+v", table, *want.table)
					}
					if !reflect.DeepEqual(overlay, wantNext.Overlay) {
						t.Errorf("prepared overlay = %v, want %v", overlay, wantNext.Overlay)
					}
					if prefixes := wantNext.Routes().Announced(); !reflect.DeepEqual(announced, prefixes) {
						t.Errorf("prepared announcements = %v, want %v", announced, prefixes)
					}
					return func() (<-chan error, error) {
						seen.final++
						return answer, nil
					}, nil
				}
			}
			c.SetReconciler(r)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			pending := c.readExit()
			if pending.change != accepted || pending.applied || pending.replaced == nil {
				t.Fatal("expected a pending request")
			}

			checkState := func() {
				t.Helper()
				if c.exitChange != issued+1 {
					t.Errorf("last issued change = %d, want %d", c.exitChange, issued+1)
				}
				if !reflect.DeepEqual(c.requested, prior) || c.replaced != pending.replaced {
					t.Error("changed the pending request or its signal")
				}
				select {
				case <-pending.replaced:
					t.Error("signaled replacement")
				default:
				}
				if !reflect.DeepEqual(selected, fresh) {
					t.Error("changed the unstamped selection")
				}
				if !reflect.DeepEqual(old, wantOld) || !reflect.DeepEqual(next, wantNext) {
					t.Error("changed a configuration")
				}
			}

			seen = calls{}
			got, err := c.planReloadTable(old, next, selected, false)
			checkState()
			var wantCalls calls
			if tc.delayed && !tc.noPrepare {
				wantCalls.prepare = 1
			}
			if seen != wantCalls {
				t.Fatalf("calls before handoff = %+v, want %+v", seen, wantCalls)
			}
			if tc.delayed && tc.noPrepare {
				if err == nil || !reflect.DeepEqual(got, reloadTable{}) {
					t.Fatal("missing PrepareFinal should return an error and a zero result")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.selected, want) {
				t.Errorf("selected exit differs from the prepared selection, table = %+v, want %+v", got.selected.table, want.table)
			}
			first := *want.table
			if tc.delayed {
				var source netip.Addr
				if p := prior.steering.Default(); p != nil {
					source = p.Source
				}
				first = wantNext.WrittenTable().WithExit(prior.table.Mode(), source, prior.resolution.SIDs, prior.steering.RefusesDefault(), 0)
			}
			if !reflect.DeepEqual(got.first, &first) {
				t.Errorf("first table = %+v, want %+v", got.first, first)
			}
			if (got.final != nil) != tc.delayed {
				t.Fatalf("final handoff present = %t, want %t", got.final != nil, tc.delayed)
			}
			if tc.delayed {
				reply, err := got.final()
				checkState()
				wantCalls.final++
				if seen != wantCalls {
					t.Errorf("calls after handoff = %+v, want %+v", seen, wantCalls)
				}
				if err != nil || reply != answer {
					t.Errorf("final handoff returned original channel = %t, error = %v", reply == answer, err)
				}
			}
		})
	}
}
