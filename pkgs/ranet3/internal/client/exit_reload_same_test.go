// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"math"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReloadTableSameIdentity(t *testing.T) {
	type input struct {
		cfg     *config.Config
		saved   *exitchoice.Choice
		readErr error
	}
	prepare := func(t *testing.T, in input, change uint64) exitSelection {
		t.Helper()
		s, err := prepareExit(in.cfg, in.saved, in.readErr, change)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	automatic := func() input {
		return input{cfg: prepareExitMatrixConfig(&exitchoice.File{Default: new("auto")})}
	}
	named := func(name string) input {
		return input{cfg: prepareExitMatrixConfig(&exitchoice.File{
			Default: new(name),
			Paths: map[string][]schema.Addr{
				"east": {{Addr: prepareExitMatrixAddr(2)}},
				"west": {{Addr: prepareExitMatrixAddr(2)}},
			},
		})}
	}

	check := func(t *testing.T, inputs func() (input, input), accepted, issued uint64, apart bool) {
		t.Helper()
		old, next := inputs()
		requested := prepare(t, old, accepted)
		selected := prepare(t, next, 0)

		// Prepare independent copies so a write through a shared pointer stays visible.
		before, after := inputs()
		wantRequested := prepare(t, before, accepted)
		wantSelected := prepare(t, after, 0)
		want := prepare(t, after, accepted)

		var replaced chan struct{}
		if accepted != 0 {
			replaced = make(chan struct{})
		}
		c := &Client{requested: requested, exitChange: issued, replaced: replaced}
		var calls []string
		r := reloadTableSameReconciler(&calls)
		if apart {
			r.Table = nil
		}
		c.SetReconciler(r)

		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		got, err := c.planReloadTable(old.cfg, next.cfg, selected, apart)
		if err != nil {
			t.Errorf("planReloadTable returned %v", err)
		}
		if got.first != nil || got.final != nil {
			t.Errorf("unexpected handoff (first %t, final %t)", got.first != nil, got.final != nil)
		}
		if !reflect.DeepEqual(got.selected.resolution, want.resolution) {
			t.Errorf("resolution = %+v, want %+v", got.selected.resolution, want.resolution)
		}
		if !reflect.DeepEqual(got.selected.table, want.table) {
			t.Errorf("selected table = %+v, want %+v", got.selected.table, want.table)
		}
		if !reflect.DeepEqual(got.selected.local, want.local) ||
			!reflect.DeepEqual(got.selected.entries, want.entries) ||
			!reflect.DeepEqual(got.selected.steering, want.steering) {
			t.Error("selected segment tables differ from the new selection")
		}
		if c.exitChange != issued {
			t.Errorf("last issued change = %d, want %d", c.exitChange, issued)
		}
		if !reflect.DeepEqual(c.requested, wantRequested) || !reflect.DeepEqual(requested, wantRequested) {
			t.Error("accepted selection changed")
		}
		if !reflect.DeepEqual(selected, wantSelected) {
			t.Error("unstamped selection changed")
		}
		if !reflect.DeepEqual(old, before) || !reflect.DeepEqual(next, after) {
			t.Error("reload inputs changed")
		}
		if c.replaced != replaced {
			t.Error("replacement signal changed")
		}
		select {
		case <-replaced:
			t.Error("replacement signaled")
		default:
		}
		if len(calls) != 0 {
			t.Errorf("unexpected reconciler calls %v", calls)
		}
	}

	t.Run("without tables", func(t *testing.T) {
		check(t, func() (input, input) {
			old := input{cfg: prepareExitMatrixConfig(nil)}
			next := input{cfg: prepareExitMatrixConfig(&exitchoice.File{})}
			old.cfg.Cap.Table, next.cfg.Cap.Table = nil, nil
			return old, next
		}, 0, 0, false)
	})

	const accepted = 7
	unreadable := errors.New("unreadable")
	for _, tc := range []struct {
		name   string
		inputs func() (input, input)
	}{
		{"identical", func() (input, input) {
			return automatic(), automatic()
		}},
		{"exit absent", func() (input, input) {
			return input{cfg: prepareExitMatrixConfig(nil)}, input{cfg: prepareExitMatrixConfig(nil)}
		}},
		{"explicit table default", func() (input, input) {
			old, next := named("east"), named("east")
			next.cfg.Cap.Table.Reconcile = schema.Duration(kernel.DefaultReconcileInterval)
			return old, next
		}},
		{"equivalent active policy", func() (input, input) {
			old, next := automatic(), automatic()
			old.cfg.Cap.Exit.Fallback = new("none")
			old.cfg.Cap.Exit.Inbound = []string{"80-81/tcp"}
			next.cfg.Cap.Exit.Inbound = []string{"81/tcp", "80/tcp"}
			return old, next
		}},
		{"inactive policy", func() (input, input) {
			old, next := automatic(), automatic()
			old.saved = &exitchoice.Choice{Kind: "clear"}
			next.saved = &exitchoice.Choice{Kind: "clear"}
			next.cfg.Cap.Exit.Fallback = new("uplink")
			return old, next
		}},
		{"alias", func() (input, input) {
			return named("east"), named("west")
		}},
		{"held reason", func() (input, input) {
			old, next := automatic(), automatic()
			old.readErr = unreadable
			next.saved = &exitchoice.Choice{Kind: "path", Name: "missing"}
			return old, next
		}},
		{"unused path", func() (input, input) {
			old, next := named("east"), named("east")
			next.cfg.Cap.Exit.Paths["west"][0].Addr = prepareExitMatrixAddr(3)
			return old, next
		}},
		{"saved path overrides default", func() (input, input) {
			old, next := named("east"), named("auto")
			old.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
			next.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
			return old, next
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("current", func(t *testing.T) {
				check(t, tc.inputs, accepted, accepted, false)
			})
			t.Run("abandoned change", func(t *testing.T) {
				check(t, tc.inputs, accepted, accepted+2, false)
			})
			t.Run("exhausted", func(t *testing.T) {
				check(t, tc.inputs, accepted, math.MaxUint64, false)
			})
			t.Run("apart without Table", func(t *testing.T) {
				check(t, tc.inputs, accepted, accepted, true)
			})
		})
	}
}

func reloadTableSameReconciler(calls *[]string) Reconciler {
	record := func(name string) { *calls = append(*calls, name) }
	return Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			record("Table")
			return nil, nil
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			record("PrepareFinal")
			return func() (<-chan error, error) {
				record("final")
				return nil, nil
			}, nil
		},
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			record("Reports")
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
		Reserve: func() (func(), <-chan struct{}, error) {
			record("Reserve")
			return func() {}, nil, nil
		},
		Leave: func(<-chan error) bool {
			record("Leave")
			return true
		},
		SegmentsChanged: func() { record("SegmentsChanged") },
	}
}
