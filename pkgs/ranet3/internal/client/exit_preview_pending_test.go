// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewPendingConfig(name string) *config.Config {
	if name == "" {
		cfg := prepareExitMatrixConfig(nil)
		cfg.Cap.Table = nil
		return cfg
	}
	a, b := prepareExitMatrixAddr(5), prepareExitMatrixAddr(3)
	return prepareExitMatrixConfig(&exitchoice.File{
		Default: &name,
		Paths: map[string][]schema.Addr{
			"east": {{Addr: a}, {Addr: b}},
			"west": {{Addr: a}, {Addr: b}},
		},
	})
}

func previewPendingWant(t *testing.T, next *config.Config) exitSelection {
	t.Helper()
	local, entries, err := next.Segments().Tables(next.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	if next.Cap.Table == nil {
		return exitSelection{
			resolution: exitchoice.Resolution{State: "off"},
			local:      local,
			entries:    entries,
			steering:   entries,
		}
	}
	source := prepareExitMatrixAddr(9)
	path := []netip.Addr{prepareExitMatrixAddr(5), prepareExitMatrixAddr(3)}
	steering, err := entries.WithDefault(source, path)
	if err != nil {
		t.Fatal(err)
	}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	table := next.WrittenTable().WithExit(mode, source, path, false, 0)
	return exitSelection{
		resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: path},
		table:      &table,
		local:      local,
		entries:    entries,
		steering:   steering,
	}
}

func previewPendingReconciler(t *testing.T, table bool) Reconciler {
	var r Reconciler
	v := reflect.ValueOf(&r).Elem()
	for i := range v.NumField() {
		f := v.Field(i)
		if f.Kind() != reflect.Func || !f.CanSet() {
			continue
		}
		f.Set(reflect.MakeFunc(f.Type(), func([]reflect.Value) []reflect.Value {
			t.Fatalf("unexpected call to Reconciler.%s", v.Type().Field(i).Name)
			return nil
		}))
	}
	if !table {
		r.Table = nil
	}
	return r
}

func TestPreviewPendingReload(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		running, pending, apart, callback bool
		alias, low, noTable, missing      bool
		wait, replay                      bool
	}{
		{name: "equal", running: true, callback: true},
		{name: "pending", running: true, pending: true, callback: true, wait: true},
		{name: "pending without callback", running: true, pending: true, wait: true},
		{name: "apart", running: true, apart: true, callback: true, wait: true, replay: true},
		{name: "apart without callback", running: true, apart: true},
		{name: "pending apart", running: true, pending: true, apart: true, callback: true, wait: true, replay: true},
		{name: "pending apart without callback", running: true, pending: true, apart: true, wait: true},
		{name: "alias", alias: true, running: true, callback: true},
		{name: "pending alias", alias: true, running: true, pending: true, callback: true, wait: true},
		{name: "stopped pending", pending: true, callback: true},
		{name: "down pending apart", pending: true, apart: true, callback: true, replay: true},
		{name: "down apart", apart: true, callback: true, replay: true},
		{name: "pending below both limits", low: true, running: true, pending: true, callback: true, wait: true},
		{name: "apart below both limits", low: true, running: true, apart: true, callback: true, wait: true, replay: true},
		{name: "stopped below both limits", low: true, pending: true, callback: true},
		{name: "no table pending", noTable: true, running: true, pending: true},
		{name: "no table pending with callback", noTable: true, running: true, pending: true, callback: true},
		{name: "no table apart", noTable: true, running: true, apart: true, callback: true},
		{name: "missing startup change", missing: true, running: true, pending: true, callback: true},
		{name: "missing startup change on replay", missing: true, running: true, apart: true, callback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldName, nextName := "east", "east"
			stamp, issued := uint64(4), uint64(7)
			var record exitRecord
			switch {
			case tc.noTable:
				oldName, nextName = "", ""
				stamp, issued = 0, 0
			case tc.alias:
				nextName = "west"
			default:
				record.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
				record.at = time.Unix(1, 0)
			}
			if tc.missing {
				stamp = 0
			}

			old, next := previewPendingConfig(oldName), previewPendingConfig(nextName)
			requested, err := prepareExit(old, record.saved, nil, stamp)
			if err != nil {
				t.Fatal(err)
			}
			source := prepareExitMatrixAddr(9)
			a, b := prepareExitMatrixAddr(5), prepareExitMatrixAddr(3)
			list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{b, a}}
			current, err := prepareExit(previewPendingConfig("east"), list, nil, 1)
			if err != nil {
				t.Fatal(err)
			}
			c := &Client{Mesh: netstack.NewRoutesOnly()}
			c.Mesh.SetSteering(current.steering)
			c.SetReconciler(previewPendingReconciler(t, tc.callback))
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			var signal chan struct{}
			if !tc.noTable {
				signal = make(chan struct{})
			}
			c.requested, c.exitChange, c.replaced, c.record = requested, issued, signal, record

			want := previewPendingWant(t, next)
			largest := next.Link.SessionMTU()
			from := largest - srv6.Overhead(2)
			final := from
			if tc.noTable {
				final = largest
			}
			if tc.low {
				from = largest - srv6.Overhead(3)
			}
			wantInstalled, err := want.entries.WithDefault(source, []netip.Addr{b, a})
			if err != nil {
				t.Fatal(err)
			}
			wantTUN := tunPlan{
				tables: true, segments: want.local, steering: want.steering,
				from: from, to: final, final: final,
			}
			if tc.wait {
				wantTUN = tunPlan{steering: wantInstalled, from: from, to: from, final: final}
			}

			wantRequested, wantRecord := want, record
			if want.table != nil {
				wantRequested.table = new(want.table.WithExitChange(stamp))
			}
			if tc.alias {
				wantRequested.resolution.Name = "east"
			}
			if record.saved != nil {
				wantRecord.saved = new(*record.saved)
			}
			checkInputs := func(counter uint64) {
				t.Helper()
				if c.exitChange != counter {
					t.Errorf("last issued change = %d, want %d", c.exitChange, counter)
				}
				if c.replaced != signal {
					t.Error("replacement signal changed")
				}
				select {
				case <-signal:
					t.Error("replacement signal closed")
				default:
				}
				if c.requested.table != requested.table || c.requested.steering != requested.steering ||
					!reflect.DeepEqual(c.requested, wantRequested) {
					t.Error("accepted request changed")
				}
				if c.Mesh.Steering() != current.steering || !reflect.DeepEqual(current.steering, wantInstalled) {
					t.Error("installed steering changed")
				}
				if c.record.saved != record.saved || !reflect.DeepEqual(c.record, wantRecord) {
					t.Error("exit record changed")
				}
				if !reflect.DeepEqual(old, previewPendingConfig(oldName)) ||
					!reflect.DeepEqual(next, previewPendingConfig(nextName)) {
					t.Error("configuration changed")
				}
			}

			var wantErr string
			if tc.missing {
				wantErr = "client: missing startup exit change"
			} else if from != final {
				if err := c.Mesh.CheckMTU(); err != nil {
					wantErr = fmt.Sprintf("config: tun mtu %d to %d: %v", from, final, err)
				}
			}
			selected, tun, err := c.previewReload(old, next, from, tc.running, tc.pending, tc.apart)
			checkInputs(issued)
			if wantErr != "" {
				if err == nil || err.Error() != wantErr {
					t.Fatalf("preview error = %v, want %q", err, wantErr)
				}
				if !reflect.DeepEqual(selected, exitSelection{}) || !reflect.DeepEqual(tun, tunPlan{}) {
					t.Fatal("failed preview returned a selection or device changes")
				}
				if tc.missing {
					got, err := c.planReloadTable(old, next, want, tc.apart)
					checkInputs(issued)
					if err == nil || err.Error() != wantErr || !reflect.DeepEqual(got, reloadTable{}) {
						t.Fatalf("table result = %+v, error = %v, want zero and %q", got, err, wantErr)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(selected, want) {
				t.Fatalf("selection = %+v, want %+v", selected, want)
			}
			if !reflect.DeepEqual(tun, wantTUN) {
				t.Fatalf("device changes = %+v, want %+v", tun, wantTUN)
			}

			wantReload := reloadTable{selected: want}
			wantReload.selected.table = wantRequested.table
			if tc.replay {
				issued++
				wantReload.selected.table = new(want.table.WithExitChange(issued))
				wantReload.first = wantReload.selected.table
			}
			got, err := c.planReloadTable(old, next, selected, tc.apart)
			checkInputs(issued)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, wantReload) {
				t.Errorf("table result = %+v, want %+v", got, wantReload)
			}
			if !reflect.DeepEqual(selected, want) {
				t.Error("table planning changed the preview selection")
			}
		})
	}
}
