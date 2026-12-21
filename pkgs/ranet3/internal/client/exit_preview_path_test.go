// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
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

type previewPathSpec struct {
	name   string
	source netip.Addr
	sids   []netip.Addr
}

func previewPathConfig(p *previewPathSpec, mtu int) *config.Config {
	name := p.name
	path := make([]schema.Addr, len(p.sids))
	for i, sid := range p.sids {
		path[i].Addr = sid
	}
	cfg := prepareExitMatrixConfig(&exitchoice.File{
		Default: &name,
		Paths:   map[string][]schema.Addr{name: path},
	})
	cfg.Link.MTU = uint16(mtu)
	if p.source == prepareExitMatrixAddr(1) {
		slices.Reverse(cfg.Cap.Table.Addresses)
	}
	return cfg
}

func previewPathPrepare(t *testing.T, cfg *config.Config, change uint64) exitSelection {
	t.Helper()
	s, err := prepareExit(cfg, nil, nil, change)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func previewPathSteering(t *testing.T, got *srv6.SteerTable, want *previewPathSpec) {
	t.Helper()
	path := got.Default()
	if want == nil {
		if path != nil || !got.RefusesDefault() {
			t.Errorf("default = %v, want refusal", path)
		}
		return
	}
	if path == nil || got.RefusesDefault() || path.Source != want.source || !slices.Equal(path.Path, want.sids) {
		t.Errorf("default = %v, want source %v and path %v", path, want.source, want.sids)
	}
}

func previewPathSelection(t *testing.T, got exitSelection, cfg *config.Config, want *previewPathSpec, change uint64) {
	t.Helper()
	resolution := exitchoice.Resolution{State: "path", Name: want.name, SIDs: want.sids}
	if !reflect.DeepEqual(got.resolution, resolution) {
		t.Errorf("resolution = %+v, want %+v", got.resolution, resolution)
	}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	table := cfg.WrittenTable().WithExit(mode, want.source, want.sids, false, change)
	if !reflect.DeepEqual(got.table, &table) {
		t.Errorf("table = %+v, want %+v", got.table, table)
	}
	previewPathSteering(t, got.steering, want)
}

type previewPathStart struct {
	path   *previewPathSpec
	mtu    int
	tables bool
}

type previewPathCase struct {
	name                     string
	installed, pending, next *previewPathSpec
	from, nextMTU            int
	move                     bool
	running, stopped         previewPathStart
}

func TestPreviewPathReload(t *testing.T) {
	addr := prepareExitMatrixAddr
	source, a, b := addr(9), addr(2), addr(3)
	short := &previewPathSpec{"east", source, []netip.Addr{a}}
	other := &previewPathSpec{"west", source, []netip.Addr{b}}
	alias := &previewPathSpec{"west", source, []netip.Addr{a}}
	long := &previewPathSpec{"east", source, []netip.Addr{a, b}}
	reversed := &previewPathSpec{"east", source, []netip.Addr{b, a}}
	otherSource := &previewPathSpec{"east", addr(1), []netip.Addr{a, b}}
	longest := &previewPathSpec{"east", source, []netip.Addr{a, b, addr(4)}}

	shortCost, longCost := srv6.Overhead(1), srv6.Overhead(2)
	fit := srv6.MinimumIPv6MTU + longCost
	largest := fit + longCost
	shortMTU, longMTU := largest-shortCost, largest-longCost
	low := largest - srv6.Overhead(3)

	for _, tc := range []previewPathCase{
		{
			name: "new name and path", installed: short, next: other, move: true,
			from: shortMTU, nextMTU: largest,
			running: previewPathStart{short, shortMTU, false},
			stopped: previewPathStart{other, shortMTU, true},
		},
		{
			name: "new name alone", installed: short, next: alias,
			from: low, nextMTU: largest,
			running: previewPathStart{short, shortMTU, false},
			stopped: previewPathStart{alias, shortMTU, false},
		},
		{
			name: "reordered", installed: long, next: reversed, move: true,
			from: longMTU, nextMTU: largest,
			running: previewPathStart{long, longMTU, false},
			stopped: previewPathStart{reversed, longMTU, true},
		},
		{
			name: "source only", installed: long, next: otherSource, move: true,
			from: longMTU, nextMTU: largest,
			running: previewPathStart{long, longMTU, false},
			stopped: previewPathStart{otherSource, longMTU, true},
		},
		{
			name: "longer", installed: short, next: long, move: true,
			from: shortMTU, nextMTU: largest,
			running: previewPathStart{short, longMTU, false},
			stopped: previewPathStart{long, longMTU, true},
		},
		{
			name: "shorter", installed: long, next: short, move: true,
			from: longMTU, nextMTU: largest,
			running: previewPathStart{long, longMTU, false},
			stopped: previewPathStart{short, shortMTU, true},
		},
		{
			name: "already below both sizes", installed: short, next: long, move: true,
			from: low, nextMTU: largest,
			running: previewPathStart{short, low, false},
			stopped: previewPathStart{long, longMTU, true},
		},
		{
			name: "installed path fits exactly", installed: long, next: short, move: true,
			from: longMTU, nextMTU: fit,
			running: previewPathStart{long, srv6.MinimumIPv6MTU, false},
			stopped: previewPathStart{short, fit - shortCost, true},
		},
		{
			name: "installed path one byte too long", installed: long, next: short, move: true,
			from: fit - 1 - shortCost, nextMTU: fit - 1,
			running: previewPathStart{nil, fit - 1 - shortCost, true},
			stopped: previewPathStart{short, fit - 1 - shortCost, true},
		},
		{
			name: "replace unpublished longer path", installed: short, pending: longest, next: long, move: true,
			from: low, nextMTU: largest,
			running: previewPathStart{short, low, false},
			stopped: previewPathStart{long, longMTU, true},
		},
		{
			name: "same unpublished request", installed: long, pending: reversed, next: reversed,
			from: longMTU, nextMTU: largest,
			running: previewPathStart{long, longMTU, false},
			stopped: previewPathStart{reversed, longMTU, true},
		},
		{
			name: "replace with installed path", installed: long, pending: short, next: long, move: true,
			from: longMTU, nextMTU: largest,
			running: previewPathStart{long, longMTU, false},
			stopped: previewPathStart{long, longMTU, false},
		},
	} {
		t.Run(tc.name+"/running", func(t *testing.T) {
			previewPathReload(t, tc, largest, true)
		})
		t.Run(tc.name+"/stopped", func(t *testing.T) {
			previewPathReload(t, tc, largest, false)
		})
	}
}

func previewPathReload(t *testing.T, tc previewPathCase, largest int, running bool) {
	t.Helper()
	want := tc.stopped
	if running {
		want = tc.running
	}
	const accepted, issued uint64 = 4, 6
	requested := tc.installed
	if tc.pending != nil {
		requested = tc.pending
	}
	old := previewPathConfig(requested, largest)
	next := previewPathConfig(tc.next, tc.nextMTU)
	signal := make(chan struct{})
	c := &Client{
		Mesh:       netstack.NewRoutesOnly(),
		requested:  previewPathPrepare(t, old, accepted),
		replaced:   signal,
		exitChange: issued,
	}
	current := c.requested.steering
	if tc.pending != nil {
		current = previewPathPrepare(t, previewPathConfig(tc.installed, largest), accepted-1).steering
	}
	c.Mesh.SetSteering(current)
	c.SetReconciler(Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("unexpected table offer")
			return nil, nil
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			t.Error("unexpected final handoff preparation")
			return nil, nil
		},
		Reserve: func() (func(), <-chan struct{}, error) {
			t.Error("unexpected writer reservation")
			return func() {}, nil, nil
		},
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			t.Error("unexpected report read")
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
	})

	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	selected, tun, err := c.previewReload(old, next, tc.from, running, tc.pending != nil, false)
	if c.exitChange != issued || c.replaced != signal || c.Mesh.Steering() != current || c.record != (exitRecord{}) {
		t.Error("preview changed client state")
	}
	select {
	case <-signal:
		t.Error("preview signaled replacement")
	default:
	}
	if !reflect.DeepEqual(old, previewPathConfig(requested, largest)) {
		t.Error("preview changed the old configuration")
	}
	if !reflect.DeepEqual(next, previewPathConfig(tc.next, tc.nextMTU)) {
		t.Error("preview changed the next configuration")
	}
	previewPathSelection(t, c.requested, old, requested, accepted)
	previewPathSteering(t, c.Mesh.Steering(), tc.installed)

	final := tc.stopped.mtu
	target := want.mtu
	if target == tc.from {
		target = final
	}
	if check := c.Mesh.CheckMTU(); target != tc.from && check != nil {
		msg := fmt.Sprintf("config: tun mtu %d to %d: %v", tc.from, target, check)
		if err == nil || err.Error() != msg {
			t.Errorf("preview error = %v, want %q", err, msg)
		}
		if !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
			t.Error("device error returned a selection or device changes")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	previewPathSelection(t, selected, next, tc.next, 0)
	if tun.from != tc.from || tun.to != want.mtu || tun.final != final {
		t.Errorf("MTUs = %d, %d, %d, want %d, %d, %d", tun.from, tun.to, tun.final, tc.from, want.mtu, final)
	}
	if tun.tables != want.tables || tun.segments != nil {
		t.Errorf("tables = %t, segments = %v, want %t and nil", tun.tables, tun.segments, want.tables)
	}
	previewPathSteering(t, tun.steering, want.path)

	change, counter := accepted, issued
	if tc.move {
		change, counter = issued+1, issued+1
	}
	result, err := c.planReloadTable(old, next, selected, false)
	if err != nil {
		t.Fatal(err)
	}
	if c.exitChange != counter || (result.first != nil) != tc.move || result.final != nil {
		t.Errorf("counter = %d, first = %v, delayed = %t, want %d, move %t and no delay",
			c.exitChange, result.first, result.final != nil, counter, tc.move)
	}
	previewPathSelection(t, result.selected, next, tc.next, change)
	if tc.move && !reflect.DeepEqual(result.first, result.selected.table) {
		t.Error("first table differs from the stamped selection")
	}
}

func TestPreviewPathMissingStartupChange(t *testing.T) {
	p := &previewPathSpec{"east", prepareExitMatrixAddr(9), []netip.Addr{prepareExitMatrixAddr(2)}}
	largest := srv6.MinimumIPv6MTU + srv6.Overhead(1)
	old, next := previewPathConfig(p, largest), previewPathConfig(p, largest)
	c := &Client{
		Mesh:       netstack.NewRoutesOnly(),
		requested:  previewPathPrepare(t, old, 0),
		exitChange: 1,
	}
	c.Mesh.SetSteering(c.requested.steering)

	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	const want = "client: missing startup exit change"
	selected, tun, err := c.previewReload(old, next, srv6.MinimumIPv6MTU, true, false, false)
	if err == nil || err.Error() != want {
		t.Errorf("preview error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
		t.Error("missing startup change returned a selection or device changes")
	}
	candidate := previewPathPrepare(t, next, 0)
	if _, err := c.planReloadTable(old, next, candidate, false); err == nil || err.Error() != want {
		t.Errorf("table error = %v, want %q", err, want)
	}
}
