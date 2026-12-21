// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewPropertyPolicy(got *srv6.Policy, source netip.Addr, path []netip.Addr) bool {
	if len(path) == 0 {
		return got == nil
	}
	return got != nil && got.Source == source && slices.Equal(got.Path, path)
}

func TestPreviewPropertyPublication(t *testing.T) {
	addr := prepareExitMatrixAddr
	short := []netip.Addr{addr(2)}
	pair := []netip.Addr{addr(5), addr(3)}
	reverse := []netip.Addr{addr(3), addr(5)}
	long := []netip.Addr{addr(4), addr(3), addr(2)}
	paths := [][]netip.Addr{short, pair, reverse, long}
	type request struct {
		path, via []netip.Addr
		uplink    bool
		extra     int
	}
	addresses := func(path []netip.Addr) []schema.Addr {
		var out []schema.Addr
		for _, sid := range path {
			out = append(out, schema.Addr{Addr: sid})
		}
		return out
	}

	pbt.Check(t, func(ht *hegel.T) {
		c := &Client{Mesh: netstack.NewRoutesOnly()}
		calls := 0
		c.SetReconciler(Reconciler{
			Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
				calls++
				return nil, nil
			},
			PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
				calls++
				return nil, nil
			},
			Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
				calls++
				return kernel.ExitReport{}, 0, nil, nil
			},
		})
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()

		canResize := c.Mesh.CheckMTU() == nil
		via := short
		if !canResize {
			// A fixed longest rule lets every steering change use the same device MTU.
			via = long
		}
		configure := func(r *request) *config.Config {
			file := &exitchoice.File{}
			if r.path != nil {
				file.Paths = map[string][]schema.Addr{"west": addresses(r.path)}
			}
			if r.uplink {
				file.Fallback = new("uplink")
			}
			cfg := prepareExitMatrixConfig(file)
			if canResize {
				cfg.Link.MTU += uint16(r.extra)
			}
			cfg.Cap.Segment = &srv6.Segments{
				Local: []srv6.Segment{{SID: schema.Addr{Addr: addr(8)}, Behavior: srv6.BehaviorEnd}},
				Steer: []srv6.Steer{{
					To:     schema.Prefix{Prefix: netip.PrefixFrom(addr(12), 128)},
					Source: schema.Addr{Addr: addr(6)},
					Via:    addresses(r.via),
				}},
			}
			return cfg
		}

		last := &request{path: short, via: via}
		old := configure(last)
		record := exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "west"}}
		c.record = record
		initial, err := prepareExit(old, record.saved, nil, 1)
		if err != nil {
			ht.Fatalf("startup: %v", err)
		}
		c.requested, c.exitChange = initial, 2
		c.Mesh.SetSteering(initial.steering)
		current := last.path
		from := old.Link.SessionMTU() - srv6.Overhead(max(len(current), len(last.via)))
		pending := false
		step := 0
		advance := func(r *request, apply bool) {
			step++
			// Only a pending publication can delay a repeat without forced replay.
			apart := r != last
			next := configure(r)
			largest := next.Link.SessionMTU()
			before, issued := c.requested, c.exitChange
			stamp := before.table.ExitChange()
			installed := c.Mesh.Steering()
			if c.replaced == nil {
				c.replaced = make(chan struct{})
			}
			signal := c.replaced
			selected, tun, err := c.previewReload(old, next, from, true, pending, apart)
			if err != nil {
				ht.Fatalf("step %d: %v", step, err)
			}
			if c.Mesh.Steering() != installed || c.exitChange != issued || c.replaced != signal || calls != 0 ||
				c.record != record || !reflect.DeepEqual(c.requested, before) || c.requested.table.ExitChange() != stamp {
				ht.Fatalf("step %d changed client state or called the reconciler %d times", step, calls)
			}
			select {
			case <-signal:
				ht.Fatalf("step %d signaled replacement", step)
			default:
			}

			state := "path"
			first := current
			if r.path == nil {
				state = "held"
				if !r.uplink {
					first = nil
				}
			}
			if selected.table == nil || selected.table.ExitChange() != 0 || selected.resolution.State != state ||
				!slices.Equal(selected.resolution.SIDs, r.path) {
				ht.Fatalf("step %d expected unstamped %s via %v, got %+v", step, state, r.path, selected.resolution)
			}
			if mode := selected.table.Mode(); mode == nil || mode.Refuses() == r.uplink {
				ht.Fatalf("step %d mode %v, want uplink %t", step, mode, r.uplink)
			}
			check := func(stage string, steering *srv6.SteerTable, path, via []netip.Addr) {
				if !previewPropertyPolicy(steering.Default(), addr(9), path) || steering.RefusesDefault() != (path == nil) {
					ht.Fatalf("step %d %s default %v, refuses %t, want %v, refuses %t",
						step, stage, steering.Default(), steering.RefusesDefault(), path, path == nil)
				}
				if got := steering.Lookup(addr(10), addr(12)); !previewPropertyPolicy(got, addr(6), via) {
					ht.Fatalf("step %d %s explicit rule %v, want via %v", step, stage, got, via)
				}
			}
			check("installed", installed, current, last.via)
			check("first", tun.steering, first, r.via)
			check("final", selected.steering, r.path, r.via)
			changed := !slices.Equal(last.via, r.via) || !slices.Equal(current, first)
			if tun.tables != changed || (tun.segments != nil) != changed ||
				(changed && !reflect.DeepEqual(tun.segments, selected.local)) {
				ht.Fatalf("step %d tables %t, want change %t with matching local segments", step, tun.tables, changed)
			}

			// Immediate refusal must preserve the budget for both paths.
			currentCost := srv6.Overhead(max(len(current), len(r.via)))
			proposedCost := srv6.Overhead(max(len(r.path), len(r.via)))
			if from+installed.Overhead() > old.Link.SessionMTU() {
				ht.Fatalf("step %d installed packets exceed the old link MTU at %d", step, from)
			}
			if tun.from != from || tun.to < srv6.MinimumIPv6MTU || tun.to > from ||
				tun.to+currentCost > largest || tun.to+proposedCost > largest || tun.final+proposedCost != largest ||
				tun.to+tun.steering.Overhead() > largest || tun.final+selected.steering.Overhead() > largest {
				ht.Fatalf("step %d unsafe sizes %d -> %d -> %d, from %d, costs %d and %d, limit %d",
					step, tun.from, tun.to, tun.final, from, currentCost, proposedCost, largest)
			}
			if tun.to < from && tun.to+currentCost < largest && tun.to+proposedCost < largest {
				ht.Fatalf("step %d unnecessary reduction from %d to %d", step, from, tun.to)
			}

			if apart {
				c.exitChange++
				selected.table = new(selected.table.WithExitChange(c.exitChange))
				c.acceptExit(selected)
			}
			old, last, pending = next, r, !apply
			c.Mesh.SetSteering(tun.steering)
			current, from = first, tun.to
			if apply {
				c.Mesh.SetSteering(selected.steering)
				current, from = r.path, tun.final
			}
		}

		advance(&request{path: long, via: via}, false)
		advance(&request{path: pair, via: via}, false)
		advance(last, true)
		advance(&request{path: reverse, via: via}, true)
		advance(&request{path: reverse, via: via, extra: 1}, false)
		advance(last, true)
		advance(&request{via: via, uplink: true, extra: 1}, false)
		advance(&request{via: via}, false)
		advance(last, true)
		advance(&request{path: short, via: long}, true)

		draw := func(n int) int { return hegel.Draw(ht, pbt.Spanning(0, n-1)) }
		for range hegel.Draw(ht, pbt.Spanning(4, 12)) {
			r := last
			if !pending || draw(2) == 1 {
				r = &request{via: via, uplink: draw(2) == 1}
				if canResize {
					r.via = paths[draw(len(paths))]
					r.extra = draw(srv6.Overhead(1) + 1)
				}
				if draw(3) != 0 {
					r.path = paths[draw(len(paths))]
				}
			}
			advance(r, draw(2) == 1)
		}
	})
}

func TestPreviewPropertyInstalledLimit(t *testing.T) {
	addr := prepareExitMatrixAddr
	long := []schema.Addr{{Addr: addr(4)}, {Addr: addr(3)}, {Addr: addr(2)}}
	limit := srv6.MinimumIPv6MTU + srv6.Overhead(len(long))
	old := prepareExitMatrixConfig(&exitchoice.File{
		Paths:   map[string][]schema.Addr{"west": long},
		Default: new("west"),
	})
	old.Link.MTU = uint16(limit)
	initial, err := prepareExit(old, nil, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		largest int
		running bool
		refuse  bool
		clear   bool
	}{
		{name: "exact fit", largest: limit, running: true},
		{name: "one byte over", largest: limit - 1, running: true, refuse: true},
		{name: "pending clear", largest: limit, running: true, clear: true},
		{name: "stopped", largest: limit - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := prepareExitMatrixConfig(&exitchoice.File{
				Paths:   map[string][]schema.Addr{"west": {{Addr: addr(2)}}},
				Default: new("west"),
			})
			next.Link.MTU = uint16(tc.largest)
			c := &Client{Mesh: netstack.NewRoutesOnly(), requested: initial, exitChange: 1}
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			c.Mesh.SetSteering(initial.steering)
			from := srv6.MinimumIPv6MTU
			final := tc.largest - srv6.Overhead(1)
			finalPath := []netip.Addr{addr(2)}
			if tc.clear {
				c.record.saved = &exitchoice.Choice{Kind: "clear"}
				requested, err := prepareExit(old, c.record.saved, nil, 2)
				if err != nil {
					t.Fatal(err)
				}
				c.requested, c.exitChange = requested, 2
				finalPath, final = nil, tc.largest
			}
			issued := c.exitChange
			selected, tun, err := c.previewReload(old, next, from, tc.running, tc.clear, false)
			if c.Mesh.Steering() != initial.steering || c.exitChange != issued {
				t.Fatal("preview changed the installed steering or issued a change")
			}
			if check := c.Mesh.CheckMTU(); check != nil {
				want := fmt.Sprintf("config: tun mtu %d to %d: %v", from, final, check)
				if err == nil || err.Error() != want || tun != (tunPlan{}) || !reflect.DeepEqual(selected, exitSelection{}) {
					t.Fatalf("got %+v, %+v, %v, want zero results and %q", selected, tun, err, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			first, to := []netip.Addr{addr(4), addr(3), addr(2)}, from
			if tc.refuse {
				first = nil
			} else if !tc.running {
				first, to = finalPath, final
			}
			if tun.from != from || tun.to != to || tun.final != final || tun.tables != (tc.refuse || !tc.running) {
				t.Fatalf("got %+v, want sizes %d -> %d -> %d", tun, from, to, final)
			}
			if tun.steering.RefusesDefault() != tc.refuse || !previewPropertyPolicy(tun.steering.Default(), addr(9), first) ||
				selected.steering.RefusesDefault() != tc.clear || !previewPropertyPolicy(selected.steering.Default(), addr(9), finalPath) {
				t.Fatalf("first default %v, refuses %t, final default %v, want %v, %t, %v",
					tun.steering.Default(), tun.steering.RefusesDefault(), selected.steering.Default(), first, tc.refuse, finalPath)
			}
		})
	}
}

func TestPreviewPropertyMissingStartup(t *testing.T) {
	cfg := prepareExitMatrixConfig(&exitchoice.File{})
	initial, err := prepareExit(cfg, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Mesh: netstack.NewRoutesOnly(), requested: initial, exitChange: 2}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.Mesh.SetSteering(initial.steering)
	const want = "client: missing startup exit change"
	selected, tun, err := c.previewReload(cfg, cfg, cfg.Link.SessionMTU(), true, false, false)
	if err == nil || err.Error() != want || tun != (tunPlan{}) || !reflect.DeepEqual(selected, exitSelection{}) {
		t.Errorf("preview got %+v, %+v, %v, want zero results and %q", selected, tun, err, want)
	}
	result, err := c.planReloadTable(cfg, cfg, initial, false)
	if err == nil || err.Error() != want || !reflect.DeepEqual(result, reloadTable{}) {
		t.Errorf("table reload got %+v, %v, want zero result and %q", result, err, want)
	}
	if c.exitChange != 2 || c.requested.table.ExitChange() != 0 || c.Mesh.Steering() != initial.steering {
		t.Error("missing startup identity changed client state")
	}
}
