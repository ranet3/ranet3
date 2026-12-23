// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewEntriesHost(last byte) schema.Prefix {
	return schema.Prefix{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(last), 128)}
}

func previewEntriesConfig() *config.Config {
	addr := prepareExitMatrixAddr
	cfg := prepareExitMatrixConfig(&exitchoice.File{
		Paths: map[string][]schema.Addr{"east": {{Addr: addr(2)}}},
	})
	cfg.Cap.Segment = &srv6.Segments{
		Local: []srv6.Segment{{SID: schema.Addr{Addr: addr(8)}, Behavior: srv6.BehaviorEnd}},
		Steer: []srv6.Steer{
			{To: previewEntriesHost(11), Source: schema.Addr{Addr: addr(5)}, Via: []schema.Addr{{Addr: addr(4)}}},
			{To: previewEntriesHost(12), Source: schema.Addr{Addr: addr(5)}, Via: []schema.Addr{{Addr: addr(3)}, {Addr: addr(4)}}},
		},
	}
	return cfg
}

func previewEntriesReplace(cfg *config.Config) {
	addr := prepareExitMatrixAddr
	cfg.Cap.Segment.Steer = []srv6.Steer{
		{To: previewEntriesHost(12), Source: schema.Addr{Addr: addr(6)}, Via: []schema.Addr{{Addr: addr(4)}, {Addr: addr(3)}}},
		{
			From:   previewEntriesHost(10),
			To:     previewEntriesHost(13),
			Source: schema.Addr{Addr: addr(7)},
			Via:    []schema.Addr{{Addr: addr(2)}},
		},
	}
}

func previewEntriesLookups(t *testing.T, name string, table *srv6.SteerTable, changed bool) {
	t.Helper()
	if table == nil {
		t.Fatalf("%s has no steering", name)
	}
	addr := prepareExitMatrixAddr
	from := addr(10)
	if changed {
		if table.Lookup(from, addr(11)) != nil || table.Lookup(addr(14), addr(13)) != nil {
			t.Errorf("%s matched a removed destination or another source", name)
		}
		waitingTUNEntriesPolicy(t, name+" changed", table.Lookup(from, addr(12)), addr(6), addr(4), addr(3))
		waitingTUNEntriesPolicy(t, name+" added", table.Lookup(from, addr(13)), addr(7), addr(2))
	} else {
		waitingTUNEntriesPolicy(t, name+" original", table.Lookup(from, addr(12)), addr(5), addr(3), addr(4))
		waitingTUNEntriesPolicy(t, name+" retained", table.Lookup(from, addr(11)), addr(5), addr(4))
		if table.Lookup(from, addr(13)) != nil {
			t.Errorf("%s acquired the new destination", name)
		}
	}
}

func previewEntriesClient(t *testing.T, old *config.Config, stamp uint64) *Client {
	t.Helper()
	saved := &exitchoice.Choice{Kind: "path", Name: "east"}
	requested, err := prepareExit(old, saved, nil, stamp)
	if err != nil {
		t.Fatal(err)
	}
	refusing := requested.steering.RefusesDefault()
	signal := make(chan struct{})
	c := &Client{requested: requested, exitChange: 11, replaced: signal, record: exitRecord{saved: saved}}
	c.Mesh = netstack.NewRoutesOnly()
	c.Mesh.SetSteering(requested.steering)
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
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
	})

	c.reloadMu.Lock()
	t.Cleanup(func() {
		defer c.reloadMu.Unlock()
		if c.exitChange != 11 || c.requested.table != requested.table || requested.table.ExitChange() != stamp ||
			c.requested.steering != requested.steering || c.Mesh.Steering() != requested.steering {
			t.Error("preview changed the request, counter or installed steering")
		}
		if c.replaced != signal || c.record.saved != saved ||
			!reflect.DeepEqual(c.record, exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "east"}}) {
			t.Error("preview changed the signal or saved choice")
		}
		select {
		case <-signal:
			t.Error("preview closed the replacement signal")
		default:
		}
		installed := c.Mesh.Steering()
		previewEntriesLookups(t, "installed", installed, false)
		if installed.RefusesDefault() != refusing {
			t.Error("preview changed the installed refusal")
		}
		if !refusing {
			waitingTUNEntriesPolicy(t, "installed default", installed.Default(), prepareExitMatrixAddr(9), requested.resolution.SIDs...)
		}
	})
	return c
}

func previewEntriesLocal(t *testing.T, next *config.Config) *srv6.LocalTable {
	t.Helper()
	local, err := srv6.NewLocalTable(next.Cap.Segment.Local, next.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	return local
}

func previewEntriesCheck(t *testing.T, local *srv6.LocalTable, selected exitSelection, tun tunPlan, changed, tables bool) {
	t.Helper()
	if local == nil || !reflect.DeepEqual(selected.local, local) {
		t.Error("selection lacks the new local table")
	}
	if !tables {
		local = nil
	}
	if tun.tables != tables || !reflect.DeepEqual(tun.segments, local) {
		t.Errorf("first publication has tables = %t and segments %v, want %t and %v", tun.tables, tun.segments, tables, local)
	}
	previewEntriesLookups(t, "entries", selected.entries, changed)
	previewEntriesLookups(t, "first", tun.steering, changed)
	previewEntriesLookups(t, "final", selected.steering, changed)
	if selected.entries.Default() != nil || selected.entries.RefusesDefault() {
		t.Error("explicit entries acquired a default or refusal")
	}
	if selected.table == nil || selected.table.ExitChange() != 0 {
		t.Error("preview did not return an unstamped table")
	}
}

func previewEntriesHeld(t *testing.T, selected exitSelection, tun tunPlan) {
	t.Helper()
	want := exitchoice.Resolution{State: "held", Reason: "path no longer defined"}
	if !reflect.DeepEqual(selected.resolution, want) {
		t.Errorf("resolution = %+v, want %+v", selected.resolution, want)
	}
	if tun.steering.Default() != nil || !tun.steering.RefusesDefault() ||
		selected.steering.Default() != nil || !selected.steering.RefusesDefault() {
		t.Error("held default must be refused at both publications")
	}
}

func TestPreviewEntriesReload(t *testing.T) {
	addr := prepareExitMatrixAddr
	local := func(cfg *config.Config) {
		cfg.Cap.Segment.Local[0].SID = schema.Addr{Addr: addr(15)}
	}
	overlay := func(cfg *config.Config) {
		cfg.Overlay[0].Prefix = netip.PrefixFrom(addr(0), 65)
	}
	address := func(cfg *config.Config) {
		cfg.Cap.Table.Addresses = cfg.Cap.Table.Addresses[1:]
	}

	for _, tc := range []struct {
		name            string
		edit            func(*config.Config)
		changed, tables bool
		source          byte
	}{
		{"unchanged", func(*config.Config) {}, false, false, 9},
		{"same cost replacement", previewEntriesReplace, true, true, 9},
		{"local SID", local, false, true, 9},
		{"overlay", overlay, false, true, 9},
		{"address", address, false, false, 1},
		{"entries and address", func(cfg *config.Config) {
			previewEntriesReplace(cfg)
			address(cfg)
		}, true, true, 1},
	} {
		for _, exit := range []struct {
			name                  string
			held, already, tables bool
		}{
			{"selected", false, false, tc.tables},
			{"new refusal", true, false, true},
			{"installed refusal", true, true, tc.tables},
		} {
			t.Run(tc.name+"/"+exit.name, func(t *testing.T) {
				// Another source is another path.
				moves := !exit.held && tc.source != 9
				old, next := previewEntriesConfig(), previewEntriesConfig()
				tc.edit(next)
				if exit.already {
					old.Cap.Exit.Paths = nil
				}
				if exit.held {
					next.Cap.Exit.Paths = nil
				}
				wantLocal := previewEntriesLocal(t, next)
				c := previewEntriesClient(t, old, 7)
				mtu := next.Link.SessionMTU() - srv6.Overhead(2)
				selected, tun, err := c.previewReload(old, next, mtu, true, false, false)
				if err != nil {
					t.Fatal(err)
				}
				if tun.from != mtu || tun.to != mtu || tun.final != mtu {
					t.Errorf("MTUs = %d, %d, %d, want all %d", tun.from, tun.to, tun.final, mtu)
				}
				previewEntriesCheck(t, wantLocal, selected, tun, tc.changed, exit.tables || moves)
				if exit.held {
					previewEntriesHeld(t, selected, tun)
					return
				}
				if tun.steering.RefusesDefault() != moves || tun.refuse != moves || selected.steering.RefusesDefault() {
					t.Error("wrong refusal for a selected path")
				}
				if !moves {
					waitingTUNEntriesPolicy(t, "first default", tun.steering.Default(), addr(9), addr(2))
				}
				waitingTUNEntriesPolicy(t, "final default", selected.steering.Default(), addr(tc.source), addr(2))
			})
		}
	}
}

func TestPreviewEntriesBudget(t *testing.T) {
	addr := prepareExitMatrixAddr
	for _, tc := range []struct {
		name string
		held bool
	}{
		{"longer entry", false},
		{"held on smaller link", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := previewEntriesConfig(), previewEntriesConfig()
			previewEntriesReplace(next)
			from := old.Link.SessionMTU() - srv6.Overhead(2)
			to := next.Link.SessionMTU() - srv6.Overhead(3)
			final := to
			if tc.held {
				old.Link.MTU += uint16(srv6.Overhead(3) - srv6.Overhead(1))
				old.Cap.Exit.Paths["east"] = []schema.Addr{{Addr: addr(5)}, {Addr: addr(3)}, {Addr: addr(2)}}
				next.Cap.Exit.Paths = nil
				next.Cap.Segment.Local[0].SID = schema.Addr{Addr: addr(15)}
				next.Overlay[0].Prefix = netip.PrefixFrom(addr(0), 65)
				next.Cap.Table.Addresses = next.Cap.Table.Addresses[1:]
				from = old.Link.SessionMTU() - srv6.Overhead(3)
				final = next.Link.SessionMTU() - srv6.Overhead(2)
				to = final
			} else {
				next.Cap.Segment.Steer = append(next.Cap.Segment.Steer, srv6.Steer{
					To:     previewEntriesHost(16),
					Source: schema.Addr{Addr: addr(7)},
					Via:    []schema.Addr{{Addr: addr(4)}, {Addr: addr(3)}, {Addr: addr(2)}},
				})
			}

			wantLocal := previewEntriesLocal(t, next)
			c := previewEntriesClient(t, old, 7)
			selected, tun, err := c.previewReload(old, next, from, true, false, false)
			if unsupported := c.Mesh.CheckMTU(); unsupported != nil {
				want := fmt.Sprintf("config: tun mtu %d to %d: %v", from, to, unsupported)
				if err == nil || err.Error() != want || !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
					t.Fatalf("want zero results and %q, got %+v, %+v, %v", want, selected, tun, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tun.from != from || tun.to != to || tun.final != final {
				t.Errorf("MTUs = %d, %d, %d, want %d, %d, %d", tun.from, tun.to, tun.final, from, to, final)
			}
			previewEntriesCheck(t, wantLocal, selected, tun, true, true)
			if tc.held {
				previewEntriesHeld(t, selected, tun)
				return
			}
			for _, table := range []*srv6.SteerTable{selected.entries, tun.steering, selected.steering} {
				waitingTUNEntriesPolicy(t, "longer entry", table.Lookup(addr(10), addr(16)), addr(7), addr(4), addr(3), addr(2))
			}
		})
	}
}

func TestPreviewEntriesMissingStartupChange(t *testing.T) {
	old, next := previewEntriesConfig(), previewEntriesConfig()
	previewEntriesReplace(next)
	c := previewEntriesClient(t, old, 0)
	mtu := old.Link.SessionMTU() - srv6.Overhead(2)
	const want = "client: missing startup exit change"
	selected, tun, err := c.previewReload(old, next, mtu, true, false, false)
	if err == nil || err.Error() != want || !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
		t.Errorf("preview returned %+v, %+v, %v, want zero results and %q", selected, tun, err, want)
	}

	candidate, err := prepareExit(next, c.record.saved, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.planReloadTable(old, next, candidate, false)
	if err == nil || err.Error() != want || !reflect.DeepEqual(got, reloadTable{}) {
		t.Errorf("table preparation returned %+v, %v, want zero result and %q", got, err, want)
	}
}
