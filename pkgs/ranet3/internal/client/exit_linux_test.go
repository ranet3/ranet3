// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// exitLeafStart is a node running the reconciler and the border, which cap.exit needs
func exitLeafStart(old *config.Config) {
	old.Cap.Table = &kernel.Table{}
	old.Overlay = []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/20")}
}

// Removing cap.exit must keep the old protection until the final handoff.
func TestReloadAddingAndRemovingCapExitHandsTheReconcilerItsMode(t *testing.T) {
	c, path, recorder, bus := exitLeafReload(t, exitLeafStart)
	next := *c.config()
	next.Cap.Exit = &exitchoice.File{Default: new("auto"), Forward: []string{"docker*", "br-*"}}
	writeConfig(t, path, &next)
	check := recorder.before(t, c, bus)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a reload adding cap.exit was refused: %v", err)
	}
	check(1, "cap.exit")
	want := &kernel.ExitMode{Forward: []string{"br-*", "docker*"}, Fallback: kernel.FallbackNone}
	if len(recorder.tables) != 1 || !reflect.DeepEqual(recorder.tables[0].Normalized().Mode(), want) {
		t.Fatalf("the reconciler was handed %+v, want one table running %+v", recorder.tables, want)
	}
	added := recorder.tables[0]
	if added.ExitChange() == 0 {
		t.Fatal("adding cap.exit handed the reconciler an unstamped table")
	}
	active := next.WrittenTable().WithExit(want, netip.Addr{}, nil, false, added.ExitChange())
	if !reflect.DeepEqual(added.Normalized(), active.Normalized()) {
		t.Fatalf("adding cap.exit handed the reconciler %+v, want %+v", added, active)
	}
	if got := lastReload(t, bus)["applied"]; got != "cap.exit" {
		t.Errorf("the reload was recorded as applying %q, want cap.exit", got)
	}

	next.Cap.Exit = &exitchoice.File{Default: new("auto"), Forward: []string{"br-*", "docker*", "br-*"}}
	writeConfig(t, path, &next)
	check = recorder.before(t, c, bus)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatal(err)
	}
	check(0, "")
	if len(recorder.tables) != 1 {
		t.Errorf("a forward list in another order handed the reconciler %d tables in all", len(recorder.tables))
	}

	next.Cap.Exit = nil
	writeConfig(t, path, &next)
	check = recorder.before(t, c, bus)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a reload removing cap.exit was refused: %v", err)
	}
	check(2, "cap.exit")
	if len(recorder.tables) != 3 {
		t.Fatalf("removing cap.exit handed the reconciler %d tables in all, want three", len(recorder.tables))
	}
	if first := recorder.tables[1]; !reflect.DeepEqual(first.Normalized(), added.WithExitChange(0).Normalized()) {
		t.Errorf("removing cap.exit first handed the reconciler %+v, want the old selection without a stamp", first)
	}
	final := recorder.tables[2]
	stamp := final.ExitChange()
	if stamp <= added.ExitChange() {
		t.Errorf("removing cap.exit handed the reconciler change %d after %d, want a fresh change", stamp, added.ExitChange())
	}
	off := next.WrittenTable().WithExit(nil, netip.Addr{}, nil, false, stamp)
	if !reflect.DeepEqual(final, off) {
		t.Fatalf("the reconciler was handed %+v, want a final table in mode off %+v", final, off)
	}
	if got := lastReload(t, bus)["applied"]; got != "cap.exit" {
		t.Errorf("the reload was recorded as applying %q, want cap.exit", got)
	}
}

// a change to fallback, inbound or lan applies in place with one offer unless it lifts the kill switch
// returning to uplink takes two offers, first the old policy without a stamp, then the prepared uplink table with a fresh stamp
// splitting an inbound range or reordering inbound or lan hands nothing
func TestReloadChangingFallbackInboundOrLANHandsTheReconcilerEachStep(t *testing.T) {
	c, path, recorder, bus := exitLeafReload(t, func(old *config.Config) {
		exitLeafStart(old)
		old.Cap.Exit = &exitchoice.File{Default: new("auto"), Fallback: new("uplink")}
	})
	next := *c.config()
	lan := []schema.Prefix{schema.MustPrefix("198.51.100.0/24"), schema.MustPrefix("2001:db8:a::/64")}
	inbound := []string{"22/tcp", "60000-61000/udp"}
	tcp := inbound[:1]
	services := kernel.ExitMode{Fallback: kernel.FallbackNone, Inbound: inbound}
	bothLANs := kernel.ExitMode{Fallback: kernel.FallbackNone, Inbound: tcp, LAN: lan}
	oneLAN := kernel.ExitMode{Fallback: kernel.FallbackNone, Inbound: tcp, LAN: lan[1:]}
	handed := 0
	for i, step := range []struct {
		file   exitchoice.File
		mode   kernel.ExitMode
		passes int
	}{
		{exitchoice.File{}, kernel.ExitMode{Fallback: kernel.FallbackNone}, 1},
		{exitchoice.File{Inbound: inbound}, services, 2},
		{exitchoice.File{Inbound: []string{"60000-60500/udp", "60501-61000/udp", "22/tcp"}}, services, 2},
		{exitchoice.File{Inbound: tcp}, kernel.ExitMode{Fallback: kernel.FallbackNone, Inbound: tcp}, 3},
		{exitchoice.File{Inbound: tcp, LAN: lan}, bothLANs, 4},
		{exitchoice.File{Inbound: tcp, LAN: []schema.Prefix{lan[1], lan[0]}}, bothLANs, 4},
		{exitchoice.File{Inbound: tcp, LAN: lan[1:]}, oneLAN, 5},
		{exitchoice.File{Fallback: new("uplink")}, kernel.ExitMode{Fallback: kernel.FallbackUplink}, 7},
	} {
		step.file.Default = new("auto")
		next.Cap.Exit = &step.file
		writeConfig(t, path, &next)
		offers := step.passes - handed
		label := "cap.exit"
		if offers == 0 {
			label = ""
		}
		check := recorder.before(t, c, bus)
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("step %d: the reload to %+v was refused: %v", i, step.mode, err)
		}
		check(offers, label)
		if len(recorder.tables) != step.passes {
			t.Fatalf("step %d: the reconciler was handed %d tables in all, want %d", i, len(recorder.tables), step.passes)
		}
		final := recorder.tables[step.passes-1]
		if offers == 2 {
			first := next.WrittenTable().WithExit(&oneLAN, netip.Addr{}, nil, false, 0)
			if got := recorder.tables[handed]; !reflect.DeepEqual(got, first) {
				t.Errorf("step %d: the first table was %+v, want the unstamped table %+v", i, got, first)
			}
			stamp := final.ExitChange()
			if prior := recorder.tables[handed-1].ExitChange(); stamp <= prior {
				t.Errorf("step %d: the uplink change was %d, want greater than %d", i, stamp, prior)
			}
			want := next.WrittenTable().WithExit(&step.mode, netip.Addr{}, nil, false, stamp)
			if !reflect.DeepEqual(final, want) {
				t.Errorf("step %d: the final table was %+v, want %+v", i, final, want)
			}
		}
		handed = step.passes
		want := step.mode.Normalized()
		if got := final.Normalized().Mode(); !reflect.DeepEqual(got, &want) {
			t.Errorf("step %d: the reconciler runs %+v, want %+v", i, got, want)
		}
		if offers != 0 {
			if got := lastReload(t, bus)["applied"]; got != "cap.exit" {
				t.Errorf("step %d: the reload was recorded as applying %q, want cap.exit", i, got)
			}
		}
	}
	// lan reaching into the overlay and lan under fallback = "uplink" are refused, handing the reconciler nothing
	for _, mode := range []kernel.ExitMode{
		{Fallback: kernel.FallbackNone, LAN: []schema.Prefix{schema.MustPrefix("192.0.2.128/25")}},
		{Fallback: kernel.FallbackUplink, LAN: lan},
	} {
		next.Cap.Exit = &exitchoice.File{Default: new("auto"), Fallback: new(string(mode.Fallback)), LAN: mode.LAN}
		writeConfig(t, path, &next)
		check := recorder.before(t, c, bus)
		if err := c.ReloadFrom(path); err == nil {
			t.Errorf("the reload to %+v was taken", mode)
		}
		check(0, "refused")
		if len(recorder.tables) != 7 {
			t.Errorf("a refused reload to %+v handed the reconciler a table, %d in all", mode, len(recorder.tables))
		}
	}
}

// A reload to a file that writes fallback = "none" and no default is refused, also where a saved choice would name the exit.
// The exit in force stays, and the reconciler is handed nothing.
func TestReloadRefusesAWrittenNoneWithoutADefault(t *testing.T) {
	const want = `config: cap.exit fallback = "none" is written and default is absent, so the file chooses no exit for the kill switch: write default = "auto" or a path's name to have both, or remove fallback for direct egress`
	for name, saved := range map[string]*exitchoice.Choice{"no choice saved": nil, "auto saved": {Kind: "auto"}} {
		t.Run(name, func(t *testing.T) {
			c, path, recorder, bus := exitLeafReload(t, func(old *config.Config) {
				exitLeafStart(old)
				old.Cap.Exit = &exitchoice.File{Default: new("auto"), Fallback: new("none")}
			})
			c.reloadMu.Lock()
			c.record.saved = saved
			c.reloadMu.Unlock()
			running, requested, record := c.config(), c.requested, c.record
			next := *running
			next.Cap.Exit = &exitchoice.File{Fallback: new("none")}
			writeConfig(t, path, &next)
			check := recorder.before(t, c, bus)
			if err := c.ReloadFrom(path); err == nil || err.Error() != want {
				t.Fatalf("the reload was answered with %v, want %q", err, want)
			}
			check(0, "refused")
			if c.config() != running {
				t.Error("the refused reload replaced the configuration the node runs")
			}
			if mode := c.requested.table.Mode(); mode == nil || !mode.Refuses() || !reflect.DeepEqual(c.requested, requested) || !reflect.DeepEqual(c.record, record) {
				t.Errorf("the refused reload left the selection %+v and the record %+v, want %+v and %+v", c.requested, c.record, requested, record)
			}
		})
	}
}

// Reordering SIDs must replace the default path even when the MTU stays the same.
func TestReloadOfTheDefaultExitPathSwapsTheDefaultPolicyAndTheMTU(t *testing.T) {
	a, b := schema.MustAddr("3fff:b:0:306::3"), schema.MustAddr("3fff:b:0:206::1")
	c, path, recorder, bus := exitLeafReload(t, func(old *config.Config) {
		exitLeafStart(old)
		old.Cap.Table.Addresses = []schema.Prefix{schema.MustPrefix("192.0.2.2/24"), schema.MustPrefix("3fff::2/20")}
		old.Cap.Exit = &exitchoice.File{Default: new("auto")}
	})
	segmentsOf(t, c)
	from := 1400
	for i, segments := range [][]schema.Addr{{a}, {a, b}, {b, a}, nil} {
		old := c.config()
		next := *old
		var source netip.Addr
		var sids []netip.Addr
		to := 1400
		if len(segments) == 0 {
			next.Cap.Exit = &exitchoice.File{Default: new("auto")}
		} else {
			next.Cap.Exit = &exitchoice.File{
				Default: new("edge"),
				Paths:   map[string][]schema.Addr{"edge": segments},
			}
			source = netip.MustParseAddr("3fff::2")
			for _, sid := range segments {
				sids = append(sids, sid.Addr)
			}
			// Outer IPv6 header, fixed segment routing header and one address per SID.
			to -= 40 + 8 + 16*len(sids)
		}

		c.reloadMu.Lock()
		previous := c.exitChange
		_, tun, err := c.previewReload(old, &next, from, false, false, false)
		c.reloadMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if !tun.tables || tun.from != from || tun.to != to || tun.final != to {
			t.Errorf("with default path %v the tun preview gives tables=%t from=%d to=%d final=%d, want tables=true from=%d to=%d final=%d", sids, tun.tables, tun.from, tun.to, tun.final, from, to, to)
		}

		writeConfig(t, path, &next)
		check := recorder.before(t, c, bus)
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("a reload to default path %v was refused: %v", sids, err)
		}
		check(1, "cap.exit")
		if len(recorder.tables) != i+1 {
			t.Fatalf("with default path %v the reconciler was handed %d tables in all, want %d", sids, len(recorder.tables), i+1)
		}
		got := recorder.tables[i]
		stamp := got.ExitChange()
		if stamp <= previous {
			t.Fatalf("with default path %v the reconciler was handed change %d, want a change after %d", sids, stamp, previous)
		}
		want := next.WrittenTable().WithExit(&kernel.ExitMode{Fallback: kernel.FallbackNone}, source, sids, false, stamp)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("with default path %v the reconciler was handed %+v, want %+v", sids, got, want)
		}

		steering := c.Mesh.Steering()
		policy := steering.Default()
		if len(sids) == 0 {
			if policy != nil {
				t.Errorf("with auto restored the mesh steers by default along %v", policy)
			}
			if steering.RefusesDefault() {
				t.Error("with auto restored the mesh refuses the default")
			}
		} else if policy == nil || policy.Source != source || !slices.Equal(policy.Path, sids) {
			t.Errorf("with default path %v the mesh steers by default along %+v, want the path sent from %s", sids, policy, source)
		}
		if got := steering.Overhead(); got != 1400-to {
			t.Errorf("with default path %v the steering table costs %d bytes, want %d", sids, got, 1400-to)
		}
		if got := lastReload(t, bus)["applied"]; got != "cap.exit" {
			t.Errorf("a reload to default path %v was recorded as applying %q, want cap.exit", sids, got)
		}
		from = to
	}
}

// Clearing cap.segment source restores the node's overlay address without changing the selected path.
func TestReloadOfTheOuterSourceAloneHandsTheReconcilerTheSource(t *testing.T) {
	a, b := schema.MustAddr("3fff:b:0:306::3"), schema.MustAddr("3fff:b:0:206::1")
	c, path, recorder, bus := exitLeafReload(t, func(old *config.Config) {
		exitLeafStart(old)
		old.Cap.Table.Addresses = []schema.Prefix{schema.MustPrefix("192.0.2.2/24"), schema.MustPrefix("3fff::2/20")}
		old.Cap.Exit = &exitchoice.File{
			Paths:   map[string][]schema.Addr{"edge": {a, b}},
			Default: new("edge"),
		}
	})
	segmentsOf(t, c)
	sids := []netip.Addr{a.Addr, b.Addr}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	var previous uint64
	for i, written := range []string{"3fff::5", ""} {
		next := *c.config()
		segment := next.Segments()
		segment.Source = schema.Addr{}
		want := netip.MustParseAddr("3fff::2")
		if written != "" {
			segment.Source = schema.MustAddr(written)
			want = segment.Source.Addr
		}
		next.Cap.Segment = &segment
		writeConfig(t, path, &next)
		check := recorder.before(t, c, bus)
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("a reload writing cap.segment source %q was refused: %v", written, err)
		}
		check(1, "cap.segment")
		if len(recorder.tables) != i+1 {
			t.Fatalf("with cap.segment source %q the reconciler was handed %+v, want one more table sending the path from %s", written, recorder.tables, want)
		}
		table := recorder.tables[i]
		change := table.ExitChange()
		if change <= previous {
			t.Fatalf("with cap.segment source %q the reconciler got exit change %d after %d", written, change, previous)
		}
		previous = change
		wantTable := next.WrittenTable().WithExit(mode, want, sids, false, change)
		if !reflect.DeepEqual(table, wantTable) {
			t.Fatalf("with cap.segment source %q the reconciler was handed %+v, want %+v", written, table, wantTable)
		}
		if policy := c.Mesh.Steering().Default(); policy == nil || policy.Source != want || !reflect.DeepEqual(policy.Path, sids) {
			t.Errorf("with cap.segment source %q the mesh steers by default along %+v, want %v sent from %s", written, policy, sids, want)
		}
		if got := lastReload(t, bus)["applied"]; got != "cap.segment" {
			t.Errorf("a reload writing cap.segment source %q was recorded as applying %q, want cap.segment", written, got)
		}
	}
}

// eth0 carries the host's IPv4 default and wlan0 its IPv6 one, beside a bridge
var exitHost = kernel.NetworkState{
	IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "eth0"}, Links: []kernel.Link{{Name: "docker0"}, {Name: "eth0"}, {Name: "wlan0"}}},
	IPv6: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "wlan0"}, Links: []kernel.Link{{Name: "docker0"}, {Name: "eth0"}, {Name: "wlan0"}}},
}

// forward naming the tun or the link either default leaves by is refused at the start and at a reload, as the watch reads the host
// a pattern matching one is left to the reconciler, which skips it, and a reload refused here hands the reconciler nothing
func TestForwardRefusesTheTunAndTheUplinkAtStartAndAtReload(t *testing.T) {
	network := &fakeNetwork{current: exitHost}
	for _, tc := range []struct {
		forward []string
		first   string
	}{
		{[]string{"docker0", "ranet7"}, "ranet7"},
		{[]string{"docker0", "eth0"}, "eth0"},
		{[]string{"docker0", "wlan0"}, "wlan0"},
		{[]string{"wlan0", "ranet7"}, "wlan0"},
		{[]string{"ranet7", "wlan0"}, "ranet7"},
	} {
		cfg := &config.Config{}
		exitLeafStart(cfg)
		cfg.Cap.Exit = &exitchoice.File{Forward: tc.forward}
		says := kernel.ExitMode{Forward: []string{tc.first}}.RefuseNamed("ranet7", exitHost)
		if says == nil {
			t.Fatalf("expected %s to conflict with the tun or an uplink", tc.first)
		}
		if err := refuseForwardedHere(cfg, "ranet7", network); err == nil || err.Error() != says.Error() {
			t.Errorf("a start forwarding %v was refused with %v, want %v", tc.forward, err, says)
		}

		c, path, reconciler, _ := reloadOf(t, exitLeafStart)
		c.Mesh.Name, c.network = "ranet7", network
		next := *c.config()
		next.Cap.Exit = cfg.Cap.Exit
		writeConfig(t, path, &next)
		want := "trust: reload refused: D19: " + says.Error()
		if err := c.ReloadFrom(path); err == nil || err.Error() != want {
			t.Errorf("a reload forwarding %v was refused with %v, want %s", tc.forward, err, want)
		}
		if len(reconciler.tables) != 0 || c.config().Cap.Exit != nil {
			t.Errorf("a reload forwarding %v that was refused handed the reconciler %+v and stored cap.exit %+v", tc.forward, reconciler.tables, c.config().Cap.Exit)
		}
	}
	for _, forward := range [][]string{{"docker0"}, {"eth*", "wlan?"}, {"ranet*"}} {
		cfg := &config.Config{}
		exitLeafStart(cfg)
		cfg.Cap.Exit = &exitchoice.File{Forward: forward}
		if err := refuseForwardedHere(cfg, "ranet7", network); err != nil {
			t.Errorf("a start forwarding %v was refused: %v", forward, err)
		}
	}
}

func TestLinuxExitGuardsCheckWrittenPolicy(t *testing.T) {
	auto, none, uplink := "auto", "none", "uplink"
	for _, tc := range []struct {
		name  string
		file  *exitchoice.File
		first string
	}{
		{"absent", nil, ""},
		{"inactive", &exitchoice.File{Forward: []string{"wlan0", "eth0"}}, "wlan0"},
		{"selected", &exitchoice.File{Default: &auto, Forward: []string{"wlan0", "eth0"}}, "wlan0"},
		{"selected reversed", &exitchoice.File{Default: &auto, Forward: []string{"eth0", "wlan0"}}, "eth0"},
		{"uplink", &exitchoice.File{Default: &auto, Fallback: &uplink, Forward: []string{"ranet8"}}, "ranet8"},
		{"patterns", &exitchoice.File{Default: &auto, Fallback: &none, Inbound: []string{"443/tcp"}, Forward: []string{"ranet*", "eth*", "wlan?"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			exitLeafStart(cfg)
			cfg.Cap.Exit = tc.file
			if err := refuseExitModeHere(cfg); err != nil {
				t.Errorf("Linux refused the written policy with %v", err)
			}
			if err := refuseForwardedHere(cfg, "ranet8", nil); err != nil {
				t.Errorf("forward without a watch was refused with %v", err)
			}
			err := refuseForwardedHere(cfg, "ranet8", &fakeNetwork{current: exitHost})
			if tc.first == "" {
				if err != nil {
					t.Errorf("forward was refused with %v", err)
				}
				return
			}
			want := kernel.ExitMode{Forward: []string{tc.first}}.RefuseNamed("ranet8", exitHost)
			if want == nil || err == nil || err.Error() != want.Error() {
				t.Errorf("first conflict %s gave %v, want %v", tc.first, err, want)
			}
		})
	}
}

func TestLinuxExitGuardsReturnPolicyErrors(t *testing.T) {
	auto, empty := "auto", ""
	for _, tc := range []struct {
		name      string
		selection *string
	}{
		{"inactive", nil},
		{"selected", &auto},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			exitLeafStart(cfg)
			cfg.Cap.Exit = &exitchoice.File{Default: tc.selection, Fallback: &empty, Forward: []string{"eth0"}}
			const want = "cap.exit: fallback is empty"
			if err := refuseExitModeHere(cfg); err == nil || err.Error() != want {
				t.Errorf("exit mode gave %v, want %s", err, want)
			}
			if err := refuseForwardedHere(cfg, "ranet8", &fakeNetwork{current: exitHost}); err == nil || err.Error() != want {
				t.Errorf("forward gave %v, want %s", err, want)
			}
			if err := refuseForwardedHere(cfg, "ranet8", nil); err != nil {
				t.Errorf("forward checked policy without a watch and returned %v", err)
			}
		})
	}
}
