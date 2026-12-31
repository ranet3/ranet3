// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import (
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
)

// macExitStart is a node running the reconciler, with an IPv6 address inside
// the overlay to send a path from
func macExitStart(old *config.Config) {
	old.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{schema.MustPrefix("192.0.2.2/24"), schema.MustPrefix("3fff::2/20")}}
	old.Overlay = []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/20")}
}

var macVia = []schema.Addr{schema.MustAddr("3fff:b:0:306::3")}

// A later choice can activate the policy even when the file selects no exit.
func TestExitModeRefusesWhatThisBuildLacksAtTheStartAndAtReload(t *testing.T) {
	const forward = "kernel: cap.exit forward is refused on macOS, where this build has no rule that routes a forwarded packet by the link it arrived on: remove forward, and a packet this host forwards toward an exit in a family the mode covers follows the mode into the tun as the host's own does, which drops a source this node does not own"
	const inbound = "kernel: cap.exit inbound is refused on macOS, where this build's kill switch is reject routes with no line passing a listed service's replies: while no exit is live and after a crash a service's replies leave by the uplink over IPv6 TCP whether it is bound to the uplink's address or to the wildcard and over UDP where it is bound to the uplink's address, and are refused over IPv4 TCP and over UDP on the wildcard, whatever inbound lists, so remove inbound"
	auto, east := "auto", "east"
	for _, c := range []struct {
		name string
		file exitchoice.File
		want string
	}{
		{"forward", exitchoice.File{Default: &auto, Forward: []string{"bridge*"}}, forward},
		{"inbound", exitchoice.File{Default: &auto, Inbound: []string{"22/tcp"}}, inbound},
		{"inboundWithLAN", exitchoice.File{Default: &east, Paths: map[string][]schema.Addr{"east": macVia}, Inbound: []string{"22/tcp"}, LAN: []schema.Prefix{schema.MustPrefix("198.51.100.0/24")}}, inbound},
		{"forwardBeforeInbound", exitchoice.File{Default: &auto, Forward: []string{"bridge*"}, Inbound: []string{"22/tcp"}}, forward},
	} {
		for _, choice := range []*string{c.file.Default, nil} {
			name := "unselected"
			if choice != nil {
				name = *choice
			}
			t.Run(c.name+"/"+name, func(t *testing.T) {
				file := c.file
				file.Default = choice
				cfg, privateKey, document := runtimeFixture(t)
				macExitStart(cfg)
				cfg.Cap.Exit = &file
				if err := refuseExitModeHere(cfg); err == nil || err.Error() != c.want {
					t.Errorf("refuseExitModeHere returned %v, want %q", err, c.want)
				}
				dir := signedRuntimeFixture(t, cfg, privateKey, document)
				result, err := LoadTrust(cfg, dir, nil, nil, nil)
				reason := result.Failure
				if err != nil {
					reason = err.Error()
				}
				if result.Applies || reason != c.want {
					t.Errorf("the start under %+v was refused with %+v, %v, want %q", file, result, err, c.want)
				}

				node, path, reconciler, _ := reloadOf(t, macExitStart)
				segmentsOf(t, node)
				next := *node.config()
				next.Cap.Exit = &file
				writeConfig(t, path, &next)
				if err := node.ReloadFrom(path); err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("a reload to %+v was refused with %v, want %q", file, err, c.want)
				}
				if len(reconciler.tables) != 0 || node.config().Cap.Exit != nil {
					t.Errorf("a refused reload to %+v handed the reconciler %+v and left cap.exit %+v", file, reconciler.tables, node.config().Cap.Exit)
				}
			})
		}
	}

	var cfg config.Config
	macExitStart(&cfg)
	if err := refuseExitModeHere(&cfg); err != nil {
		t.Errorf("refuseExitModeHere without cap.exit returned %v", err)
	}
	cfg.Cap.Table.Sourced = new(kernel.Sourced)
	const sourced = "kernel: cap.table.sourced is refused on macOS, where this build writes no policy rules"
	if err := refuseExitModeHere(&cfg); err == nil || err.Error() != sourced {
		t.Errorf("sourced without cap.exit returned %v, want %q", err, sourced)
	}
	cfg.Cap.Exit = &exitchoice.File{Forward: []string{"bridge*"}, Inbound: []string{"22/tcp"}}
	if err := refuseExitModeHere(&cfg); err == nil || err.Error() != forward {
		t.Errorf("forward with sourced returned %v, want %q", err, forward)
	}
	empty := ""
	cfg.Cap.Exit.Fallback = &empty
	const invalid = "cap.exit: fallback is empty"
	if err := refuseExitModeHere(&cfg); err == nil || err.Error() != invalid {
		t.Errorf("empty fallback with forward and sourced returned %v, want %q", err, invalid)
	}
}

// A Mac that is an exit is refused the block a Linux exit takes, and a Mac that is none takes it
func TestExitModeIsRefusedOnAnExitHere(t *testing.T) {
	const refused = "config: this node is an exit (cap.egress advertises 0.0.0.0/0), and cap.exit is refused on an exit on macOS, which routes a socket bound to no address and no interface by its destination alone, so what this host's services answer to sessions from outside would follow the path: remove cap.exit, or stop offering the exit"
	east, uplink := "east", "uplink"
	var cfg config.Config
	macExitStart(&cfg)
	cfg.Cap.Exit = &exitchoice.File{Default: &east, Fallback: &uplink, Paths: map[string][]schema.Addr{"east": macVia}}
	if err := refuseExitModeHere(&cfg); err != nil {
		t.Errorf("a path on a node that is no exit was refused with %v", err)
	}
	cfg.Cap.Egress = &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")}}
	if err := refuseExitModeHere(&cfg); err == nil || err.Error() != refused {
		t.Errorf("a path on an exit was refused with %v, want %q", err, refused)
	}
}

// A written path needs a selection. An unselected block asks for the table of a file without the block, so a reload from such a file hands
// none over.
func TestExitModeThisBuildHasStartsAndReloads(t *testing.T) {
	auto, east := "auto", "east"
	none, uplink := "none", "uplink"
	lan := schema.MustPrefix("198.51.100.0/24")
	paths := map[string][]schema.Addr{"east": macVia}
	automatic := exitchoice.Resolution{State: "auto"}
	named := exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{macVia[0].Addr}}
	for _, c := range []struct {
		name       string
		file       exitchoice.File
		resolution exitchoice.Resolution
		mode       *kernel.ExitMode
	}{
		{"auto/omitted", exitchoice.File{Default: &auto}, automatic, &kernel.ExitMode{Fallback: "none"}},
		{"auto/uplink", exitchoice.File{Default: &auto, Fallback: &uplink}, automatic, &kernel.ExitMode{Fallback: "uplink"}},
		{"auto/none", exitchoice.File{Default: &auto, Fallback: &none}, automatic, &kernel.ExitMode{Fallback: "none"}},
		{"auto/lan", exitchoice.File{Default: &auto, Fallback: &none, LAN: []schema.Prefix{lan}}, automatic, &kernel.ExitMode{Fallback: "none", LAN: []schema.Prefix{lan}}},
		{"path/uplink", exitchoice.File{Default: &east, Paths: paths, Fallback: &uplink}, named, &kernel.ExitMode{Fallback: "uplink"}},
		{"path/omitted", exitchoice.File{Default: &east, Paths: paths}, named, &kernel.ExitMode{Fallback: "none"}},
		{"unselected", exitchoice.File{Paths: paths}, exitchoice.Resolution{State: "none"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, privateKey, document := runtimeFixture(t)
			macExitStart(cfg)
			cfg.Cap.Exit = &c.file
			if err := refuseExitModeHere(cfg); err != nil {
				t.Errorf("refuseExitModeHere returned %v", err)
			}
			got, err := prepareExit(cfg, nil, nil, 1)
			if err != nil || !reflect.DeepEqual(got.resolution, c.resolution) {
				t.Errorf("prepareExit resolved %+v, %v, want %+v", got.resolution, err, c.resolution)
			}
			var source netip.Addr
			if c.resolution.State == "path" {
				source = cfg.ExitSource()
			}
			want := cfg.WrittenTable().WithExit(c.mode, source, c.resolution.SIDs, false, 1)
			if !reflect.DeepEqual(got.table, &want) {
				t.Errorf("prepareExit returned table %+v, want %+v", got.table, want)
			}

			dir := signedRuntimeFixture(t, cfg, privateKey, document)
			result, err := LoadTrust(cfg, dir, nil, nil, nil)
			if err != nil || !result.Applies {
				t.Errorf("the start under %+v was refused: %+v, %v", c.file, result, err)
			}

			node, path, reconciler, _ := reloadOf(t, macExitStart)
			segmentsOf(t, node)
			next := *node.config()
			next.Cap.Exit = &c.file
			writeConfig(t, path, &next)
			if err := node.ReloadFrom(path); err != nil {
				t.Errorf("a reload to %+v was refused: %v", c.file, err)
				return
			}
			if !reflect.DeepEqual(node.requested.resolution, c.resolution) {
				t.Errorf("a reload to %+v asks for %+v, want %+v", c.file, node.requested.resolution, c.resolution)
			}
			if c.mode == nil {
				if len(reconciler.tables) != 0 {
					t.Errorf("a reload to %+v handed the reconciler %+v, want no table, since it asks for what the file without the block did", c.file, reconciler.tables)
				}
				return
			}
			if len(reconciler.tables) != 1 || !reflect.DeepEqual(reconciler.tables[0].Normalized().Mode(), c.mode) {
				t.Errorf("a reload to %+v handed the reconciler %+v, want one table running %+v", c.file, reconciler.tables, c.mode)
			}
		})
	}
}

// hostForwards has the host's forwarding read as forwards until the test ends
func hostForwards(t *testing.T, forwards func() (v4, v6 *bool)) {
	previous := hostForwarding
	t.Cleanup(func() { hostForwarding = previous })
	hostForwarding = forwards
}

// Only an active mode warrants a forwarding warning. Each family known to
// forward gets one event, in IPv4 then IPv6 order.
func TestForwardingMacUnderTheModeIsWarnedAtTheStartAndAtReload(t *testing.T) {
	const warning = "under cap.exit, and on macOS a forwarded packet toward an exit in a family the mode covers follows the mode into the tun, which drops a source this node does not own"
	forwarding := func(bus *events.Bus) []string {
		var families []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "exit.forwarding" }, 0) {
			families = append(families, event.Attrs["family"])
		}
		return families
	}
	check := func(t *testing.T, lines *syncBuffer, bus *events.Bus, names string, families []string) {
		t.Helper()
		want := 0
		if len(families) > 0 {
			want = 1
		}
		if n := lines.count(warning); n != want {
			t.Errorf("got %d forwarding warnings, want %d in %q", n, want, lines.lines("forwards"))
		} else if want == 1 && lines.count("config: this node forwards "+names+" "+warning) != 1 {
			t.Errorf("forwarding warning should name %s, got %q", names, lines.lines("forwards"))
		}
		if got := forwarding(bus); !slices.Equal(got, families) {
			t.Errorf("recorded exit.forwarding for %v, want %v", got, families)
		}
	}
	reload := func(t *testing.T, file *exitchoice.File, names string, families []string) error {
		t.Helper()
		node, path, _, bus := reloadOf(t, macExitStart)
		segmentsOf(t, node)
		next := *node.config()
		next.Cap.Exit = file
		writeConfig(t, path, &next)
		if got := forwarding(bus); len(got) != 0 {
			t.Fatalf("recorded exit.forwarding for %v before ReloadFrom", got)
		}
		var reloaded syncBuffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&reloaded, nil)))
		err := node.ReloadFrom(path)
		check(t, &reloaded, bus, names, families)
		return err
	}

	auto, east, uplink := "auto", "east", "uplink"
	active := &exitchoice.File{Default: &auto}
	named := &exitchoice.File{Default: &east, Paths: map[string][]schema.Addr{"east": macVia}, Fallback: &uplink}
	inactive := &exitchoice.File{}
	for _, c := range []struct {
		name     string
		file     *exitchoice.File
		v4, v6   *bool
		names    string
		families []string
	}{
		{"both", active, new(true), new(true), "IPv4 and IPv6", []string{"ipv4", "ipv6"}},
		{"ipv6", active, new(false), new(true), "IPv6", []string{"ipv6"}},
		{"unknownIPv6", active, new(true), nil, "IPv4", []string{"ipv4"}},
		{"unknownIPv4", active, nil, new(true), "IPv6", []string{"ipv6"}},
		{"bothUnknown", active, nil, nil, "", nil},
		{"neither", active, new(false), new(false), "", nil},
		{"named", named, new(true), new(false), "IPv4", []string{"ipv4"}},
		{"inactive", inactive, new(true), new(true), "", nil},
		{"absent", nil, new(true), new(true), "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			hostForwards(t, func() (*bool, *bool) { return c.v4, c.v6 })
			t.Run("start", func(t *testing.T) {
				cfg, privateKey, reg := runtimeFixture(t)
				macExitStart(cfg)
				cfg.Cap.Exit = c.file
				dir := signedRuntimeFixture(t, cfg, privateKey, reg)
				if err := cfg.Validate(); err != nil {
					t.Fatalf("invalid start configuration: %v", err)
				}
				result, err := LoadTrust(cfg, dir, nil, nil, nil)
				if err != nil || !result.Applies || result.Index == nil {
					t.Fatalf("signed start refused before the warnings: %+v, %v", result, err)
				}
				var started syncBuffer
				logtest.SetDefault(t, slog.New(slog.NewTextHandler(&started, nil)))
				warnSkipped(&result)
				requested, _, err := prepareStartup(cfg, "")
				if err != nil {
					t.Fatalf("prepareStartup failed: %v", err)
				}
				bus := events.New()
				warnStart(cfg, requested, exitRecord{}, bus)
				check(t, &started, bus, c.names, c.families)
			})
			t.Run("reload", func(t *testing.T) {
				if err := reload(t, c.file, c.names, c.families); err != nil {
					t.Fatalf("reload refused: %v", err)
				}
			})
		})
	}

	t.Run("refusedReload", func(t *testing.T) {
		hostForwards(t, func() (*bool, *bool) { return new(true), new(true) })
		file := &exitchoice.File{Default: &auto, Forward: []string{"bridge*"}}
		const refusal = "kernel: cap.exit forward is refused on macOS"
		if err := reload(t, file, "", nil); err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("reload with forward returned %v, want %q", err, refusal)
		}
	})
}
