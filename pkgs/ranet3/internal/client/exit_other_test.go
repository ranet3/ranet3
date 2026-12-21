// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux && !darwin) || android || ios

package client

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	exitModeHereUnwritten   = "kernel: cap.exit fallback is unwritten and defaults to \"none\", which is refused on " + runtime.GOOS + " because this build has no filter to keep the host's traffic off the uplink"
	exitModeHereUnsupported = "kernel: cap.exit is refused on " + runtime.GOOS + ", where this build has no exit mode: remove cap.exit, and this host keeps its own default"
)

func TestExitModeIsRefusedHereAtTheStartAndAtReload(t *testing.T) {
	start := func(old *config.Config) {
		old.Cap.Table = &kernel.Table{}
		old.Overlay = []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/20")}
	}
	uplink := "uplink"
	for _, tc := range []struct {
		name     string
		fallback *string
		want     string
	}{
		{"omitted", nil, exitModeHereUnwritten},
		{"uplink", &uplink, exitModeHereUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, privateKey, document := runtimeFixture(t)
			start(cfg)
			cfg.Cap.Exit = &exitchoice.File{Fallback: tc.fallback}
			dir := signedRuntimeFixture(t, cfg, privateKey, document)
			result, err := LoadTrust(cfg, dir, nil, nil, nil)
			reason := result.Failure
			if err != nil {
				reason = err.Error()
			}
			if result.Applies || !strings.Contains(reason, tc.want) {
				t.Errorf("LoadTrust returned %+v, %v, want a refusal containing %q", result, err, tc.want)
			}

			c, path, reconciler, _ := reloadOf(t, start)
			next := *c.config()
			next.Cap.Exit = &exitchoice.File{Fallback: tc.fallback}
			writeConfig(t, path, &next)
			if err := c.ReloadFrom(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReloadFrom returned %v, want a refusal containing %q", err, tc.want)
			}
			if len(reconciler.tables) != 0 || c.config().Cap.Exit != nil {
				t.Errorf("refused reload handed the reconciler %+v and left cap.exit = %+v", reconciler.tables, c.config().Cap.Exit)
			}
		})
	}
}

func TestFallbackNoneIsRefusedHereAheadOfTheExitMode(t *testing.T) {
	const explicitNone = "kernel: cap.exit fallback = \"none\" is refused on " + runtime.GOOS + ", where this build has no filter to keep the host's traffic off the uplink"
	source := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 9})
	name := "east"
	paths := map[string][]schema.Addr{name: {schema.MustAddr("3fff:b:0:306::3")}}
	none, uplink := "none", "uplink"
	for _, tc := range []struct {
		name     string
		file     exitchoice.File
		state    string
		fallback kernel.Fallback
		want     string
	}{
		{"inactive/omitted", exitchoice.File{}, "none", "", exitModeHereUnwritten},
		{"inactive/none", exitchoice.File{Fallback: &none, Inbound: []string{"22/tcp"}}, "none", "", explicitNone},
		{"inactive/uplink", exitchoice.File{Fallback: &uplink}, "none", "", exitModeHereUnsupported},
		{"selected/omitted", exitchoice.File{Paths: paths, Default: &name}, "path", "none", exitModeHereUnwritten},
		{"selected/none", exitchoice.File{Paths: paths, Default: &name, Fallback: &none}, "path", "none", explicitNone},
		{"selected/uplink", exitchoice.File{Paths: paths, Default: &name, Fallback: &uplink}, "path", "uplink", exitModeHereUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Link.MTU = 1500
			cfg.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(source, 64).Masked()}}
			cfg.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{{Prefix: netip.PrefixFrom(source, 128)}}}
			cfg.Cap.Exit = &tc.file
			if err := refuseExitModeHere(cfg); err == nil || err.Error() != tc.want {
				t.Errorf("refuseExitModeHere returned %v, want %q", err, tc.want)
			}
			if err := checkTrustBase(cfg); err == nil || err.Error() != tc.want {
				t.Errorf("checkTrustBase returned %v, want %q before the border refusal", err, tc.want)
			}
			got, err := prepareExit(cfg, nil, nil, 1)
			if err != nil {
				t.Fatal(err)
			}
			if got.resolution.State != tc.state || got.table == nil {
				t.Fatalf("prepareExit returned state %q and table %+v, want %q with a table", got.resolution.State, got.table, tc.state)
			}
			mode := got.table.Mode()
			if tc.state == "none" {
				if mode != nil {
					t.Errorf("inactive exit has mode %+v", mode)
				}
			} else if mode == nil || mode.Fallback != tc.fallback {
				t.Errorf("selected exit has mode %+v, want fallback %q", mode, tc.fallback)
			}
		})
	}
}

func TestExitModeHereChecksSourcedLast(t *testing.T) {
	cfg := &config.Config{}
	cfg.Cap.Table = &kernel.Table{}
	if err := refuseExitModeHere(cfg); err != nil {
		t.Errorf("plain table without cap.exit was refused with %v", err)
	}
	cfg.Cap.Table.Sourced = &kernel.Sourced{}
	empty, uplink := "", "uplink"
	for _, tc := range []struct {
		name string
		file *exitchoice.File
		want string
	}{
		{"sourced", nil, "kernel: cap.table.sourced is refused on " + runtime.GOOS + ", where this build writes no policy rules"},
		{"invalid", &exitchoice.File{Fallback: &empty}, "cap.exit: fallback is empty"},
		{"fallback", &exitchoice.File{}, exitModeHereUnwritten},
		{"mode", &exitchoice.File{Fallback: &uplink}, exitModeHereUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Cap.Exit = tc.file
			if err := refuseExitModeHere(cfg); err == nil || err.Error() != tc.want {
				t.Errorf("refuseExitModeHere returned %v, want %q", err, tc.want)
			}
		})
	}
}
