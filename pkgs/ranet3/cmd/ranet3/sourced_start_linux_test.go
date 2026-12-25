// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestSourcedStartRefusesForeignOccupancyBeforeConstructors(t *testing.T) {
	for _, tc := range []struct{ name, configured, expected string }{
		{name: "default tun", expected: "ranet3"},
		{name: "named tun", configured: "labtun0", expected: "labtun0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, missing, s, _ := waitingStart(t, "auth.keys")
			if err := os.WriteFile(missing, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.configured != "" {
				rewrite(t, opts.configPath, "link:\n", "link:\n  tun: "+tc.configured+"\n")
			}
			rewrite(t, opts.configPath, "      family: ip4\n", "      family: ip4\ncap:\n  table:\n    sourced:\n      to: [2001:db8:80::/96]\n")
			checked, constructed := 0, 0
			s.preflight = func(table kernel.Table, _ []netip.Prefix, tun string) error {
				checked++
				if table.Sourced == nil || tun != tc.expected {
					t.Errorf("sourced preflight received key %v and tun %q, want %q", table.Sourced, tun, tc.expected)
				}
				return errors.New("kernel: foreign sourced occupant")
			}
			s.fallback = func() (kernel.FallbackDebug, error) { return kernel.FallbackDebug{}, nil }
			s.node = func(*config.Config, string, *events.Bus) (*client.Client, error) {
				constructed++
				return nil, errors.New("node constructed after refusal")
			}
			s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
				constructed++
				return nil, errors.New("border constructed after refusal")
			}
			if code := startDaemon(opts, s); code != 1 || checked != 1 || constructed != 0 {
				t.Fatalf("refused start: code %d, preflights %d, constructors %d", code, checked, constructed)
			}
		})
	}
}

// A start refused beside another program's sourced rule names a kill switch it saw standing, or one that may still stand since
// it could not be listed, and the way past the refusal with what bars it, on a node that is down too
func TestRefusedSourcedStartNamesTheKillSwitchThatStands(t *testing.T) {
	const (
		refusal = "kernel: foreign sourced occupant"
		where   = "nftables table inet ranet3"
		past    = ", which a start without cap.table.sourced takes over or deletes, or says why it leaves it"
		named   = refusal + ", and a kill switch stands, " + where + past
		cause   = "no buffer space available"
	)
	unread := errors.New(cause)
	for name, tc := range map[string]struct {
		held, down bool
		err        error
		want       string
	}{
		"a switch there":                         {held: true, want: named},
		"a switch there, the node down":          {held: true, down: true, want: named},
		"a switch there, its sets left unread":   {held: true, err: unread, want: named},
		"no switch there":                        {want: refusal},
		"a listing that fails ahead of a switch": {err: unread, want: refusal + ", and a kill switch may still stand, " + where + past + ", but it could not be listed: " + cause},
		"a platform with no switch":              {err: kernel.ErrUnsupported, want: refusal},
	} {
		t.Run(name, func(t *testing.T) {
			opts, missing, s, _ := waitingStart(t, "auth.keys")
			if err := os.WriteFile(missing, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.down {
				if err := errors.Join(os.MkdirAll(opts.stateDir, 0o700), os.WriteFile(filepath.Join(opts.stateDir, "down"), nil, 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			rewrite(t, opts.configPath, "      family: ip4\n", "      family: ip4\ncap:\n  table:\n    sourced:\n      to: [2001:db8:80::/96]\n")
			s.preflight = func(kernel.Table, []netip.Prefix, string) error { return errors.New(refusal) }
			s.fallback = func() (kernel.FallbackDebug, error) { return kernel.FallbackDebug{Where: where, Held: tc.held}, tc.err }
			said := logTo(t)
			if code := startDaemon(opts, s); code != 1 || !strings.Contains(said.String(), `err="`+tc.want+`"`) {
				t.Errorf("the refused start exited %d, want 1 with the error %q:\n%s", code, tc.want, said)
			}
		})
	}
}

func TestKeylessStartDoesNotPreflightSourcedOwnership(t *testing.T) {
	opts, missing, s, _ := waitingStart(t, "auth.keys")
	if err := os.WriteFile(missing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	constructed := 0
	s.preflight = func(kernel.Table, []netip.Prefix, string) error {
		t.Error("keyless start read sourced ownership")
		return errors.New("unexpected sourced preflight")
	}
	s.node = func(*config.Config, string, *events.Bus) (*client.Client, error) {
		constructed++
		return nil, errors.New("node constructed for the keyless start")
	}
	if code := startDaemon(opts, s); code != 1 || constructed != 1 {
		t.Fatalf("keyless start: code %d, constructors %d", code, constructed)
	}
}
