// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

const (
	plainWaitTable      = "  table: {}\n"
	sourcedWaitTable    = "  table:\n    localize: true\n    sourced:\n      to: [2001:db8:80::/96]\n"
	initialSourcedTable = "  table:\n    localize: true\n    sourced:\n      to: [2001:db8:81::/96]\n"
)

type preflightStart struct {
	calls     []string
	first     *config.Config
	table     kernel.Table
	announced []netip.Prefix
	tun       string
	node      *config.Config
}

func startAcrossKeyWait(t *testing.T, before, after, tun string) (preflightStart, *config.Config) {
	t.Helper()
	logged := logTo(t)
	opts, missing, s, _ := waitingStart(t, "auth.keys")
	const firstLink = "link:\n  tun: labtun1\n"
	const family = "      family: ip4\n"
	firstCaps := "cap:\n  route:\n    announce: [3fff:a::/36]\n" + before
	lastCaps := "cap:\n  route:\n    announce: [203.0.113.10/32, 3fff:a::10/128]\n" + after
	lastLink := "link:\n"
	if tun != "" {
		lastLink += "  tun: " + tun + "\n"
	}
	rewrite(t, opts.configPath, "link:\n", firstLink, family, family+firstCaps)

	var got preflightStart
	load := s.load
	s.load = func(path string) (*config.Config, error) {
		if got.first == nil {
			got.calls = append(got.calls, "load")
		} else {
			got.calls = append(got.calls, "reload")
			if began, ended := waitLines(logged, "auth.keys"); began != 1 || ended != 0 {
				t.Errorf("config reread outside the key wait, saw %d starts and %d ends", began, ended)
			}
			rewrite(t, opts.configPath, firstLink, lastLink, firstCaps, lastCaps)
			if err := os.WriteFile(missing, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfg, err := load(path)
		if err != nil {
			t.Errorf("config refused during %v (%v)", got.calls, err)
		}
		if got.first == nil {
			got.first = cfg
		}
		return cfg, err
	}
	s.preflight = func(table kernel.Table, announced []netip.Prefix, tun string) error {
		got.calls = append(got.calls, "preflight")
		got.table, got.announced, got.tun = table, slices.Clone(announced), tun
		return errors.New("kernel: foreign sourced occupant")
	}
	s.fallback = func() (kernel.FallbackDebug, error) { return kernel.FallbackDebug{}, nil }
	s.node = func(cfg *config.Config, _ string, _ *events.Bus) (*client.Client, error) {
		got.calls = append(got.calls, "node")
		got.node = cfg
		return nil, errors.New("stop before opening the device")
	}
	s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
		got.calls = append(got.calls, "border")
		return nil, errors.New("unexpected border construction")
	}
	s.exit = func(*config.Config, *client.Client, *events.Bus) (egress.Exit, error) {
		got.calls = append(got.calls, "exit")
		return nil, errors.New("unexpected exit construction")
	}
	s.kernel = func(kernel.Table, kernel.Runtime, kernel.RouteSource) (*kernel.Reconciler, error) {
		got.calls = append(got.calls, "kernel")
		return nil, errors.New("unexpected kernel construction")
	}
	if code := startDaemon(opts, s); code != 1 {
		t.Errorf("refused start exited %d after %v, want 1", code, got.calls)
	}
	if began, ended := waitLines(logged, "auth.keys"); began != 1 || ended != 1 {
		t.Fatalf("key wait began %d times and ended %d times, want once each", began, ended)
	}
	first := got.first
	if first == nil || first.Link.TUN != "labtun1" || first.Cap.Table == nil || (first.Cap.Table.Sourced == nil) != (before == plainWaitTable) {
		t.Fatal("the first load missed the initial device or table")
	}
	if a := first.Routes().Announced(); !slices.Equal(a, []netip.Prefix{netip.MustParsePrefix("3fff:a::/36")}) {
		t.Fatalf("initial announcements %v, want [3fff:a::/36]", a)
	}

	last, err := config.Load(opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if last.Link.TUN != tun {
		t.Fatalf("replacement tun %q, want %q", last.Link.TUN, tun)
	}
	a := last.Routes().Announced()
	if len(a) != 2 || !slices.Contains(a, netip.MustParsePrefix("203.0.113.10/32")) || !slices.Contains(a, netip.MustParsePrefix("3fff:a::10/128")) {
		t.Fatalf("replacement announcements %v, want 203.0.113.10/32 and 3fff:a::10/128", a)
	}
	return got, last
}

func TestSourcedStartRefusesForeignOccupancyBeforeConstructors(t *testing.T) {
	for _, tc := range []struct{ name, before, configured, expected string }{
		{name: "default tun", before: plainWaitTable, expected: "ranet3"},
		{name: "named tun", before: plainWaitTable, configured: "labtun0", expected: "labtun0"},
		{name: "changed ownership", before: initialSourcedTable, configured: "labtun0", expected: "labtun0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, last := startAcrossKeyWait(t, tc.before, sourcedWaitTable, tc.configured)
			if !slices.Equal(got.calls, []string{"load", "reload", "preflight"}) {
				t.Fatalf("foreign occupancy reached %v, want one preflight after reload and no constructors", got.calls)
			}
			if got.tun != tc.expected {
				t.Errorf("sourced preflight received tun %q, want %q", got.tun, tc.expected)
			}
			if want := last.Routes().Announced(); !slices.Equal(got.announced, want) {
				t.Errorf("sourced preflight received announcements %v, want %v", got.announced, want)
			}
			raw := last.Cap.Table
			if raw == nil || raw.Sourced == nil || !raw.Localize {
				t.Fatal("the replacement lacks the sourced table with localize enabled")
			}
			want := raw.WithSourcedOwn(last.Routes().Announce, last.Advertised())
			stale := raw.WithSourcedOwn(got.first.Routes().Announce, got.first.Advertised())
			var empty config.Config
			unowned := raw.WithSourcedOwn(empty.Routes().Announce, last.Advertised())
			if reflect.DeepEqual(want, *raw) || reflect.DeepEqual(want, unowned) || reflect.DeepEqual(want, stale) {
				t.Fatal("the replacement must distinguish final ownership from missing or initial ownership")
			}
			if first := got.first.Cap.Table; first.Sourced != nil {
				if !first.Localize || len(first.Sourced.To) != 1 || first.Sourced.To[0].Prefix != netip.MustParsePrefix("2001:db8:81::/96") {
					t.Fatalf("initial sourced table = %+v, want localize and 2001:db8:81::/96", first)
				}
				if len(raw.Sourced.To) != 1 || raw.Sourced.To[0].Prefix != netip.MustParsePrefix("2001:db8:80::/96") {
					t.Fatalf("replacement sourced destinations = %v, want [2001:db8:80::/96]", raw.Sourced.To)
				}
				if reflect.DeepEqual(want, first.WithSourcedOwn(last.Routes().Announce, last.Advertised())) {
					t.Fatal("sourced settings must differ even with the same final ownership")
				}
				if !reflect.DeepEqual(got.table.Sourced, raw.Sourced) {
					t.Errorf("sourced preflight received settings %+v, want %+v", got.table.Sourced, raw.Sourced)
				}
			}
			if !reflect.DeepEqual(got.table, want) {
				t.Errorf("sourced preflight received table %+v, want the final written table %+v", got.table, want)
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
	for _, tc := range []struct{ name, after string }{
		{name: "plain table", after: plainWaitTable},
		{name: "no table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, last := startAcrossKeyWait(t, sourcedWaitTable, tc.after, "labtun0")
			if !slices.Equal(got.calls, []string{"load", "reload", "node"}) || got.node == nil {
				t.Fatalf("keyless start reached %v, want one node after reload and no preflight", got.calls)
			}
			if table := last.Cap.Table; (table == nil) != (tc.after == "") || (table != nil && table.Sourced != nil) {
				t.Fatalf("wrong keyless replacement table %+v", table)
			}
			if got.node.Link.TUN != "labtun0" {
				t.Errorf("keyless node received tun %q, want labtun0", got.node.Link.TUN)
			}
			if a, want := got.node.Routes().Announced(), last.Routes().Announced(); !slices.Equal(a, want) {
				t.Errorf("keyless node received announcements %v, want %v", a, want)
			}
			if !reflect.DeepEqual(got.node.Cap.Table, last.Cap.Table) {
				t.Errorf("keyless node received table %+v, want %+v", got.node.Cap.Table, last.Cap.Table)
			}
			if written := got.node.WrittenTable(); !reflect.DeepEqual(written, last.Cap.Table) {
				t.Errorf("keyless written table %+v retained sourced state, want %+v", written, last.Cap.Table)
			}
		})
	}
}
