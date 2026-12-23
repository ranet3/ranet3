// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestDaemonAssemblesSourcedExitAfterKeyWait(t *testing.T) {
	claimNamespace(t)
	const firstTUN = "  tun: labtun1\n"
	const finalTUN = "  tun: " + daemonTUN + "\n"
	const firstRoute = "  route:\n    announce: [3fff:a::/36]\n"
	const finalRoute = "  route:\n    announce: [203.0.113.10/32, 3fff:a::10/128]\n"
	const sourced = "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"

	f := writeDaemon(t, firstRoute)
	rewrite(t, f.opts.configPath, finalTUN, firstTUN)
	key := filepath.Join(filepath.Dir(f.opts.configPath), "key.pem")
	if err := os.Rename(key, key+".waiting"); err != nil {
		t.Fatal(err)
	}

	logged := logTo(t)
	asked := make(chan struct{})
	var calls []string
	var first, last *config.Config
	var preflight, kernelInput kernel.Table
	s := unforced(production)
	s.load = func(path string) (*config.Config, error) {
		if first == nil {
			calls = append(calls, "load")
			cfg, err := production.load(path)
			first = cfg
			return cfg, err
		}
		calls = append(calls, "reload")
		if began, ended := waitLines(logged, "auth.keys"); began != 1 || ended != 0 {
			t.Errorf("replacement outside the key wait, saw %d starts and %d ends", began, ended)
		}
		rewrite(t, path, firstTUN, finalTUN, firstRoute, sourced+leafCaps+finalRoute)
		if err := os.Rename(key+".waiting", key); err != nil {
			t.Errorf("restoring the key failed with %v", err)
			close(asked)
			return nil, err
		}
		cfg, err := production.load(path)
		last = cfg
		return cfg, err
	}
	s.preflight = func(table kernel.Table, announced []netip.Prefix, tun string) error {
		calls = append(calls, "preflight")
		preflight = table
		if tun != daemonTUN {
			t.Errorf("replacement preflight received tun %q, want %q", tun, daemonTUN)
		}
		if last == nil || !slices.Equal(announced, last.Routes().Announced()) {
			t.Errorf("replacement preflight missed the final announcements, got %v", announced)
		}
		if _, err := net.InterfaceByName(daemonTUN); err == nil {
			t.Error("the final tun already existed at sourced preflight")
		}
		return production.preflight(table, announced, tun)
	}
	s.kernel = func(table kernel.Table, runtime kernel.Runtime, routes kernel.RouteSource) (*kernel.Reconciler, error) {
		calls = append(calls, "kernel")
		kernelInput = table
		if _, err := net.InterfaceByName(daemonTUN); err != nil {
			t.Errorf("the final tun was missing at kernel construction (%v)", err)
		}
		return production.kernel(table, runtime, routes)
	}

	was := before(t)
	defer leftNothing(t, f, was)
	d, err := assemble(f.opts, s, asked)
	if err != nil {
		t.Fatalf("assembly after the key wait failed during %v (%v)", calls, err)
	}
	defer func() {
		if d.close() {
			t.Error("closing the replacement daemon before Run failed")
		}
		if n := f.dials.Load(); n != 0 {
			t.Errorf("the replacement daemon sent its peer %d datagrams before Run", n)
		}
	}()

	if !slices.Equal(calls, []string{"load", "reload", "preflight", "kernel"}) {
		t.Fatalf("replacement assembly took steps %v, want load, reload, preflight and kernel", calls)
	}
	if began, ended := waitLines(logged, "auth.keys"); began != 1 || ended != 1 {
		t.Errorf("the key wait began %d times and ended %d times, want one of each", began, ended)
	}
	if first.Link.TUN != "labtun1" || first.Cap.Table == nil || first.Cap.Table.Sourced != nil || first.Cap.Exit != nil {
		t.Fatal("the first load must have a different tun, a plain table and no exit")
	}
	if last == nil || d.cfg != last || last.Link.TUN != daemonTUN || d.node == nil || d.routes == nil {
		t.Fatal("the replacement did not reach a complete daemon with the final tun and reconciler")
	}
	if exit := last.Cap.Exit; exit == nil || exit.Default == nil || *exit.Default != "auto" || exit.Fallback == nil || *exit.Fallback != "none" {
		t.Fatal("the replacement must select auto with fallback none")
	}
	raw := last.Cap.Table
	if raw == nil || raw.Sourced == nil || len(first.Routes().Announced()) == 0 || len(last.Routes().Announced()) == 0 {
		t.Fatal("the replacement needs a sourced table and both files must announce routes")
	}
	written := raw.WithSourcedOwn(last.Routes().Announce, last.Advertised())
	stale := raw.WithSourcedOwn(first.Routes().Announce, first.Advertised())
	var empty config.Config
	unowned := raw.WithSourcedOwn(empty.Routes().Announce, last.Advertised())
	if reflect.DeepEqual(written, *raw) || reflect.DeepEqual(written, stale) || reflect.DeepEqual(written, unowned) {
		t.Fatal("the final sourced ownership must differ from initial and missing ownership")
	}
	if !reflect.DeepEqual(preflight, written) {
		t.Errorf("replacement preflight received table %+v, want the final written table %+v", preflight, written)
	}

	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	want := written.WithExit(mode, netip.Addr{}, nil, false, 1)
	requested, err := d.node.StartupTable()
	if err != nil {
		t.Fatalf("reading the replacement node's startup table failed (%v)", err)
	}
	if requested == nil || !reflect.DeepEqual(*requested, want) {
		t.Errorf("the replacement node requested table %+v, want %+v", requested, want)
	}
	if reflect.DeepEqual(kernelInput, written) {
		t.Error("kernel construction received the unstamped written table after the key wait")
	} else if reflect.DeepEqual(kernelInput, written.WithMode(mode)) {
		t.Error("kernel construction received auto without the initial change after the key wait")
	} else if !reflect.DeepEqual(kernelInput, want) {
		t.Errorf("kernel construction after the key wait received table %+v, want %+v", kernelInput, want)
	}
	if !d.initialSourced || !d.initialRefusal {
		t.Errorf("first pass after the key wait captured sourced=%t and refusal=%t, want both true", d.initialSourced, d.initialRefusal)
	}
}
