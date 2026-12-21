// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestDaemonRegistersReconcilerBeforeRun(t *testing.T) {
	claimNamespace(t)
	for _, tc := range []struct {
		name, caps string
	}{
		{"off", ""},
		{"none", "  exit:\n    fallback: uplink\n"},
		{"auto", "  exit:\n    default: auto\n    fallback: none\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := writeDaemon(t, tc.caps)
			checkInitialRegistration(t, f, false)
			checkInitialRegistration(t, f, true)
		})
	}
}

func checkInitialRegistration(t *testing.T, f *daemonFiles, down bool) {
	t.Helper()
	s := unforced(production)
	var built *kernel.Reconciler
	var calls int
	s.kernel = func(table kernel.Table, runtime kernel.Runtime, source kernel.RouteSource) (*kernel.Reconciler, error) {
		calls++
		r, err := production.kernel(table, runtime, source)
		if err == nil {
			built = r
			if !r.Enabled() {
				t.Error("the reconciler was already disabled at construction")
			}
		}
		return r, err
	}

	was := before(t)
	d, err := assemble(f.opts, s, make(chan struct{}))
	if err != nil {
		t.Fatalf("assembly with down=%t failed: %v", down, err)
	}
	defer closeRegistrationDaemon(t, f, d, was)
	if calls != 1 || d.routes == nil || d.routes != built {
		t.Fatalf("the kernel constructor ran %d times and the daemon kept its reconciler=%t", calls, d.routes != nil && d.routes == built)
	}
	if enabled := d.routes.Enabled(); enabled == down {
		t.Fatalf("after assembly with down=%t the reconciler has enabled=%t", down, enabled)
	}
	if stats := d.routes.Stats(); stats.At != (kernel.Stats{}).At || len(stats.Lookups) != 0 {
		t.Fatalf("before Run with down=%t the reconciler recorded a pass at %v with %d lookups", down, stats.At, len(stats.Lookups))
	}

	ctx := context.Background()
	if _, err := d.node.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
		t.Fatalf("the node refused to disable its reconciler with down=%t: %v", down, err)
	}
	if d.routes.Enabled() {
		t.Fatal("disabling the reconciler through the node left the daemon's reconciler enabled")
	}
	_, err = d.node.SetSubsystem(ctx, control.SubsystemReconciler, true)
	if down {
		if err == nil || d.routes.Enabled() {
			t.Fatalf("the down node must refuse to enable its reconciler, got enabled=%t and error %v", d.routes.Enabled(), err)
		}
		return
	}
	if err != nil || !d.routes.Enabled() {
		t.Fatalf("enabling the reconciler through the node gave enabled=%t and error %v", d.routes.Enabled(), err)
	}
	// The next assembly must read the flag left by this node.
	if _, err := d.node.Down(ctx); err != nil {
		t.Fatalf("taking the node down before restart failed: %v", err)
	}
}

func TestDaemonRegistersNoReconcilerWithoutTable(t *testing.T) {
	claimNamespace(t)
	f := writeDaemonFiles(t, "")
	body, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	node, _, ok := strings.Cut(string(body), "\ncap:\n")
	if !ok {
		t.Fatal("the node file has no cap section to omit")
	}
	if err := os.WriteFile(f.opts.configPath, []byte(node+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	s := unforced(production)
	s.kernel = func(table kernel.Table, runtime kernel.Runtime, source kernel.RouteSource) (*kernel.Reconciler, error) {
		t.Error("the daemon called the kernel constructor without cap.table")
		return production.kernel(table, runtime, source)
	}
	was := before(t)
	d, err := assemble(f.opts, s, make(chan struct{}))
	if err != nil {
		t.Fatalf("assembly without cap.table failed: %v", err)
	}
	defer closeRegistrationDaemon(t, f, d, was)
	if d.cfg.Cap.Table != nil || d.routes != nil {
		t.Fatal("the daemon has a table or reconciler despite the omitted cap.table")
	}
	_, err = d.node.SetSubsystem(context.Background(), control.SubsystemReconciler, false)
	if err == nil || !strings.Contains(err.Error(), "this node reconciles no routes") {
		t.Fatalf("disabling the reconciler without cap.table gave %v, want the no-routes refusal", err)
	}
}

func closeRegistrationDaemon(t *testing.T, f *daemonFiles, d *daemon, was beforeStart) {
	t.Helper()
	if d.close() {
		t.Error("closing the assembled daemon before Run failed")
	}
	leftNothing(t, f, was)
}
