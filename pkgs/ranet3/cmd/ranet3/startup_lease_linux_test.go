// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

type startupLeaseExit struct {
	budgetedExit
	closes   int
	closeErr error
}

func (e *startupLeaseExit) Close() error {
	e.closes++
	e.closeErr = e.budgetedExit.Close()
	return e.closeErr
}

func TestAssembleClosesEverythingWhenSetExitRefusesTheLease(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, exitCaps)
	var owner client.Client
	t.Cleanup(owner.ExitStopped)
	if _, err := owner.GivenMemoryLimit(); err != nil {
		t.Fatalf("reserving the memory limit before assembly failed with %v", err)
	}

	s := unforced(production)
	var calls []string
	var node *client.Client
	var exit *startupLeaseExit
	s.node = func(cfg *config.Config, dir string, bus *events.Bus) (*client.Client, error) {
		calls = append(calls, "node")
		n, err := production.node(cfg, dir, bus)
		node = n
		return n, err
	}
	s.border = func(b *egress.Border, rt egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
		calls = append(calls, "border")
		return production.border(b, rt)
	}
	s.exit = func(cfg *config.Config, n *client.Client, bus *events.Bus) (egress.Exit, error) {
		calls = append(calls, "exit")
		x, err := production.exit(cfg, n, bus)
		if err != nil || x == nil {
			return x, err
		}
		if n != node {
			t.Error("the Linux exit was built for a different node")
		}
		exit = &startupLeaseExit{budgetedExit: budgetedExit{Exit: x, limit: 3 << 30}}
		return exit, nil
	}
	s.kernel = func(table kernel.Table, rt kernel.Runtime, source kernel.RouteSource) (*kernel.Reconciler, error) {
		calls = append(calls, "kernel")
		routes, err := production.kernel(table, rt, source)
		if err != nil || routes == nil {
			t.Errorf("kernel construction failed before SetExit with error %v", err)
		}
		return routes, err
	}

	was := before(t)
	d, err := assemble(f.opts, s, make(chan struct{}))
	if d != nil {
		t.Error("assemble returned a daemon with the memory limit already leased")
		d.close()
	}
	if want := []string{"node", "border", "exit", "kernel"}; !slices.Equal(calls, want) {
		t.Errorf("constructors before the lease refusal were %v, want %v", calls, want)
	}
	if !errors.Is(err, client.ErrMemoryLimitLeased) {
		t.Errorf("assemble returned %v, want the SetExit memory lease refusal", err)
	}
	leftNothing(t, f, was)
	if sent := f.dials.Load(); sent != 0 {
		t.Errorf("the refused daemon sent its peer %d datagrams", sent)
	}
	if node == nil || exit == nil {
		t.Fatal("assembly stopped before building the node and its budgeted exit")
	}
	if exit.closes != 1 || exit.closeErr != nil {
		t.Errorf("the Linux exit closed %d times with error %v, want one successful close", exit.closes, exit.closeErr)
	}
	// SetReconciler stores the registration even on an idle node and Close leaves it in place.
	if r := reflect.ValueOf(node).Elem().FieldByName("reconciler"); !r.IsValid() {
		t.Error("cannot check the refused node's reconciler registration")
	} else if !r.IsZero() {
		t.Error("the node registered the reconciler despite the SetExit refusal")
	}

	var next client.Client
	t.Cleanup(next.ExitStopped)
	if _, err := next.GivenMemoryLimit(); !errors.Is(err, client.ErrMemoryLimitLeased) {
		t.Fatalf("lease request after daemon cleanup returned %v while the original owner still held it", err)
	}
	owner.ExitStopped()
	if _, err := next.GivenMemoryLimit(); err != nil {
		t.Fatalf("lease request after the original owner stopped returned %v", err)
	}
}
