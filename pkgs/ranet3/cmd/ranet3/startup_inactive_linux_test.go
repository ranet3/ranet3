// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"log/slog"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// The whole test process must start in an empty network namespace under unshare -rn.
func TestDaemonStartsWithTheFirstPassHeldWhenNoExitIsChosen(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, `
  exit: {}
`)
	logged := &lockedLog{}
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(logged, nil)))
	var bus atomic.Pointer[events.Bus]
	s, asked, release := held(t, &bus)

	// The first read of Sessions closes asked after both constructors return.
	var (
		loaded *config.Config
		node   *client.Client
		input  kernel.Table
		routes *kernel.Reconciler
		prompt <-chan time.Time
	)
	newNode := s.node
	s.node = func(cfg *config.Config, dir string, b *events.Bus) (*client.Client, error) {
		loaded = cfg
		var err error
		node, err = newNode(cfg, dir, b)
		return node, err
	}
	newKernel := s.kernel
	s.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
		input = table
		var err error
		routes, err = newKernel(table, rt, src)
		// A start after the daemon's own wait expires must not count.
		prompt = time.After(daemonPrompt)
		return routes, err
	}

	code := runAsync(f, s)
	t.Cleanup(func() {
		if code != nil {
			if got := exited(t, code); got != 0 {
				t.Errorf("the inactive daemon exited %d after SIGTERM", got)
			}
		}
		if n := strings.Count(logged.String(), "no exit is chosen"); n != 1 {
			t.Errorf("the inactive daemon logged %d times that no exit is chosen, want once", n)
		}
	})
	defer func() {
		release()
		if code == nil {
			return
		}
		select {
		case got := <-code:
			code = nil
			t.Errorf("the inactive daemon exited %d before SIGTERM", got)
		default:
			signalSelf(t, syscall.SIGTERM)
		}
	}()

	await := func(done <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-done:
		case got := <-code:
			code = nil
			t.Fatalf("the inactive daemon exited %d before %s", got, what)
		case <-time.After(daemonSettle):
			t.Fatalf("the inactive daemon did not reach %s", what)
		}
	}
	await(asked, "the first read of sessions")
	if loaded == nil || loaded.Cap.Table == nil || loaded.Cap.Table.Sourced != nil {
		t.Fatal("the inactive start needs an unsourced table")
	}
	if exit := loaded.Cap.Exit; exit == nil || exit.Default != nil || exit.Fallback != nil {
		t.Fatal("the loaded exit block must omit default and fallback")
	}
	if node == nil || routes == nil {
		t.Fatal("the inactive start needs both the node and its reconciler")
	}
	want := loaded.Cap.Table.WithExit(nil, netip.Addr{}, nil, false, 1)
	if reflect.DeepEqual(input, *loaded.Cap.Table) {
		t.Error("the inactive reconciler received the written table unchanged")
	} else if !reflect.DeepEqual(input, want) {
		t.Error("the inactive reconciler needs change 1 with no mode, no path and the mesh's defaults, as without cap.exit")
	}
	const idle = `no exit is chosen, host traffic leaves by its uplink, what it sends from an overlay address can leave by the exit the mesh selects, and fallback holds nothing until an exit is chosen (run ranet3 exit use or set default to choose one)`
	if !strings.Contains(logged.String(), " level=INFO msg="+strconv.Quote(idle)+"\n") {
		t.Error("the exact line that no exit is chosen was missing at startup")
	}

	first := routes.FirstPass()
	if first == nil {
		t.Fatal("the inactive reconciler has no first pass channel")
	}
	for {
		dials := f.dials.Load()
		started := dials > 0 && recorded(&bus, "daemon.started") > 0
		select {
		case <-prompt:
			t.Fatalf("with the first pass held the inactive daemon recorded %d starts and sent %d datagrams", recorded(&bus, "daemon.started"), dials)
		default:
		}
		if started {
			break
		}
		runtime.Gosched()
	}

	check := func(when string) {
		t.Helper()
		if steering := node.Mesh.Steering(); steering.RefusesDefault() || steering.Default() != nil {
			t.Errorf("the tun does not follow the mesh %s", when)
		}
		if table := routes.Table(); table.Sourced != nil || table.Mode() != nil {
			t.Errorf("the inactive reconciler has sourced routing or an exit mode %s", when)
		}
		if state, err := kernel.ReadFallback(); err != nil {
			t.Fatalf("reading the kill switch %s failed with %v", when, err)
		} else if state.Held {
			t.Errorf("the kill switch is held %s", when)
		}
	}
	check("during the first pass")
	select {
	case <-first:
		t.Fatal("the first pass ended with its session read held")
	default:
	}
	release()
	await(first, "the end of the released first pass")
	if err := routes.FirstPassError(); err != nil {
		t.Fatalf("the inactive first pass failed with %v", err)
	}
	if !routes.Enabled() {
		t.Fatal("the inactive reconciler completed its first pass disabled")
	}
	check("after the first pass")
}
