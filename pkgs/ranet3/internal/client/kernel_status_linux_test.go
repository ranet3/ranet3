// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/kernel/kerneltest"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// ReconcilerOf hands the node a reconciler whose status counts the overlay prefixes a down's stop refuses, as the reconciler's own
// record does, and whose DropHold has the operator's stop that follows take them, the status counting 0 after it
func TestReconcilerOfCountsTheDownAndDropsItForTheOperatorsStop(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the reconciler's netlink writes need root on linux")
	}
	ns := netnstest.StartThread(t)
	overlay := []schema.Prefix{schema.MustPrefix("192.0.2.0/25"), schema.MustPrefix("3fff::/21")}
	var routes *kernel.Reconciler
	if err := ns.Do(func() (err error) {
		routes, err = kernel.New(kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}.Normalized(), kernel.Runtime{Interface: "lo", Overlay: overlay}, netstack.NewRouteTable())
		return err
	}); err != nil {
		t.Fatalf("build the reconciler: %v", err)
	}
	r := ReconcilerOf(routes)
	// a down's stop, before the first pass
	r.Enable(context.Background(), false)
	ctx, cancel := context.WithCancel(context.Background())
	runner := netnstest.JoinThread(t, ns.Path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runner.Do(func() error { return routes.Run(ctx) })
	}()
	t.Cleanup(func() { routes.DropHold(); cancel(); <-done })
	settled := func(held int) func() bool {
		return func() bool { stats := routes.Stats(); return !stats.At.IsZero() && stats.Held == held }
	}
	waitFor(t, convergeBudget, "the reconciler's own record to count the 2 overlay prefixes of the down set", settled(2))
	if got := r.Status().Held; got != 2 {
		t.Errorf("the down's status counts %d overlay prefixes refused, want the reconciler's 2", got)
	}
	if r.DropHold == nil {
		t.Fatal("ReconcilerOf left DropHold unset, so no operator's stop takes the down set")
	}
	r.DropHold()
	r.Enable(context.Background(), false)
	waitFor(t, convergeBudget, "the operator's stop after DropHold to leave the reconciler's own record counting 0 overlay prefixes", settled(0))
	if got := r.Status().Held; got != 0 {
		t.Errorf("the operator's stop's status counts %d overlay prefixes refused, want 0", got)
	}
	var dumped []kernel.DumpedRule
	if err := ns.Do(func() (err error) { dumped, err = kernel.DumpRules(); return err }); err != nil {
		t.Fatal(err)
	}
	if extra, _ := kerneltest.NotDownSet(dumped, nil); len(extra) != 0 {
		t.Errorf("the operator's stop left the rules %+v", extra)
	}
}

func TestReconcilerOfStatusNamesResolvers(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the reconciler's netlink writes need root on linux")
	}
	ns := netnstest.StartThread(t)
	c, _, _, _ := reloadOf(t, func(*config.Config) {})
	want := []control.KernelResolver{{Link: "uplink", Address: "203.0.113.53"}}
	runtime := c.KernelRuntime()
	runtime.Interface = "lo"
	runtime.Network = func() kernel.NetworkState { return kernel.NetworkState{} }
	runtime.Sessions = func() int { return 1 }
	runtime.Resolvers = func() ([]kernel.LinkResolver, error) {
		return []kernel.LinkResolver{{Link: "uplink", Address: netip.MustParseAddr("203.0.113.53")}}, nil
	}
	var routes *kernel.Reconciler
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}.WithMode(&kernel.ExitMode{Fallback: kernel.FallbackNone})
	if err := ns.Do(func() (err error) {
		routes, err = kernel.New(table, runtime, netstack.NewRouteTable())
		return err
	}); err != nil {
		t.Fatalf("build the reconciler: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runner := netnstest.JoinThread(t, ns.Path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := runner.Do(func() error { return routes.Run(ctx) }); err != nil {
			t.Errorf("run the reconciler: %v", err)
		}
	}()
	t.Cleanup(func() { routes.DropHold(); cancel(); <-done })
	c.SetReconciler(ReconcilerOf(routes))
	waitFor(t, convergeBudget, "the reconciler to record the fallback switch", func() bool {
		stats := routes.Stats()
		return stats.Exit != nil && stats.Exit.Fallback != nil
	})
	if got := c.Status().Kernel.Exit.Fallback.Resolvers; !reflect.DeepEqual(got, want) {
		t.Errorf("status names resolvers %v, want %v", got, want)
	}
}

// heldRoutes is a route source whose first Snapshot after hold, the read of the
// mesh's routes a running pass makes ahead of its writes, waits for release, so
// a test reads the node while the pass a start woke is under way
type heldRoutes struct {
	kernel.RouteSource
	mu      sync.Mutex
	hold    bool
	reached chan struct{}
	release chan struct{}
}

func (h *heldRoutes) Snapshot() []sadr.Route[*netstack.Peer] {
	h.mu.Lock()
	held := h.hold
	h.hold = false
	h.mu.Unlock()
	if held {
		close(h.reached)
		<-h.release
	}
	return h.RouteSource.Snapshot()
}

// enable reconciler after a stop under fallback none answers before its pass,
// and until that pass ends the switch the stop withdrew is still absent, so the
// status reads the reconciler starting and the Kernel row not ready, running and
// not disabled, the metrics keep the stopped pass's time, and once the pass has
// put the switch back the row reads ready
func TestStatusReadsAnEnableNotReadyUntilItsPassEnds(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the reconciler's netlink and nftables writes need root on linux")
	}
	ns := netnstest.StartThread(t)
	c, _, _, _ := reloadOf(t, func(*config.Config) {})
	runtime := c.KernelRuntime()
	runtime.Interface = "lo"
	runtime.Network = func() kernel.NetworkState { return kernel.NetworkState{} }
	runtime.Sessions = func() int { return 1 }
	runtime.Resolvers = func() ([]kernel.LinkResolver, error) { return nil, nil }
	source := &heldRoutes{RouteSource: netstack.NewRouteTable(), reached: make(chan struct{}), release: make(chan struct{})}
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}.WithMode(&kernel.ExitMode{Fallback: kernel.FallbackNone})
	var routes *kernel.Reconciler
	if err := ns.Do(func() (err error) {
		routes, err = kernel.New(table, runtime, source)
		return err
	}); err != nil {
		t.Fatalf("build the reconciler: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runner := netnstest.JoinThread(t, ns.Path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := runner.Do(func() error { return routes.Run(ctx) }); err != nil {
			t.Errorf("run the reconciler: %v", err)
		}
	}()
	release := sync.OnceFunc(func() { close(source.release) })
	t.Cleanup(func() { release(); routes.DropHold(); cancel(); <-done })
	c.SetReconciler(ReconcilerOf(routes))
	// ReadFallback lists the chains and then dumps each set apart, so a read
	// crossing a pass's write or delete of them can find a set gone between,
	// which a wait reads as not settled yet
	switchRead := func() (bool, error) {
		var read kernel.FallbackDebug
		err := ns.Do(func() (err error) { read, err = kernel.ReadFallback(); return err })
		return read.Held, err
	}
	held := func(want bool) bool {
		got, err := switchRead()
		return err == nil && got == want
	}
	ready := func() bool {
		row, _ := kernelRendered(c.Status())
		return strings.HasPrefix(row, "ready")
	}
	waitFor(t, convergeBudget, "the first pass to write the switch and read ready", func() bool { return held(true) && ready() })

	if _, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false); err != nil {
		t.Fatalf("disable reconciler: %v", err)
	}
	waitFor(t, convergeBudget, "the stop to withdraw the switch", func() bool { return held(false) && c.Status().Kernel.Disabled })

	source.mu.Lock()
	source.hold = true
	source.mu.Unlock()
	if _, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, true); err != nil {
		t.Fatalf("enable reconciler: %v", err)
	}
	select {
	case <-source.reached:
	case <-time.After(convergeBudget):
		t.Fatal("the enable woke no pass that reads the mesh's routes")
	}
	// no pass writes while this one is held, so the read is whole
	if got, err := switchRead(); err != nil || got {
		t.Fatalf("with the enable's pass held before its writes the switch read held %v, error %v, want withdrawn", got, err)
	}
	// the metrics keep the last pass that finished, the stopped one
	var scrape strings.Builder
	c.renderKernel(&scrape)
	if last := routes.Stats().At; last.IsZero() || !strings.Contains(scrape.String(), fmt.Sprintf("ranet3_kernel_pass_timestamp_seconds %d\n", last.Unix())) {
		t.Errorf("with the enable's pass under way the scrape read\n%s\nwant ranet3_kernel_pass_timestamp_seconds at the stopped pass's %v", scrape.String(), last)
	}
	status := c.Status()
	if row, note := kernelRendered(status); !strings.HasPrefix(row, "not ready,") || note != "no pass since it started" || !status.Kernel.Starting ||
		status.Kernel.Disabled || slices.Contains(status.Disabled, control.SubsystemReconciler) {
		t.Errorf("with the switch withdrawn and the enable's pass under way the status read Kernel %q with the note %q, kernel.starting %v, kernel.disabled %v and Disabled %v, want not ready, no pass since it started, true, false and no reconciler",
			row, note, status.Kernel.Starting, status.Kernel.Disabled, status.Disabled)
	}

	release()
	waitFor(t, convergeBudget, "the enable's pass to put the switch back and read ready", func() bool { return held(true) && ready() })
}
