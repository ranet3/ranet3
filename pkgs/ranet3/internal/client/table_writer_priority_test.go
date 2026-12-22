// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	admitPriorityWriters  = 2
	admitPriorityWatchdog = 5 * time.Second
)

func TestAdmitPriority(t *testing.T) {
	for _, op := range []string{"down", "disable", "stop", "contended stop"} {
		t.Run(op, func(t *testing.T) {
			var timeout <-chan struct{}
			if op == "contended stop" {
				// A stop blocked on reloadMu keeps the bubble clock from advancing.
				guard, cancel := context.WithTimeout(context.Background(), admitPriorityWatchdog)
				defer cancel()
				timeout = guard.Done()
			}
			synctest.Test(t, func(t *testing.T) {
				admitPriorityWhileDeleting(t, op, timeout)
			})
		})
	}
}

func admitPriorityWhileDeleting(t *testing.T, op string, timeout <-chan struct{}) {
	c := &Client{
		events:   events.New(),
		sessions: &sessionSet{hurrying: make(chan struct{})},
		running:  map[control.Subsystem]bool{control.SubsystemReconciler: true},
	}
	status := &control.ReloadStatus{}
	c.lateReload.Store(status)
	deleted := make(chan struct{})
	finish := sync.OnceFunc(func() { close(deleted) })
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	defer func() {
		cancel()
		finish()
		workers.Wait()
	}()

	c.passes = func() (context.Context, context.CancelFunc) {
		t.Error("writer started a pass wait")
		return context.WithCancel(context.Background())
	}
	var calls, releases, disables int
	c.SetReconciler(Reconciler{
		Reserve: func() (func(), <-chan struct{}, error) {
			calls++
			if calls > admitPriorityWriters+2 {
				return nil, nil, errors.New("unexpected reservation retry")
			}
			select {
			case <-deleted:
				return func() { releases++ }, nil, nil
			default:
				return nil, deleted, nil
			}
		},
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("writer offered a table")
			return nil, nil
		},
		Leave: func(<-chan error) bool {
			t.Error("writer withdrew a table")
			return false
		},
		Enable: func(_ context.Context, on bool) error {
			if on {
				t.Error("writer enabled the reconciler")
			}
			disables++
			return nil
		},
	})
	var down *time.Time
	if op == "down" {
		c.stateDir = t.TempDir()
		since := time.Now().UTC()
		if err := writeDownFlag(c.stateDir, since); err != nil {
			t.Fatal(err)
		}
		down = &since
		c.downSince.Store(down)
	}

	checkIdle := func() {
		t.Helper()
		if !c.reloadMu.TryLock() {
			t.Fatal("writer kept reloadMu")
		}
		defer c.reloadMu.Unlock()
		if !c.waitMu.TryLock() {
			t.Fatal("writer kept waitMu")
		}
		defer c.waitMu.Unlock()
		if c.waitCut != nil || c.yields != 0 {
			t.Fatalf("pass registered = %t, yields = %d", c.waitCut != nil, c.yields)
		}
		if c.downSince.Load() != down {
			t.Fatal("down state changed")
		}
		if c.pending != nil || c.lateReload.Load() != status || c.exitChange != 0 {
			t.Fatal("writer changed reload or exit state")
		}
	}

	results := make(chan error, admitPriorityWriters)
	start := func(want int) {
		t.Helper()
		workers.Go(func() {
			end := time.Now().Add(control.PassWait)
			release, err := c.admitTable(ctx, end, "reload", "reload again", errAskedLate)
			if err == nil {
				if c.reloadMu.TryLock() {
					t.Error("admission returned without reloadMu")
				}
				if release == nil {
					t.Error("admission returned no release")
				} else {
					release()
				}
				c.reloadMu.Unlock()
			} else if release != nil {
				t.Errorf("refusal returned a release with %v", err)
			}
			results <- err
		})
		synctest.Wait()
		checkIdle()
		if len(results) != 0 || calls != want || releases != 0 {
			t.Fatalf("during deletion got %d returns, %d reserve calls and %d releases, want only %d reserve calls",
				len(results), calls, releases, want)
		}
	}
	for i := range admitPriorityWriters {
		start(i + 1)
	}
	admitPriorityInterrupt(t, c, op, &workers, results, timeout)
	workers.Wait()
	checkIdle()
	if calls != admitPriorityWriters || releases != 0 {
		t.Fatalf("interrupted writers made %d reserve calls and %d releases", calls, releases)
	}
	if c.sessions.hurried != (op == "contended stop") {
		t.Fatalf("sessions hurried = %t", c.sessions.hurried)
	}
	if c.stopBegun.Load() != (op == "stop" || op == "contended stop") {
		t.Fatalf("stopping = %t", c.stopBegun.Load())
	}
	if op == "disable" {
		if disables != 1 || c.running[control.SubsystemReconciler] {
			t.Fatalf("disable calls = %d, reconciler running = %t", disables, c.running[control.SubsystemReconciler])
		}
	} else if disables != 0 {
		t.Fatalf("unexpected reconciler disables = %d", disables)
	}
	if c.stopBegun.Load() {
		return
	}

	start(admitPriorityWriters + 1)
	finish()
	workers.Wait()
	if err := <-results; err != nil {
		t.Fatalf("fresh writer failed: %v", err)
	}
	checkIdle()
	if calls != admitPriorityWriters+2 || releases != 1 {
		t.Fatalf("after deletion got %d reserve calls and %d releases", calls, releases)
	}
}

func admitPriorityInterrupt(t *testing.T, c *Client, op string, workers *sync.WaitGroup, results <-chan error, timeout <-chan struct{}) {
	t.Helper()
	switch op {
	case "down":
		if _, err := c.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
	case "disable":
		if _, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false); err != nil {
			t.Fatal(err)
		}
	case "stop":
		c.BeginStop()
	case "contended stop":
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		passes := c.passes
		c.passes = nil
		wait, done, late := c.passBudget(time.Now())
		c.passes = passes
		if late != nil {
			t.Fatal(late)
		}
		defer func() {
			done()
			c.waitMu.Lock()
			defer c.waitMu.Unlock()
			if c.waitCut != nil {
				t.Error("pass owner left its wait registered")
			}
		}()
		if wait.Err() != nil {
			t.Fatal("pass interrupted before stop")
		}
		workers.Go(c.BeginStop)
		select {
		case <-wait.Done():
			if cause := context.Cause(wait); cause != errYielded {
				t.Errorf("stop interrupted the pass with %v", cause)
			}
		case <-timeout:
			t.Fatal("stop did not interrupt the pass before taking reloadMu")
		}
	}

	if op != "contended stop" {
		synctest.Wait()
		if got := len(results); got != admitPriorityWriters {
			t.Fatalf("only %d writers woke before deletion finished", got)
		}
	}
	for range admitPriorityWriters {
		select {
		case err := <-results:
			if err == errYielded {
				continue
			}
			if c.stopBegun.Load() && err != nil && err.Error() == "control: this node is stopping, so it cannot reload" {
				continue
			}
			t.Errorf("writer returned %v during deletion", err)
		case <-timeout:
			t.Fatal("writer still waiting for deletion after interruption")
		}
	}
	if op == "contended stop" {
		c.waitMu.Lock()
		defer c.waitMu.Unlock()
		if c.yields != 1 || c.waitCut == nil {
			t.Errorf("before owner cleanup got %d yields, pass registered = %t", c.yields, c.waitCut != nil)
		}
	}
}
