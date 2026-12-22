// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	admitRetryVerbWait = 5 * time.Second
	admitRetryLeft     = time.Second
	admitRetryWatchdog = 2 * control.PassWait
)

func TestAdmitRetry(t *testing.T) {
	for _, name := range []string{"reserve", "second deletion", "pending", "cancel", "deadline", "priority", "already counted"} {
		t.Run(name, func(t *testing.T) { admitRetry(t, name) })
	}
}

func admitRetry(t *testing.T, name string) {
	c := new(Client)
	c.passes = func() (context.Context, context.CancelFunc) {
		t.Error("admission started a pass wait")
		return context.WithCancel(context.Background())
	}
	asked := time.Now()
	end, late := asked.Add(control.PassWait), errAskedLate
	if name == "deadline" {
		asked = asked.Add(admitRetryLeft - admitRetryVerbWait)
		end, late = asked.Add(admitRetryVerbWait), errors.New("too late to change the exit")
	}
	waiting, yields := 1, 0
	var want error
	switch name {
	case "already counted":
		waiting, yields = 0, 1
		c.waitMu.Lock()
		c.yields++
		c.waitMu.Unlock()
		want = errYielded
	case "priority":
		waiting = 2
	}

	fresh, releases := 0, 0
	write := func(ctx context.Context) error {
		release, err := c.admitTable(ctx, end, "reload", "reload again", late)
		if err != nil {
			if release != nil {
				t.Error("refusal returned a reservation")
			}
			return err
		}
		if c.reloadMu.TryLock() {
			t.Error("admission returned without reloadMu")
		}
		defer c.reloadMu.Unlock()
		if releases != 0 {
			t.Error("admission already released the reservation")
		}
		if release == nil {
			t.Error("admission returned no release")
		} else {
			release()
		}
		return nil
	}

	var pending *pendingReload
	wantFresh, wantReleases := 0, 0
	results := admitRetryWriters(t, c, waiting, write, func(cancel context.CancelCauseFunc) {
		switch name {
		case "reserve", "second deletion":
			wantFresh, wantReleases = 1, 1
			if name == "second deletion" {
				wantFresh++
			}
			r := c.reconcilerNow()
			r.Reserve = func() (func(), <-chan struct{}, error) {
				fresh++
				if c.reloadMu.TryLock() {
					c.reloadMu.Unlock()
					t.Error("retry called Reserve without reloadMu")
				}
				if name == "second deletion" && fresh == 1 {
					done := make(chan struct{})
					close(done)
					return nil, done, nil
				}
				return func() { releases++ }, nil, nil
			}
			c.SetReconciler(r)
		case "pending":
			pending = &pendingReload{run: &reloadRun{path: "next", asked: asked.UTC()}}
			c.pending = pending
			want = c.refuseWhilePending("reload again")
		case "cancel":
			want = errors.New("caller withdrew the request")
			cancel(want)
		case "deadline":
			<-time.After(time.Until(end))
			want = late
		case "priority":
			c.waitMu.Lock()
			defer c.waitMu.Unlock()
			c.yields++
			c.wakeTableWriters()
			c.yields--
			want = errYielded
		}
	})
	for i, err := range results {
		match := err == want
		if pending != nil {
			match = err != nil && err.Error() == want.Error()
		}
		if !match || errors.Is(err, errReloadPending) {
			t.Errorf("writer %d returned %v, want %v", i, err, want)
		}
	}
	if fresh != wantFresh || releases != wantReleases {
		t.Errorf("new reserve calls and releases = %d and %d, want %d and %d", fresh, releases, wantFresh, wantReleases)
	}
	admitRetryCheck(t, c, pending, yields)
}

func admitRetryWriters(t *testing.T, c *Client, waiting int,
	write func(context.Context) error, change func(context.CancelCauseFunc),
) []error {
	t.Helper()
	ready := make(chan struct{})
	deleted := make(chan struct{})
	calls := 0
	c.SetReconciler(Reconciler{
		Reserve: func() (func(), <-chan struct{}, error) {
			calls++
			if calls > waiting {
				return nil, nil, errors.New("unexpected reservation")
			}
			if calls == waiting {
				close(ready)
			}
			return nil, deleted, nil
		},
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("admission offered a table")
			return nil, nil
		},
	})
	defer func() {
		if calls != waiting {
			t.Errorf("initial reconciler got %d calls, want %d", calls, waiting)
		}
	}()
	if waiting == 0 {
		return []error{write(context.Background())}
	}

	watch, stop := context.WithTimeout(context.Background(), admitRetryWatchdog)
	defer stop()
	ctx, cancel := context.WithCancelCause(watch)
	results := make([]error, waiting)
	var group sync.WaitGroup
	for i := range results {
		group.Go(func() { results[i] = write(ctx) })
	}
	defer func() {
		cancel(nil)
		close(deleted)
		group.Wait()
	}()

	select {
	case <-ready:
	case <-watch.Done():
		t.Fatal("writers did not reach the deletion")
	}
	func() {
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		// Each writer must receive completion before it can see the change.
		for range waiting {
			select {
			case deleted <- struct{}{}:
			case <-watch.Done():
				t.Fatal("writer did not take completion outside reloadMu")
			}
		}
		change(cancel)
	}()
	group.Wait()
	return results
}

func admitRetryCheck(t *testing.T, c *Client, pending *pendingReload, yields int) {
	t.Helper()
	if !c.reloadMu.TryLock() {
		t.Fatal("writer kept reloadMu")
	}
	defer c.reloadMu.Unlock()
	if !c.waitMu.TryLock() {
		t.Fatal("writer kept waitMu")
	}
	defer c.waitMu.Unlock()
	if c.waitCut != nil || c.yields != yields {
		t.Errorf("pass wait registered = %t, yields = %d, want false and %d", c.waitCut != nil, c.yields, yields)
	}
	if c.pending != pending || c.lateReload.Load() != nil || c.exitChange != 0 {
		t.Error("writer changed reload or exit state")
	}
}
