// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func admitClaimLocked(t *testing.T, c *Client) int {
	t.Helper()
	if c.reloadMu.TryLock() {
		c.reloadMu.Unlock()
		t.Fatal("reloadMu is free")
	}
	if !c.waitMu.TryLock() {
		t.Fatal("waitMu is held")
	}
	defer c.waitMu.Unlock()
	if c.waitCut != nil || c.passes != nil {
		t.Error("admission registered a pass wait")
	}
	return c.yields
}

func admitClaimSuccess(t *testing.T, c *Client, held func()) {
	t.Helper()
	release, err := c.admitTable(context.Background(), time.Now().Add(control.PassWait), "reload", "reload again", errAskedLate)
	if err != nil {
		t.Fatal(err)
	}
	if admitClaimLocked(t, c) != 0 {
		t.Error("admission counted a priority caller")
	}
	if release == nil {
		c.reloadMu.Unlock()
		t.Fatal("admission returned no release")
	}
	defer func() {
		release()
		admitClaimLocked(t, c)
		c.reloadMu.Unlock()
	}()
	if c.pending != nil {
		t.Error("admission left a pending reload")
	}
	if held != nil {
		held()
	}
}

func admitClaimRefused(t *testing.T, c *Client, release func(), err error) int {
	t.Helper()
	if err == nil || errors.Is(err, errReloadPending) {
		t.Fatalf("admission returned %v, want a refusal", err)
	}
	if !c.reloadMu.TryLock() {
		t.Fatal("refusal kept reloadMu")
	}
	defer c.reloadMu.Unlock()
	if release != nil {
		t.Error("refusal returned a release")
		release()
	}
	return admitClaimLocked(t, c)
}

func TestAdmitClaimReconciler(t *testing.T) {
	var routes kernel.Reconciler
	r := ReconcilerOf(&routes)
	if r.Table == nil || r.Reserve == nil {
		t.Fatal("ReconcilerOf omitted Table or Reserve")
	}
	var owner, next Client
	owner.SetReconciler(r)
	next.SetReconciler(r)
	busy := func() error {
		t.Helper()
		release, wait, err := routes.ReserveTable()
		if release != nil {
			release()
		}
		if release != nil || wait != nil || err == nil {
			t.Fatalf("nested ReserveTable returned release %t, wait %t, error %v", release != nil, wait != nil, err)
		}
		return err
	}
	admitClaimSuccess(t, &owner, func() {
		want := busy()
		release, err := next.admitTable(context.Background(), time.Now().Add(control.PassWait), "reload", "reload again", errAskedLate)
		admitClaimRefused(t, &next, release, err)
		if err.Error() != want.Error() {
			t.Errorf("second writer got %v, want %v", err, want)
		}
		busy()
	})
	admitClaimSuccess(t, &next, func() { busy() })
}

func admitClaimTable(t *testing.T) Reconciler {
	return Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("admission offered a table")
			return nil, nil
		},
	}
}

func TestAdmitClaimWithoutReserve(t *testing.T) {
	var c Client
	admitClaimSuccess(t, &c, nil)
	c.SetReconciler(admitClaimTable(t))
	admitClaimSuccess(t, &c, nil)
}

func TestAdmitClaimReloadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Client
		end := time.Now().Add(control.PassWait)
		<-time.After(control.PassWait)
		release, err := c.admitTable(context.Background(), end, "reload", "reload again", errAskedLate)
		admitClaimRefused(t, &c, release, err)
		if err != errAskedLate {
			t.Errorf("got %v, want %v", err, errAskedLate)
		}
	})
}

type admitClaimInterrupt func(*Client, context.CancelCauseFunc) error

const (
	admitClaimWait     = 5 * time.Second
	admitClaimStopping = "change the exit"
	admitClaimPending  = "choose another exit"
)

func TestAdmitClaimRefusal(t *testing.T) {
	late := errors.New("exit change requested too late")
	cause := errors.New("caller withdrew the request")
	expire := func(*Client, context.CancelCauseFunc) error {
		<-time.After(admitClaimWait)
		return late
	}
	withdraw := func(_ *Client, cancel context.CancelCauseFunc) error {
		cancel(cause)
		return cause
	}
	stop := func(c *Client, _ context.CancelCauseFunc) error {
		c.MarkStopping()
		return c.refuseWhileStopping(admitClaimStopping)
	}
	hold := func(c *Client, _ context.CancelCauseFunc) error {
		c.pending = &pendingReload{run: &reloadRun{path: "example", asked: time.Now().UTC()}}
		return c.refuseWhilePending(admitClaimPending)
	}
	priority := func(c *Client, _ context.CancelCauseFunc) error {
		c.waitMu.Lock()
		c.yields++
		c.waitMu.Unlock()
		return nil
	}
	for _, test := range []struct {
		name       string
		before     admitClaimInterrupt
		reserveErr error
	}{
		{name: "already late", before: expire},
		{name: "already canceled", before: withdraw},
		{name: "already stopping", before: stop},
		{name: "pending reload", before: hold},
		{name: "reserve failed", reserveErr: kernel.ErrStopping},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				admitClaimCheck(t, test.before, test.reserveErr, late)
			})
		})
	}
	// A writer that waits for no deletion is admitted by the checks ahead of its reservation.
	for name, during := range map[string]admitClaimInterrupt{
		"deadline during reserve": expire,
		"canceled during reserve": withdraw,
		"marked during reserve":   stop,
		"priority during reserve": priority,
		"priority ahead of it":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var c Client
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				releases := 0
				if during == nil {
					_ = priority(&c, cancel)
				}
				r := admitClaimTable(t)
				r.Reserve = func() (func(), <-chan struct{}, error) {
					if during != nil {
						_ = during(&c, cancel)
					}
					return func() { releases++ }, nil, nil
				}
				c.SetReconciler(r)
				release, err := c.admitTable(ctx, time.Now().Add(admitClaimWait), admitClaimStopping, admitClaimPending, late)
				if err != nil || release == nil || releases != 0 {
					t.Fatalf("admission returned release %t and %v after %d releases", release != nil, err, releases)
				}
				admitClaimLocked(t, &c)
				release()
				c.reloadMu.Unlock()
			})
		})
	}
}

func admitClaimCheck(t *testing.T, before admitClaimInterrupt, reserveErr, late error) {
	var c Client
	const change = 1
	c.exitChange = change
	status := &control.ReloadStatus{Path: "previous"}
	c.lateReload.Store(status)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	end := time.Now().Add(admitClaimWait)
	want := reserveErr
	var stopped bool
	if before != nil {
		c.reloadMu.Lock()
		want = before(&c, cancel)
		stopped = c.stopBegun.Load()
		c.reloadMu.Unlock()
	}
	held := c.pending
	var calls, releases int
	fresh := false
	r := admitClaimTable(t)
	r.Reserve = func() (func(), <-chan struct{}, error) {
		admitClaimLocked(t, &c)
		calls++
		if !fresh {
			if before != nil || calls > 1 {
				t.Fatal("unexpected Reserve call")
			}
			return nil, nil, reserveErr
		}
		return func() {
			admitClaimLocked(t, &c)
			releases++
		}, nil, nil
	}
	c.SetReconciler(r)
	release, err := c.admitTable(ctx, end, admitClaimStopping, admitClaimPending, late)
	yields := admitClaimRefused(t, &c, release, err)
	if before == nil && calls != 1 {
		t.Fatalf("got %d Reserve calls, want 1", calls)
	}
	if c.pending != held || c.lateReload.Load() != status || c.exitChange != change {
		t.Error("refusal changed reload or exit state")
	}
	if c.stopBegun.Load() != stopped || yields != 0 {
		t.Error("refusal changed stop or priority state")
	}
	if stopped || held != nil {
		if err.Error() != want.Error() {
			t.Errorf("got %v, want %v", err, want)
		}
		return
	}
	if err != want {
		t.Errorf("got %v, want %v", err, want)
	}
	fresh = true
	calls, releases = 0, 0
	admitClaimSuccess(t, &c, func() {
		if calls != 1 || releases != 0 {
			t.Errorf("while admitted got %d calls and %d releases, want 1 and 0", calls, releases)
		}
	})
	if releases != 1 {
		t.Errorf("got %d releases after success, want 1", releases)
	}
	if c.lateReload.Load() != status || c.exitChange != change {
		t.Error("admission changed reload or exit state")
	}
}
