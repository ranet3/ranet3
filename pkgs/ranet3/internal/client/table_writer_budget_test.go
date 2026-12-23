// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

type admitBudgetCase struct {
	name, stopping, pending string
	wait                    time.Duration
	late, cause             error
}

func TestAdmitBudget(t *testing.T) {
	const verbWait = 5 * time.Second
	verbLate := errors.New("the exit change waited 5 seconds")
	withdrawn := errors.New("the caller withdrew the exit change")
	for _, test := range []admitBudgetCase{
		{"reload", "reload", "reload again", control.PassWait, errAskedLate, nil},
		{"verb", "change exit", "change exit again", verbWait, verbLate, nil},
		{"cancellation", "change exit", "change exit again", verbWait, verbLate, withdrawn},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { admitBudgetWait(t, test) })
		})
	}
}

func admitBudgetWait(t *testing.T, test admitBudgetCase) {
	const (
		beforeEntry = time.Second
		firstWait   = 2 * time.Second
		tick        = time.Nanosecond
		change      = 7
	)
	first, second := make(chan struct{}), make(chan struct{})
	finishFirst := sync.OnceFunc(func() { close(first) })
	finishSecond := sync.OnceFunc(func() { close(second) })

	c := &Client{exitChange: change}
	requested := c.requested
	previous := control.ReloadStatus{Path: "previous", Since: time.Now()}
	status := previous
	c.lateReload.Store(&status)
	c.passes = func() (context.Context, context.CancelFunc) {
		t.Error("admission started a pass wait")
		return context.WithCancel(context.Background())
	}
	checkCallback := func() {
		t.Helper()
		if c.reloadMu.TryLock() {
			c.reloadMu.Unlock()
			t.Error("reservation callback ran without reloadMu")
		}
		if c.waitMu.TryLock() {
			c.waitMu.Unlock()
		} else {
			t.Error("reservation callback ran under waitMu")
		}
	}
	var calls, releases int
	c.SetReconciler(Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("admission offered a table")
			return nil, nil
		},
		Reserve: func() (func(), <-chan struct{}, error) {
			checkCallback()
			calls++
			switch calls {
			case 1:
				return nil, first, nil
			case 2:
				return nil, second, nil
			}
			return func() {
				checkCallback()
				releases++
			}, nil, nil
		},
	})

	check := func(wantCalls, wantReleases int) {
		t.Helper()
		if !c.reloadMu.TryLock() {
			t.Fatal("admission held reloadMu")
		}
		defer c.reloadMu.Unlock()
		if !c.waitMu.TryLock() {
			t.Fatal("admission held waitMu")
		}
		defer c.waitMu.Unlock()
		if calls != wantCalls || releases != wantReleases {
			t.Fatalf("got %d Reserve calls and %d releases, want %d and %d", calls, releases, wantCalls, wantReleases)
		}
		if c.waitCut != nil || c.yields != 0 || c.passes == nil {
			t.Error("admission changed the pass wait")
		}
		if c.pending != nil || c.lateReload.Load() != &status || !reflect.DeepEqual(status, previous) {
			t.Error("admission changed the reload state")
		}
		if c.stopBegun.Load() {
			t.Error("admission marked the client as stopping")
		}
		if c.exitChange != change || !reflect.DeepEqual(c.requested, requested) {
			t.Error("admission changed the requested exit")
		}
	}

	admit := func(ctx context.Context, end time.Time) error {
		release, err := c.admitTable(ctx, end, test.stopping, test.pending, test.late)
		if err != nil {
			if release == nil {
				return err
			}
			t.Errorf("refusal returned a release with %v", err)
		}
		if c.reloadMu.TryLock() {
			t.Error("admission returned without reloadMu")
		}
		defer c.reloadMu.Unlock()
		if releases != 0 {
			t.Error("admission already released the reservation")
		}
		if release == nil {
			t.Error("admission succeeded without a release")
		} else {
			release()
		}
		return err
	}

	ctx := context.Background()
	var cancel context.CancelCauseFunc
	if test.cause != nil {
		ctx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
	}
	asked := time.Now()
	end := asked.Add(test.wait)
	<-time.After(beforeEntry)
	var worker sync.WaitGroup
	type answer struct {
		err error
		at  time.Time
	}
	var returned atomic.Pointer[answer]
	worker.Go(func() {
		err := admit(ctx, end)
		returned.Store(&answer{err, time.Now()})
	})
	defer worker.Wait()
	defer finishSecond()
	defer finishFirst()

	stalled := func(attempt int) {
		t.Helper()
		synctest.Wait()
		if got := returned.Load(); got != nil {
			t.Fatalf("admission returned %v during deletion %d after %v", got.err, attempt, got.at.Sub(asked))
		}
		check(attempt, 0)
	}
	stalled(1)
	<-time.After(firstWait)
	stalled(1)
	finishFirst()
	stalled(2)

	// the deletion outlasts the wait, and no command before this one
	want, when := errClearLate, end
	if test.cause != nil {
		want, when = test.cause, time.Now()
		cancel(test.cause)
	} else {
		<-time.After(time.Until(end) - tick)
		stalled(2)
		<-time.After(tick)
	}
	synctest.Wait()
	got := returned.Load()
	if got == nil {
		t.Fatalf("still waiting for deletion after %v", want)
	}
	if got.err != want || !got.at.Equal(when) {
		t.Fatalf("admission returned %v after %v, want %v after %v", got.err, got.at.Sub(asked), want, when.Sub(asked))
	}
	check(2, 0)

	finishSecond()
	if err := admit(context.Background(), time.Now().Add(test.wait)); err != nil {
		t.Fatalf("next admission failed with %v", err)
	}
	check(3, 1)
}
