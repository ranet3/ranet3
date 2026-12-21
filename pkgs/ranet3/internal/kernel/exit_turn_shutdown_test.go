// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

type turnShutdownCase struct {
	name   string
	first  bool
	adopt  bool
	waiter bool
}

func TestExitTurnShutdown(t *testing.T) {
	for _, tc := range []turnShutdownCase{
		{name: "before first turn"},
		{name: "answerless before first turn", adopt: true},
		{name: "after first turn", first: true},
		{name: "answerless after first turn", first: true, adopt: true},
		{name: "pending reply", first: true, waiter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, tc.turnShutdown)
		})
	}
}

func (tc turnShutdownCase) turnShutdown(t *testing.T) {
	const current, offered uint64 = 1, 2
	r, _, fake := harness(t, Table{change: current})
	r.now = time.Now
	ctx, cancel := context.WithCancel(t.Context())
	defer func() {
		cancel()
		synctest.Wait()
	}()

	report, last, changed, finished := r.ExitReports()
	if report != (ExitReport{}) || last != 0 {
		t.Fatalf("initial report %+v, last applied %d", report, last)
	}
	turnShutdownSignal(t, "initial change", changed, false)
	turnShutdownSignal(t, "initial finish", finished, false)

	next := Table{change: offered, Addresses: prefixes(prefix("3fff:a::1/128"))}
	if !tc.first {
		if tc.adopt {
			if reply, err := r.SetTable(next, nil, nil); err != nil || reply != nil {
				t.Fatalf("answerless offer returned reply %t and error %v", reply != nil, err)
			}
			if r.next.Load() == nil || r.Table().change != current {
				t.Fatal("answerless offer did not wait for Run")
			}
		}
		cancel()
	}

	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	var reply chan error
	if tc.first {
		synctest.Wait()
		turnShutdownSignal(t, "first pass", r.FirstPass(), true)
		turnShutdownSignal(t, "first change", changed, true)
		turnShutdownSignal(t, "finish after first turn", finished, false)
		var end <-chan struct{}
		report, last, changed, end = r.ExitReports()
		if end != finished || !report.Applied(current) || last != current {
			t.Fatalf("first report %+v, last applied %d, same finish %t", report, last, end == finished)
		}
		turnShutdownSignal(t, "next change", changed, false)

		// Leave cancellation as the only ready case in the loop's select.
		if tc.adopt || tc.waiter {
			if tc.waiter {
				next.Sourced = &Sourced{}
				reply = make(chan error, 1)
			}
			next = next.Normalized()
			pending := &accepted{table: next, addresses: next.Assigned(nil), done: reply}
			if tc.waiter {
				r.owed.Store(pending)
			}
			r.next.Store(pending)
		}
		cancel()
	}

	// Run closes finished before it handles the queue and withdraws.
	synctest.Wait()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run failed during shutdown with %v", err)
		}
	default:
		t.Fatal("Run did not return after cancellation")
	}
	turnShutdownSignal(t, "finished", finished, true)
	turnShutdownSignal(t, "first pass at shutdown", r.FirstPass(), tc.first)
	turnShutdownSignal(t, "change at shutdown", changed, false)
	got, applied, wake, end := r.ExitReports()
	if wake != changed || end != finished {
		t.Fatal("shutdown replaced an exit signal")
	}
	if got != report || applied != last {
		t.Fatalf("shutdown changed report %+v and last applied %d to %+v and %d", report, last, got, applied)
	}

	if reply != nil {
		select {
		case err := <-reply:
			if !errors.Is(err, ErrStopping) {
				t.Fatalf("pending reply was %v, want ErrStopping", err)
			}
		default:
			t.Fatal("shutdown left the pending offer unanswered")
		}
	}
	if r.next.Load() != nil || r.owed.Load() != nil {
		t.Fatal("shutdown kept a queued offer or a withdrawal target")
	}
	if tc.adopt {
		if r.Table().change != offered || len(fake.retabled) != 1 || fake.retabled[0].change != offered {
			t.Fatalf("answerless shutdown left change %d in force with %d platform reloads", r.Table().change, len(fake.retabled))
		}
	} else if r.Table().change != current || len(fake.retabled) != 0 {
		t.Fatalf("shutdown replaced change %d with change %d after %d platform reloads", current, r.Table().change, len(fake.retabled))
	}
	if !fake.closed || len(fake.addrs) != 0 || len(fake.deleted) != 0 {
		t.Fatalf("kernel closed %t, held addresses %v, deleted addresses %v", fake.closed, fake.addrs, fake.deleted)
	}
}

func turnShutdownSignal(t *testing.T, name string, ch <-chan struct{}, closed bool) {
	t.Helper()
	if ch == nil {
		t.Fatalf("%s channel is nil", name)
	}
	select {
	case _, ok := <-ch:
		if ok || !closed {
			t.Fatalf("unexpected %s signal, closed %t", name, !ok)
		}
	default:
		if closed {
			t.Fatalf("%s channel stayed open", name)
		}
	}
}
