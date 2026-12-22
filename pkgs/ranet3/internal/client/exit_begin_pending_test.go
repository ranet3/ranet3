// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBeginTablePendingRefusal(t *testing.T) {
	old := reloadTableFinalConfig("none", false)
	next := reloadTableFinalConfig("", true)
	next.Cap.Table.ID = old.Cap.Table.ID
	saved := exitchoice.Choice{Kind: "path", Name: "west"}
	record := exitRecord{saved: new(saved), at: time.Unix(1, 0).UTC()}
	c, run, selected, check := beginPair(t, old, next, record)
	wait, cancel := context.WithCancelCause(run.wait)
	run.wait = wait
	cancel(errYielded)

	first := next.WrittenTable().WithExit(c.requested.table.Mode(), prepareExitMatrixAddr(9),
		[]netip.Addr{prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)}, false, 0)
	final := next.WrittenTable().WithExit(nil, netip.Addr{}, nil, false, 12)
	want := selected
	want.table = &final
	overlay := slices.Clone(next.Overlay)
	announced := next.Routes().Announced()
	checkOffer := func(got, want kernel.Table, prefixes []schema.Prefix, routes []netip.Prefix) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("table = %+v, want %+v", got, want)
		}
		if !reflect.DeepEqual(prefixes, overlay) || !slices.Equal(routes, announced) {
			t.Errorf("overlay = %v, announced = %v, want %v and %v", prefixes, routes, overlay, announced)
		}
	}

	answer := make(chan error, 1)
	refusal := errors.New("first table refused")
	var calls []string
	c.SetReconciler(Reconciler{
		PrepareFinal: func(table kernel.Table, prefixes []schema.Prefix, routes []netip.Prefix) (func() (<-chan error, error), error) {
			calls = append(calls, "prepare")
			checkOffer(table, final, prefixes, routes)
			return func() (<-chan error, error) {
				calls = append(calls, "final")
				return nil, errors.New("unexpected final handoff")
			}, nil
		},
		Table: func(table kernel.Table, prefixes []schema.Prefix, routes []netip.Prefix) (<-chan error, error) {
			calls = append(calls, "first")
			checkOffer(table, first, prefixes, routes)
			return answer, nil
		},
		Leave: func(<-chan error) bool {
			calls = append(calls, "leave")
			return true
		},
	})

	checkRun := func(stage string) {
		t.Helper()
		check(stage)
		if !slices.Equal(calls, []string{"prepare", "first"}) {
			t.Errorf("reconciler calls = %v, want prepare then first", calls)
		}
		if run.wait != wait {
			t.Error("reload replaced the original wait")
		}
		if run.retabled || run.judged || run.back != nil || len(run.applied) != 0 {
			t.Errorf("retabled = %t, judged = %t, back = %v, applied = %v", run.retabled, run.judged, run.back, run.applied)
		}
		if c.tableApart || c.stopBegun.Load() || run.behindStop {
			t.Error("pending or refused first table caused divergence or stop")
		}
		if c.exitChange != 12 || selected.table.ExitChange() != 0 {
			t.Errorf("issued = %d, preview = %d, want 12 and 0", c.exitChange, selected.table.ExitChange())
		}
		if c.record != record || !reflect.DeepEqual(c.record.saved, &saved) {
			t.Errorf("saved exit changed to %+v", c.record)
		}
		if !reflect.DeepEqual(run.table.first, &first) || !reflect.DeepEqual(run.table.selected, want) || run.table.final == nil {
			t.Error("reload did not retain the intermediate table, stamped selection and final handoff")
		}
	}
	checkEvents := func(want ...map[string]string) {
		t.Helper()
		var match events.Match = func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }
		got := c.events.Recorded(match, 0)
		if len(got) != len(want) {
			t.Fatalf("reload events = %+v, want %v", got, want)
		}
		for i, attrs := range want {
			if !maps.Equal(got[i].Attrs, attrs) {
				t.Errorf("reload event %d = %v, want %v", i, got[i].Attrs, attrs)
			}
		}
	}

	status := control.ReloadStatus{Path: run.path, Since: run.asked, State: control.ReloadPending}
	pending := map[string]string{"path": run.path, "state": control.ReloadPending}
	func() {
		c.reloadMu.Lock()
		defer func() {
			held := c.pending
			// A worker given a different channel cannot take our refusal.
			if held != nil && held.answer != answer && held.stop != nil && !held.stopped {
				held.stopped = true
				close(held.stop)
			}
			c.reloadMu.Unlock()
			if held != nil && held.done != nil {
				answer <- refusal
				<-held.done
			}
		}()

		err := c.beginTable(run, selected)
		if !errors.Is(err, errReloadPending) || !errors.Is(err, errYielded) {
			t.Fatalf("beginTable = %v, want pending with the wait cause", err)
		}
		held := c.pending
		if held == nil || held.run != run || held.answer != answer || held.refusal != nil {
			t.Fatalf("pending reload = %+v, want the first answer for this run", held)
		}
		if held.stop == nil || held.stopped || held.done == nil {
			t.Fatal("missing or stopped pending worker")
		}
		if got := c.lateReload.Load(); !reflect.DeepEqual(got, &status) {
			t.Errorf("pending status = %+v, want %+v", got, status)
		}
		if c.serving.Load() != run.oldView || !run.result.Applies || run.result.Refused != nil || run.stage != "" {
			t.Error("reload decided before the first answer")
		}
		checkRun("")
		checkEvents()
		run.emit(c.events, err)
		checkEvents(pending)
	}()

	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	checkRun("retable")
	if c.pending != nil || run.result.Applies || run.result.Failure != "apply failed: retable" {
		t.Errorf("pending = %v, applies = %t, failure = %q", c.pending != nil, run.result.Applies, run.result.Failure)
	}
	got := c.lateReload.Load()
	if got == nil || got.At.IsZero() || got.At.Location() != time.UTC {
		t.Fatalf("missing refusal time in %+v", got)
	}
	status.State, status.At, status.Error = control.ReloadRefused, got.At, refusal.Error()
	if !reflect.DeepEqual(got, &status) {
		t.Errorf("terminal status = %+v, want %+v", got, status)
	}
	checkEvents(pending, map[string]string{"path": status.Path, "stage": "retable", "err": refusal.Error()})
}
