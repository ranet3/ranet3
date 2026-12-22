// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReloadReserveEntry(t *testing.T) {
	t.Run("late", func(t *testing.T) { reloadReserveEntryCheck(t, "late", false) })
	for _, reason := range []string{"pending", "stopping", "priority", "reserve"} {
		t.Run(reason+"/sighup", func(t *testing.T) { reloadReserveEntryCheck(t, reason, false) })
		t.Run(reason+"/socket", func(t *testing.T) { reloadReserveEntryCheck(t, reason, true) })
	}
}

func reloadReserveEntryCheck(t *testing.T, reason string, socket bool) {
	t.Helper()
	c, path, tables, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	old := c.config()
	next := *old
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	writeConfig(t, path, &next)
	if socket {
		c.SetConfigPath(path)
	}

	refused := errors.New("reservation refused")
	var calls int
	var releases atomic.Int32
	r := c.reconcilerNow()
	r.Reserve = func() (func(), <-chan struct{}, error) {
		calls++
		if reason == "pending" && calls == 1 {
			return func() { releases.Add(1) }, nil, nil
		}
		if reason == "priority" {
			return nil, make(chan struct{}), nil
		}
		return nil, nil, refused
	}
	c.SetReconciler(r)
	spentWait(c)

	starts := 0
	start := c.passes
	c.passes = func() (context.Context, context.CancelFunc) {
		starts++
		return start()
	}

	var held *pendingReload
	var proposal pendingReload
	var wantCalls, priority int
	var want error
	switch reason {
	case "late":
		want = fmt.Errorf("config: the reload of %s was not started: %w", path, errAskedLate)
	case "pending":
		held = reloadReserveEntryPending(t, c, path, tables)
		if calls != 1 {
			t.Fatalf("the pending reload called Reserve %d times, want one", calls)
		}
		want = fmt.Errorf("control: the reload of %s asked at %s still waits for the reconciler's decision on its cap.table to be recorded, "+
			"so this node cannot reload again until ranet3 status --long shows how that reload ended", path, stamp(held.run.asked))
	case "stopping":
		c.MarkStopping()
		want = errors.New("control: this node is stopping, so it cannot reload")
	case "priority":
		// With an exit asked for, a reload that finds the kill switch being deleted gives way at once.
		c.requested.resolution.State = "none"
		c.waitMu.Lock()
		c.yields++
		c.waitMu.Unlock()
		wantCalls, priority = 1, 1
		want = fmt.Errorf("config: the reload of %s was not started: %w", path, errYielded)
	case "reserve":
		wantCalls = 1
		want = refused
	}

	c.reloadMu.Lock()
	if held == nil {
		now := time.Now().UTC()
		c.lateReload.Store(&control.ReloadStatus{Path: path, Since: now, At: now, State: control.ReloadApplied})
	} else {
		proposal = *held
	}
	view, loader, apart := c.serving.Load(), c.loader, c.tableApart
	c.reloadMu.Unlock()
	status := c.lateReload.Load()
	if status == nil {
		t.Fatal("the pending reload has no status")
	}
	before := *status
	priorCalls, priorStarts, handed := calls, starts, tables.handed()

	reloadReserveEntryRequest(t, c, path, reason, socket, want)

	if !c.reloadMu.TryLock() {
		t.Fatal("the refusal kept the reload lock")
	}
	defer c.reloadMu.Unlock()
	if got := calls - priorCalls; got != wantCalls {
		t.Errorf("the request called Reserve %d times, want %d", got, wantCalls)
	}
	if starts != priorStarts || tables.handed() != handed || releases.Load() != 0 {
		t.Errorf("the refusal started %d pass waits, handed %d tables and made %d releases",
			starts-priorStarts, tables.handed()-handed, releases.Load())
	}
	if c.serving.Load() != view || view.cfg != old || !reflect.DeepEqual(c.loader, loader) || c.tableApart != apart {
		t.Error("the refusal changed the serving configuration, trust or table state")
	}
	if c.pending != held || held != nil && (*held != proposal || held.run.asked != before.Since || held.run.path != before.Path) {
		t.Error("the refusal changed the pending reload")
	}
	if c.lateReload.Load() != status || !reflect.DeepEqual(*status, before) || c.stopBegun.Load() != (reason == "stopping") {
		t.Error("the refusal changed the previous reload status or stop request")
	}
	if !c.waitMu.TryLock() {
		t.Fatal("the refusal kept the wait lock")
	}
	defer c.waitMu.Unlock()
	if c.yields != priority || c.waitCut != nil || c.tableWriters != nil {
		t.Error("the refusal changed priority or left a waiter registered")
	}
}

func reloadReserveEntryPending(t *testing.T, c *Client, path string, tables *reconcilerStandIn) *pendingReload {
	t.Helper()
	answer := make(chan error, 1)
	tables.answers = []chan error{answer}
	err := c.ReloadFrom(path)
	held := pendingOf(c)
	if held != nil {
		// A second request that loses the record must not strand its worker.
		done := held.done
		t.Cleanup(func() {
			answer <- kernel.ErrStopping
			awaited(t, "the first reload to finish", done)
		})
	}
	if err != nil || held == nil || held.answer != answer || tables.handed() != 1 {
		t.Fatalf("the first reload answered %v with %d tables, want one pending proposal", err, tables.handed())
	}
	return held
}

func reloadReserveEntryRequest(t *testing.T, c *Client, path, reason string, socket bool, want error) {
	t.Helper()
	reloads := reloadEvents(t, c.events)

	var err error
	switch {
	case reason == "late":
		err = c.reloadFrom(path, TrustOrigin{Trigger: "socket"}, longAsked())
	case socket:
		var result control.Result
		result, err = c.Reload(context.Background())
		if !reflect.DeepEqual(result, control.Result{}) {
			t.Errorf("the refused socket reload returned %+v, want an empty result", result)
		}
	default:
		err = c.ReloadFrom(path)
	}

	if err == nil || err.Error() != want.Error() || errors.Unwrap(err) != errors.Unwrap(want) || errors.Is(err, errReloadPending) {
		t.Errorf("the reload answered %v with cause %v, want %v with cause %v", err, errors.Unwrap(err), want, errors.Unwrap(want))
	}
	if reason == "reserve" && err != want {
		t.Errorf("the reload did not return the original %v", want)
	}
	if reason == "late" || reason == "priority" {
		select {
		case delivery := <-reloads:
			attrs := map[string]string{"path": path, "err": want.Error()}
			if delivery.Event.Peer != "" || !maps.Equal(delivery.Event.Attrs, attrs) {
				t.Errorf("the reload that was not started recorded %+v, want no peer and %v", delivery.Event, attrs)
			}
		default:
			t.Error("the reload that was not started returned before its event was available")
		}
	}
	if n := len(reloads); n != 0 {
		t.Errorf("the refusal left %d extra daemon.reload events", n)
	}
	verbs := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "control.verb" }, 0)
	if socket {
		if len(verbs) != 1 || verbs[0].Peer != "" || verbs[0].Attrs["verb"] != "reload" || verbs[0].Attrs["err"] != want.Error() {
			t.Errorf("the socket recorded %+v, want one reload with no peer and error %v", verbs, want)
		}
	} else if len(verbs) != 0 {
		t.Errorf("the reload recorded %d socket verbs", len(verbs))
	}
}
