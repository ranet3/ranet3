// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

const reloadReserveWaitPath = "reload.conf"

type reloadReserveWaitCall struct {
	c        *Client
	previous *control.ReloadStatus
	attempts int
	returned chan error
	events   <-chan control.Delivery
}

func reloadReserveWaitStart(t *testing.T, asked time.Time, deletions ...chan struct{}) *reloadReserveWaitCall {
	t.Helper()
	c := &Client{events: events.New()}
	call := &reloadReserveWaitCall{
		c:        c,
		previous: &control.ReloadStatus{State: control.ReloadApplied},
		returned: make(chan error, 1),
		events:   reloadEvents(t, c.events),
	}
	c.lateReload.Store(call.previous)
	// Stop at the first pass even if the caller skips admission. This client has no file.
	started := errors.New("the reload started its pass budget before admission")
	c.passes = func() (context.Context, context.CancelFunc) { panic(started) }
	r := c.reconcilerNow()
	r.Reserve = func() (func(), <-chan struct{}, error) {
		call.attempts++
		if call.attempts > len(deletions) {
			return nil, nil, errors.New("unexpected reservation attempt")
		}
		return nil, deletions[call.attempts-1], nil
	}
	c.SetReconciler(r)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				if v != started {
					panic(v)
				}
				t.Error(started)
				call.returned <- started
			}
		}()
		call.returned <- c.reloadFrom(reloadReserveWaitPath, TrustOrigin{Trigger: "socket"}, asked)
	}()
	return call
}

func reloadReserveWaitCheck(t *testing.T, call *reloadReserveWaitCall, attempts int, waiting bool) {
	t.Helper()
	synctest.Wait()
	c := call.c
	if !c.reloadMu.TryLock() {
		t.Error("the reload kept reloadMu")
	} else {
		if c.pending != nil || c.lateReload.Load() != call.previous || c.serving.Load() != nil || c.loader != nil {
			t.Error("the reload changed the pending reload, status, configuration or trust before admission")
		}
		c.reloadMu.Unlock()
	}
	if !c.waitMu.TryLock() {
		t.Error("the reload kept waitMu")
	} else {
		if c.waitCut != nil || c.yields != 0 || waiting && c.tableWriters == nil {
			t.Errorf("pass registered %t, priority callers %d, writer registered %t while waiting %t",
				c.waitCut != nil, c.yields, c.tableWriters != nil, waiting)
		}
		c.waitMu.Unlock()
	}
	if call.attempts != attempts {
		t.Errorf("got %d reservation attempts, want %d", call.attempts, attempts)
	}
	if waiting && (len(call.returned) != 0 || len(call.events) != 0) {
		t.Error("the reload answered or emitted an event during deletion")
	}
}

func TestReloadReserveWaitDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const part = control.PassWait / 3
		asked := time.Now().Add(-part)
		end := asked.Add(control.PassWait)
		first, second := make(chan struct{}), make(chan struct{})
		call := reloadReserveWaitStart(t, asked, first, second)
		reloadReserveWaitCheck(t, call, 1, true)

		<-time.After(part)
		close(first)
		reloadReserveWaitCheck(t, call, 2, true)
		<-time.After(time.Until(end) - time.Nanosecond)
		reloadReserveWaitCheck(t, call, 2, true)

		var unlocked bool
		_, sub := call.c.events.Subscribe(func(kind, _ string, _ []slog.Attr) bool {
			if kind == "daemon.reload" && call.c.reloadMu.TryLock() {
				unlocked = true
				call.c.reloadMu.Unlock()
			}
			return false
		}, 0)
		defer sub.Close()
		<-time.After(time.Nanosecond)
		reloadReserveWaitCheck(t, call, 2, false)
		select {
		case err := <-call.returned:
			want := fmt.Sprintf("config: the reload of %s was not started: %s", reloadReserveWaitPath, errAskedLate)
			if errors.Unwrap(err) != errAskedLate || err.Error() != want {
				t.Errorf("the expired reload returned %v, want %q wrapping errAskedLate", err, want)
			}
			if !unlocked || len(call.events) != 1 {
				t.Errorf("got %d reload events, reloadMu free at emission %t, want one event outside the lock", len(call.events), unlocked)
			} else if attrs := (<-call.events).Event.Attrs; !maps.Equal(attrs, map[string]string{"path": reloadReserveWaitPath, "err": want}) {
				t.Errorf("the late reload was recorded as %v, want only the path and the wrapped error", attrs)
			}
		default:
			t.Error("the second deletion outlasted the original deadline without a reply")
		}
		close(second)
		synctest.Wait()
	})
}

func reloadReserveWaitYield(t *testing.T, call *reloadReserveWaitCall) {
	t.Helper()
	reloadReserveWaitCheck(t, call, 1, false)
	select {
	case err := <-call.returned:
		want := fmt.Sprintf("config: the reload of %s was not started: %s", reloadReserveWaitPath, errYielded)
		if errors.Unwrap(err) != errYielded || err.Error() != want {
			t.Errorf("the interrupted reload returned %v, want %q wrapping errYielded", err, want)
		}
		if len(call.events) != 1 {
			t.Errorf("the interrupted reload emitted %d reload events, want one", len(call.events))
		} else if attrs := (<-call.events).Event.Attrs; !maps.Equal(attrs, map[string]string{"path": reloadReserveWaitPath, "err": want}) {
			t.Errorf("the interrupted reload was recorded as %v, want only the path and the wrapped error", attrs)
		}
	default:
		t.Error("the reload missed the interruption")
	}
}

func TestReloadReserveWaitPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deleted := make(chan struct{})
		call := reloadReserveWaitStart(t, time.Now(), deleted)
		reloadReserveWaitCheck(t, call, 1, true)
		if !t.Failed() {
			call.c.lockAhead()
			call.c.reloadMu.Unlock()
			reloadReserveWaitYield(t, call)
		}
		close(deleted)
		synctest.Wait()
	})
}

func TestReloadReserveWaitPriorityBeforeRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deleted := make(chan struct{})
		call := reloadReserveWaitStart(t, time.Now(), deleted)
		reloadReserveWaitCheck(t, call, 1, true)
		if t.Failed() {
			close(deleted)
			synctest.Wait()
			return
		}

		// Deletion wins the select, but the interruption ends before the writer regains reloadMu.
		c := call.c
		c.reloadMu.Lock()
		close(deleted)
		c.waitMu.Lock()
		c.wakeTableWriters()
		c.waitMu.Unlock()
		c.reloadMu.Unlock()
		reloadReserveWaitYield(t, call)
	})
}

func TestReloadReserveWaitRemainingBudget(t *testing.T) {
	c, path, reconciler, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	old := c.config()
	next := *old
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	writeConfig(t, path, &next)
	following := followClientReload(t, c)
	answer := make(chan error, 1)
	reconciler.answers = []chan error{answer}

	waiting, deleted, offered := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var attempts, releases int
	var released *control.ReloadStatus
	r := c.reconcilerNow()
	r.Reserve = func() (func(), <-chan struct{}, error) {
		attempts++
		switch attempts {
		case 1:
			close(waiting)
			return nil, deleted, nil
		case 2:
			return func() {
				releases++
				released = c.lateReload.Load()
				if c.reloadMu.TryLock() {
					c.reloadMu.Unlock()
					t.Error("the reservation was released outside reloadMu")
				}
				if len(following) != 1 {
					t.Error("the reservation was released before the final reload event")
				}
			}, nil, nil
		default:
			return nil, nil, errors.New("unexpected reservation attempt")
		}
	}
	r.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
		reply, err := reconciler.setTable(table, overlay, announced)
		if reconciler.handed() == 1 {
			close(offered)
		}
		return reply, err
	}
	c.SetReconciler(r)

	returned, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-waiting:
		case <-returned:
			return
		}
		c.reloadMu.Lock()
		c.waitMu.Lock()
		if c.tableWriters == nil || c.waitCut != nil || c.pending != nil || c.config() != old ||
			reconciler.handed() != 0 || len(following) != 0 {
			t.Error("the reload did not wait for deletion before starting work")
		}
		c.waitMu.Unlock()
		c.reloadMu.Unlock()
		close(deleted)
		select {
		case <-offered:
			// Leave the pass pending so its original deadline can be read without waiting for it.
			c.lockAhead()
			c.reloadMu.Unlock()
		case <-returned:
		}
	}()
	asked := time.Now().Add(-control.PassWait / 3)
	err := c.reloadFrom(path, TrustOrigin{Trigger: "sighup"}, asked)
	close(returned)
	awaited(t, "the interruption after the table offer", done)
	if !errors.Is(err, errReloadPending) || !errors.Is(err, errYielded) {
		t.Fatalf("the reload returned %v, want the proposal pending after the pass yielded", err)
	}
	if attempts != 2 || releases != 0 || reconciler.handed() != 1 {
		t.Errorf("got %d attempts, %d releases and %d tables, want 2, 0 and 1", attempts, releases, reconciler.handed())
	}
	held := pendingOf(c)
	if held == nil || held.answer != answer || held.run.wait == nil {
		t.Fatal("the proposal did not stay pending on its answer")
	}
	end, ok := held.run.wait.Deadline()
	want := asked.Add(control.PassWait)
	if !ok || !end.Equal(want) || !reconciler.firstHanded().Before(want) || held.run.asked != asked.UTC() {
		t.Errorf("the pass for the reload asked at %v had deadline %v, want %v with time left at handoff", held.run.asked, end, want)
	}
	if attrs, pending := nextReload(t, c, following); !pending || attrs["state"] != control.ReloadPending || attrs["path"] != path {
		t.Errorf("the reload recorded %v with pending %t, want the pending proposal", attrs, pending)
	}

	refusal := errors.New("table refused")
	answerReload(t, c, answer, refusal)
	if releases != 1 || released == nil || released != c.lateReload.Load() ||
		released.State != control.ReloadRefused || released.Since != asked.UTC() || released.Error != refusal.Error() {
		t.Errorf("got %d releases with status %+v, want one after the refusal of the original request", releases, released)
	}
	if attrs, pending := nextReload(t, c, following); pending || attrs["err"] != refusal.Error() || attrs["path"] != path || len(following) != 0 {
		t.Errorf("the reload recorded %v with pending %t, want one final refusal", attrs, pending)
	}
}
