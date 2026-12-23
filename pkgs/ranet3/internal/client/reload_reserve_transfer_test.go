// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
)

func TestReloadReserveTransfer(t *testing.T) {
	t.Run("restoration answers", func(t *testing.T) {
		reloadReserveTransfer(t, false, nil)
	})
	t.Run("restoration is refused", func(t *testing.T) {
		reloadReserveTransfer(t, false, errors.New("kernel: the table before did not stand"))
	})
	t.Run("stop precedes confirmation", func(t *testing.T) {
		reloadReserveTransfer(t, true, nil)
	})
}

func reloadReserveTransfer(t *testing.T, stop bool, backErr error) {
	filter := errors.New("the antispoof filter refused the overlay")
	back := make(chan error, 1)
	var border *borderRecord
	var reserves, releases, laterReleases, leaves int
	var published *control.ReloadStatus
	var recorded int
	var last map[string]string
	held := pendingReloadOf(t, func(c *Client, reconciler *reconcilerStandIn, next *config.Config) {
		old := c.config()
		old.Overlay = overlayOf("192.0.2.0/24")
		border = &borderRecord{border: *old.Border()}
		c.SetBorder(border)
		next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
		reconciler.answers = append(reconciler.answers, back)

		r := c.reconcilerNow()
		r.Reserve = func() (func(), <-chan struct{}, error) {
			reserves++
			if reserves > 1 {
				return func() { laterReleases++ }, nil, nil
			}
			return func() {
				releases++
				if c.reloadMu.TryLock() {
					c.reloadMu.Unlock()
					t.Error("the reload released its reservation after unlocking")
				} else if c.pending != nil {
					t.Error("the reload released its reservation while still pending")
				}
				published = c.lateReload.Load()
				got := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
				recorded = len(got)
				if recorded > 0 {
					last = got[recorded-1].Attrs
				}
			}, nil, nil
		}
		if stop {
			answer := reconciler.answers[0]
			r.Leave = func(owed <-chan error) bool {
				leaves++
				if owed != answer {
					t.Error("the stop tried to withdraw a different table")
				}
				// Only the stopped worker can ask to withdraw the proposal.
				answer <- nil
				return false
			}
		}
		c.SetReconciler(r)
	})

	c := held.c
	first := pendingOf(c)
	if first == nil || first.answer != held.answer || first.refusal != nil {
		t.Fatal("the first worker is not waiting for the proposal")
	}
	since := c.Status().Reload.Since
	checkHeld := func() {
		t.Helper()
		if reserves != 1 || releases != 0 {
			t.Errorf("the pending reload took %d reservations and released %d, want one and none", reserves, releases)
		}
	}
	checkHeld()
	border.mu.Lock()
	border.refusal = filter
	border.mu.Unlock()

	wantEvents, stage, reason := 3, "retable back", filter.Error()
	if stop {
		following := stopEvents(t, c.events)
		stopAsTheDaemon(t, c, c.events)
		awaited(t, "the stopped proposal worker to finish", first.done)
		got := untilClosed(t, following)
		if len(got) != 2 || got[0].Kind != "daemon.reload" || got[1].Kind != "daemon.stopping" {
			t.Errorf("the stop recorded %+v, want the refusal then the stop", got)
		}
		if !first.stopped || leaves != 1 {
			t.Errorf("the proposal worker was stopped %t and asked to withdraw %d times, want one withdrawal attempt", first.stopped, leaves)
		}
		wantEvents, stage, reason = 2, "reborder", errors.Join(filter, errBackUnjudged).Error()
	} else {
		answerReload(t, c, held.answer, nil)
		checkHeld()
		second := pendingOf(c)
		if second == nil || second == first || second.run != first.run || second.answer != back || !errors.Is(second.refusal, filter) {
			t.Fatal("the proposal worker did not leave the same reload with a worker awaiting restoration")
		}
		attrs, pending := nextReload(t, c, held.following)
		const suffix = "\nconfig: the daemon has not recorded a result for restoring the previous cap.table"
		if !pending || attrs["path"] != held.path || attrs["stage"] != "reborder" || attrs["err"] != filter.Error()+suffix {
			t.Errorf("the handoff recorded %v with a reload pending %t, want the refusal with restoration pending", attrs, pending)
		}
		status := c.Status().Reload
		if status == nil || status.State != control.ReloadRestoring || status.Path != held.path ||
			status.Since != since || !status.At.IsZero() || status.Error != filter.Error() {
			t.Errorf("the handoff left status %+v, want the original reload awaiting restoration", status)
		}
		held.checkReloadCount(t, 2)
		held.unmoved(t)
		if backErr != nil {
			reason += "\nconfig: the cap.table before the reload could not be put back: " + backErr.Error()
		}
		answerReload(t, c, back, backErr)
	}

	if first.run.back != back || held.reconciler.handed() != 2 {
		t.Error("the refusal did not hand back the previous table with its answer outstanding")
	}
	if pendingOf(c) != nil {
		t.Fatal("the reload left another worker pending")
	}
	held.unmoved(t)
	held.refused(t, reason)
	if reserves != 1 || releases != 1 {
		t.Fatalf("the reload took %d reservations and released %d, want one of each", reserves, releases)
	}
	if first.run.release != nil {
		t.Error("the finished reload kept its release callback")
	}
	if published == nil || published != c.lateReload.Load() || published.Path != held.path || published.Since != since ||
		published.State != control.ReloadRefused || published.At.IsZero() || published.Error != reason {
		t.Errorf("the release saw status %+v, want the final refusal of the original reload", published)
	}
	if recorded != wantEvents || last["path"] != held.path || last["stage"] != stage || last["err"] != reason || last["state"] != "" || last["applied"] != "" {
		t.Errorf("the release saw %d reload events ending in %v, want %d ending in the refusal at %s", recorded, last, wantEvents, stage)
	}
	if stop {
		return
	}
	held.checkReloadCount(t, wantEvents)
	release, err := c.admitTable(context.Background(), time.Now().Add(control.PassWait), "reload", "reload again", errAskedLate)
	if err != nil {
		t.Fatalf("the next writer was refused after restoration with %v", err)
	}
	if laterReleases != 0 {
		t.Error("the next writer's reservation was already released at admission")
	}
	release()
	c.reloadMu.Unlock()
	if reserves != 2 || releases != 1 || laterReleases != 1 {
		t.Errorf("got %d reservations with %d original and %d later releases, want two reservations released once each", reserves, releases, laterReleases)
	}
}
