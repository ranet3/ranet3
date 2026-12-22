// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestReloadReservePending(t *testing.T) {
	const unjudged = "config: this node stopped before the reconciler had judged the reload's cap.table"
	refusal := errors.New("table refused")
	for _, test := range []struct {
		name    string
		answer  error
		stop    bool
		wantErr string
		stage   string
	}{
		{name: "confirmed"},
		{name: "refused", answer: refusal, wantErr: refusal.Error(), stage: "retable"},
		{name: "reconciler stopping", answer: kernel.ErrStopping, wantErr: unjudged},
		{name: "table left", answer: kernel.ErrTableLeft, wantErr: unjudged},
		{name: "stop without an answer", stop: true, wantErr: unjudged},
		{name: "stop awaiting a refusal", answer: refusal, stop: true, wantErr: refusal.Error(), stage: "retable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reserves, releases, nextReleases, leaves int
			var atRelease control.ReloadStatus
			var recorded int
			var lostWithdrawal chan struct{}
			h := pendingReloadOf(t, func(c *Client, s *reconcilerStandIn, _ *config.Config) {
				r := c.reconcilerNow()
				release := func() {
					releases++
					if c.reloadMu.TryLock() {
						c.reloadMu.Unlock()
						t.Error("released the reservation outside reloadMu")
						return
					}
					if c.pending != nil {
						t.Error("released the reservation with a reload pending")
					}
					if status := c.lateReload.Load(); status != nil {
						atRelease = *status
					}
					recorded = len(c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool {
						return kind == "daemon.reload"
					}, 0))
				}
				r.Reserve = func() (func(), <-chan struct{}, error) {
					reserves++
					if reserves == 1 {
						return release, nil, nil
					}
					return func() { nextReleases++ }, nil, nil
				}
				answer := s.answers[0]
				r.Leave = func(owed <-chan error) bool {
					leaves++
					if owed != answer || releases != 0 {
						t.Errorf("withdrew the proposed table %t after %d releases", owed == answer, releases)
					}
					if lostWithdrawal != nil && leaves == 1 {
						defer close(lostWithdrawal)
						return false
					}
					return true
				}
				c.SetReconciler(r)
			})

			// The worker cannot finish until we answer or stop it.
			if reserves != 1 || releases != 0 {
				t.Errorf("the pending return had %d reservations and %d releases, want 1 and 0", reserves, releases)
			}
			c := h.c
			since := c.Status().Reload.Since
			switch {
			case test.stop:
				held := pendingOf(c)
				if test.answer == nil {
					within(t, "shutdown without a table answer", c.BeginStop)
				} else {
					lostWithdrawal = make(chan struct{})
					stopped := make(chan struct{})
					go func() {
						defer close(stopped)
						c.BeginStop()
					}()
					defer awaited(t, "shutdown after the refusal", stopped)

					select {
					case <-lostWithdrawal:
					case <-time.After(convergeBudget):
						t.Error("timed out waiting for shutdown to try to withdraw the proposal")
					}
					select {
					case <-stopped:
						t.Error("shutdown ended before the proposal was answered")
					case <-held.done:
						t.Error("the worker ended before the proposal was answered")
					default:
					}
					if status := c.lateReload.Load(); status == nil || status.State != control.ReloadPending ||
						!status.Since.Equal(since) || !status.At.IsZero() {
						t.Errorf("got status %+v while the proposal was still owed an answer", status)
					}
					h.checkReloadCount(t, 1)
					select {
					case h.answer <- test.answer:
					default:
						t.Error("the proposal already had an answer")
					}
				}
				awaited(t, "the stopped reload worker", held.done)
				if test.answer != nil && held.run.release != nil {
					t.Error("the run kept its release callback after the refusal")
				}
				if leaves != 1 {
					t.Errorf("got %d withdrawals, want 1", leaves)
				}
			case test.answer != nil:
				answerReload(t, c, h.answer, test.answer)
			default:
				h.confirm(t)
				if c.config() == h.old || c.speaker.Stats().Originated == 0 {
					t.Error("the confirmed reload did not take effect")
				}
			}
			if test.wantErr != "" {
				attrs, pending := nextReload(t, c, h.following)
				if pending || attrs["path"] != h.path || attrs["err"] != test.wantErr || attrs["stage"] != test.stage ||
					attrs["state"] != "" || attrs["applied"] != "" {
					t.Errorf("got reload event %v with a reload pending %t, want refusal %q at %q", attrs, pending, test.wantErr, test.stage)
				}
				h.refused(t, test.wantErr)
				h.unmoved(t)
				h.checkReloadCount(t, 2)
			}

			if tables := h.reconciler.handed(); tables != 1 || reserves != 1 || releases != 1 {
				t.Fatalf("got %d tables, %d reservations and %d releases, want one each", tables, reserves, releases)
			}
			if recorded != 2 {
				t.Errorf("got %d reload events at release, want 2", recorded)
			}
			status := c.Status().Reload
			if status == nil || atRelease.Path != h.path || !atRelease.Since.Equal(since) || atRelease.At.IsZero() ||
				!atRelease.At.Equal(status.At) || atRelease.State != status.State || atRelease.Error != test.wantErr {
				t.Errorf("got status %+v at release, want the final status %+v since %s", atRelease, status, since)
			}
			if test.stop {
				return
			}

			release, err := c.admitTable(t.Context(), time.Now().Add(control.PassWait), "reload", "reload again", errAskedLate)
			if err != nil {
				t.Fatalf("next admission failed with %v", err)
			}
			defer c.reloadMu.Unlock()
			if reserves != 2 || releases != 1 || nextReleases != 0 {
				t.Errorf("got %d reservations, %d reload releases and %d later releases, want 2, 1 and 0", reserves, releases, nextReleases)
			}
			release()
			if releases != 1 || nextReleases != 1 {
				t.Errorf("got %d reload releases and %d later releases, want one each", releases, nextReleases)
			}
		})
	}
}
