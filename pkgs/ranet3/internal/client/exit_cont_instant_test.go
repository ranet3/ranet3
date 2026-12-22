// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestExitContInstant(t *testing.T) {
	refusal := errors.New("final table refused")
	for _, tc := range []struct {
		name    string
		ready   bool
		refusal error
	}{
		{name: "answerless"},
		{name: "ready success", ready: true},
		{name: "ready refusal", ready: true, refusal: refusal},
		{name: "refused at offer", refusal: refusal},
		{name: "stopped at offer", refusal: kernel.ErrStopping},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var answer, back chan error
			var atOffer error
			if tc.ready {
				answer = make(chan error, 1)
				answer <- tc.refusal
			} else {
				atOffer = tc.refusal
			}
			if tc.refusal != nil {
				back = make(chan error, 1)
				back <- nil
			}

			c := contPending(t, answer, atOffer, back, nil)
			client := c.c
			client.reloadMu.Lock()
			run := c.first.run
			wait, asked, proposed := run.wait, run.asked, run.cfg
			// The reload took the change after the previous one, and the way back has its own.
			previous := client.requested.table.WithExitChange(client.exitChange + 1)
			var restarted atomic.Bool
			start := client.passes
			client.passes = func() (context.Context, context.CancelFunc) {
				restarted.Store(true)
				return start()
			}
			client.reloadMu.Unlock()

			if cause := context.Cause(wait); !errors.Is(cause, errPassWait) {
				t.Fatalf("the first wait ended with %v, want %v", cause, errPassWait)
			}
			if c.calls.Load() != 0 || c.releases.Load() != 0 {
				t.Fatal("the final offer or release preceded the first confirmation")
			}
			c.answer <- nil
			awaited(t, "the final table offer", c.called)
			awaited(t, "the first reload worker to finish", c.first.done)

			attrs, pending := nextReload(t, client, c.following)
			c.checkReloadCount(t, 2)
			if pending {
				t.Fatal("the final offer left a reload pending")
			}
			if calls, releases := c.calls.Load(), c.releases.Load(); calls != 1 || releases != 1 {
				t.Errorf("got %d final offers and %d releases, want one each", calls, releases)
			}
			if run.table.final != nil || run.release != nil {
				t.Error("the reload kept its final offer or reservation")
			}
			if restarted.Load() || run.wait != wait {
				t.Error("the reload started another wait after the first confirmation")
			}
			if run.back != nil || len(answer) != 0 || len(back) != 0 {
				t.Error("the reload left a ready answer outstanding")
			}

			status := client.Status().Reload
			if status == nil || status.Path != c.path || !status.Since.Equal(asked) || status.At.IsZero() {
				t.Fatalf("got reload status %+v, want the end of the pending reload", status)
			}
			if attrs["path"] != c.path || attrs["state"] != "" || attrs["err"] != status.Error {
				t.Errorf("the reload event %v disagrees with status %+v", attrs, status)
			}
			if tc.refusal == nil {
				if status.State != control.ReloadApplied || status.Error != "" || attrs["stage"] != "" ||
					!slices.Contains(strings.Split(attrs["applied"], ","), "cap.table") {
					t.Errorf("got status %+v and event %v, want cap.table applied", status, attrs)
				}
				if proposed == c.old || client.config() != proposed {
					t.Error("the confirmed reload did not publish the proposed configuration")
				}
				if got := c.reconciler.handed(); got != 1 {
					t.Errorf("the reconciler took %d tables, want only the first", got)
				}
				return
			}

			c.unmoved(t)
			c.refused(t, tc.refusal.Error())
			if attrs["stage"] != "retable" || attrs["applied"] != "" {
				t.Errorf("got reload event %v, want a refusal at retable", attrs)
			}
			s := c.reconciler
			if got := s.handed(); got != 2 {
				t.Fatalf("the reconciler took %d tables, want the first and one return", got)
			}
			s.mu.Lock()
			restored := reflect.DeepEqual(s.tables[1], previous) &&
				reflect.DeepEqual(s.overlays[1], c.old.Overlay) &&
				reflect.DeepEqual(s.announced[1], c.old.Routes().Announced())
			s.mu.Unlock()
			if !restored || client.tableApart {
				t.Error("the refusal did not restore the previous table and its inputs")
			}
		})
	}
}
