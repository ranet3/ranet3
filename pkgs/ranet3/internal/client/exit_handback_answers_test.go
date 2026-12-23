// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestRetableBackAnswers(t *testing.T) {
	cause := errors.New("route rejected")
	immediate := fmt.Errorf("handoff: %w", cause)
	refused := fmt.Errorf("pass: %w", cause)
	unrestored := errors.Join(refused, kernel.ErrUnrestored)

	for _, row := range []struct {
		name     string
		offerErr error
		ready    bool
		reply    error
		canceled bool
		judged   bool
		wantErr  error
		pending  bool
	}{
		{name: "no answer"},
		{name: "synchronous refusal", offerErr: immediate, wantErr: immediate},
		{name: "accepted", ready: true, judged: true},
		{name: "refused", ready: true, reply: refused, wantErr: refused},
		{name: "unrestored", ready: true, reply: unrestored, wantErr: unrestored},
		{name: "canceled with acceptance", canceled: true, ready: true, judged: true},
		{name: "canceled with refusal", canceled: true, ready: true, reply: refused, wantErr: refused},
		{name: "canceled with answer outstanding", canceled: true, pending: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			sourced := row.ready || row.pending
			c, run, check := handbackPair(t, "path", sourced)
			want, files, _ := handbackPair(t, "path", sourced)
			old, next := files.oldView.cfg, files.cfg
			announced := old.Routes().Announced()
			if old.Cap.Table.Proto == next.Cap.Table.Proto || reflect.DeepEqual(old.Overlay, next.Overlay) ||
				len(announced) < 2 || reflect.DeepEqual(announced, next.Routes().Announced()) {
				t.Fatal("expected distinct protocols, overlays and announcements")
			}
			path := c.requested.resolution
			if path.State != "path" || path.Name != "west" || len(path.SIDs) == 0 ||
				old.Cap.Exit == nil || old.Cap.Exit.Default == nil || *old.Cap.Exit.Default != "east" {
				t.Fatal("expected saved west path over default east")
			}
			table := c.requested.table
			if table == nil || table.ExitChange() == 0 || table.ExitChange() >= c.exitChange {
				t.Fatal("expected a stamped request and a later issued change")
			}
			if key := table.Sourced; (key != nil) != sourced || sourced && len(key.To) == 0 {
				t.Fatalf("Sourced = %+v, want sourced = %t", key, sourced)
			}

			var answer chan error
			if sourced {
				answer = make(chan error, 1)
			}
			if row.ready {
				answer <- row.reply
			}
			if row.canceled {
				wait, cancel := context.WithCancel(run.wait)
				cancel()
				run.wait = wait
				if row.ready {
					// A ready reply must preserve even a nonnil back channel.
					run.back = make(chan error)
				}
			}
			wait, back := run.wait, run.back
			calls := 0
			c.SetReconciler(Reconciler{
				Table: func(got kernel.Table, overlay []schema.Prefix, prefixes []netip.Prefix) (<-chan error, error) {
					calls++
					if !reflect.DeepEqual(got, *want.requested.table) {
						t.Errorf("table = %+v, want %+v", got, *want.requested.table)
					}
					if !reflect.DeepEqual(overlay, old.Overlay) {
						t.Errorf("overlay = %v, want %v", overlay, old.Overlay)
					}
					if !reflect.DeepEqual(prefixes, announced) {
						t.Errorf("announcements = %v, want %v", prefixes, announced)
					}
					return answer, row.offerErr
				},
			})

			c.reloadMu.Lock()
			judged, err := c.retableBack(run)
			c.reloadMu.Unlock()
			check()

			if calls != 1 {
				t.Errorf("Table calls = %d, want 1", calls)
			}
			if judged != row.judged {
				t.Errorf("judged = %t, want %t", judged, row.judged)
			}
			if err != row.wantErr {
				t.Errorf("error = %v, want the original error %v", err, row.wantErr)
			}
			if row.wantErr != nil && !errors.Is(err, cause) {
				t.Errorf("lost refusal cause in %v", err)
			}
			if errors.Is(err, kernel.ErrUnrestored) != (row.wantErr == unrestored) {
				t.Errorf("unexpected ErrUnrestored match for %v", err)
			}
			if run.wait != wait {
				t.Error("retableBack replaced the reload wait")
			}
			if !row.pending {
				if run.back != back {
					t.Error("retableBack changed back without an outstanding answer")
				}
				if len(answer) != 0 {
					t.Error("retableBack left a ready answer unread")
				}
				return
			}
			if run.back != answer {
				t.Fatal("retableBack did not retain the original answer channel")
			}
			late := errors.New("late refusal")
			answer <- late
			select {
			case got := <-run.back:
				if got != late {
					t.Errorf("late answer = %v, want %v", got, late)
				}
			default:
				t.Fatal("late answer unavailable on run.back")
			}
		})
	}
}
