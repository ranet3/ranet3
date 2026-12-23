// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestExitRecoverDevice(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setErr error
		size   int
		reads  int
	}{
		{"restored", nil, 1430, 2},
		{"reverse setter refused", errors.New("device refused the old size"), 1360, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := make(chan error, 1)
			answer <- nil
			offers := 0
			var checkOffer func(kernel.Table, []schema.Prefix, []netip.Prefix)
			f := refusalFixture(t, func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
				offers++
				if offers != 1 {
					t.Fatal("offered the previous table twice")
				}
				checkOffer(table, overlay, announced)
				return answer, nil
			})
			c, run, dev := f.c, f.run, f.dev
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			old, path, asked := run.oldView.cfg, run.path, run.asked
			requested, replaced := c.requested, c.replaced
			record, budget := c.record, c.tunBudget
			prior := *requested.table
			initialReads := dev.reads
			run.result.Events = append(run.result.Events, TrustEvent{Kind: "trust.checked"})
			if err, back := c.moveDevice(run); err != nil || back != nil {
				t.Fatalf("device move failed with %v and restore error %v", err, back)
			}
			if dev.size != 1360 || c.Mesh.Steering() != run.tun.steering || !slices.Equal(dev.writes, []int{1360}) {
				t.Fatalf("device did not take proposed steering and size, got size %d and writes %v", dev.size, dev.writes)
			}
			if tc.setErr != nil {
				dev.set = func(int) error { return tc.setErr }
			}

			checkDevice := func() {
				t.Helper()
				if !slices.Equal(dev.writes, []int{1360, 1430}) || dev.size != tc.size {
					t.Errorf("got writes %v and size %d, want [1360 1430] and %d", dev.writes, dev.size, tc.size)
				}
				if reads := dev.reads - initialReads; reads != tc.reads {
					t.Errorf("got %d device reads, want %d", reads, tc.reads)
				}
				if c.Mesh.Steering() != f.prior || !slices.Equal(dev.seen, []*srv6.SteerTable{f.prior, f.prior}) {
					t.Error("device did not use the prior steering at both writes and on return")
				}
			}
			checkOffer = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) {
				checkDevice()
				if table.ExitChange() != 7 || !reflect.DeepEqual(table, prior) {
					t.Error("offered a table other than the accepted exit")
				}
				if !reflect.DeepEqual(overlay, old.Overlay) || !slices.Equal(announced, old.Routes().Announced()) {
					t.Error("offered different overlays or announcements")
				}
				if run.stage != "" || c.serving.Load().result.Refused != nil || c.tableApart {
					t.Error("recorded refusal or divergence before offering the previous table")
				}
			}

			cause := errors.New("final table refused")
			err := c.refuseFinal(run, cause)
			if offers != 1 || len(answer) != 0 || run.back != nil || c.pending != nil {
				t.Fatalf("expected one judged return, got %d offers and %d unread answers", offers, len(answer))
			}
			checkDevice()
			if !errors.Is(err, cause) {
				t.Fatalf("lost final refusal in %v", err)
			}
			status := c.lateReload.Load()
			if tc.setErr == nil {
				if err != cause || status != nil {
					t.Errorf("repaired refusal returned %v with status %+v", err, status)
				}
			} else {
				const prefix = "config: reload failed and the old policy could not be restored: "
				if !errors.Is(err, tc.setErr) || !strings.HasPrefix(err.Error(), prefix+cause.Error()) ||
					!strings.Contains(err.Error(), tc.setErr.Error()) {
					t.Errorf("incomplete restoration error %v", err)
				}
				if status == nil || status.State != control.ReloadRefused || status.Error != err.Error() ||
					status.Path != path || status.Since != asked || status.At.IsZero() {
					t.Errorf("device failure left status %+v", status)
				}
			}
			if c.tableApart || c.stopBegun.Load() {
				t.Error("judged table return left divergence or started shutdown")
			}
			if run.stage != "retable" || run.tunMTU != 0 || len(run.applied) != 0 {
				t.Errorf("got stage %q, tun MTU %d and applied %v", run.stage, run.tunMTU, run.applied)
			}
			view := c.serving.Load()
			if view.cfg != old || c.exitChange != 9 || !reflect.DeepEqual(c.record, record) {
				t.Error("changed served configuration, counter or exit record")
			}
			// A size the device did not take back is asked for again, and the next reload plans from the one it runs.
			waits := c.tunWaits.Load()
			owed, managed := tc.setErr != nil, budget
			if owed {
				managed = tc.size
			}
			if c.tunBudget != managed || c.steeringPending != owed || (waits != nil) != owed || owed && *waits != (tunGrowth{mtu: budget}) {
				t.Errorf("managed size %d with %+v owed %t, want %d and the old size owed %t", c.tunBudget, waits, c.steeringPending, managed, owed)
			}
			if c.requested.table != requested.table || !reflect.DeepEqual(c.requested, requested) ||
				!reflect.DeepEqual(*c.requested.table, prior) || tc.setErr == nil && c.replaced != replaced {
				t.Error("replaced the accepted exit or its signal")
			}
			signaled := false
			select {
			case <-replaced:
				signaled = true
			default:
			}
			if signaled != (tc.setErr != nil) {
				t.Errorf("had the publisher read again %t with the old size owed %t", signaled, tc.setErr != nil)
			}

			result := view.result
			if result.Applies || result.Row != trustdoc.D15 || result.Failure != "apply failed: retable" ||
				result.Refused == nil || result.Refused.Reason != result.Failure || result.Refused.At.IsZero() {
				t.Errorf("got trust failure %q and refusal %+v", result.Failure, result.Refused)
			}
			if !run.result.Applies || run.result.Refused != nil || run.result.Failure != "" {
				t.Error("changed the admitted trust result in place")
			}
			events := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool {
				if kind != "trust.checked" {
					t.Errorf("unexpected event %q", kind)
				}
				return true
			}, 0)
			if len(events) != 1 {
				t.Errorf("got %d events, want one trust check", len(events))
			}
		})
	}
}
