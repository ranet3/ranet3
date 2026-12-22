// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitRecoverLate(t *testing.T) {
	final := errors.New("final table refused")
	cause := errors.Join(final, kernel.ErrUnrestored)
	for _, tc := range []struct {
		name  string
		reply error
	}{
		{"accepted", nil},
		{"refused", errors.New("previous table refused")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer := make(chan error, 1)
			offers := 0
			var f *refusalCase
			f = refusalFixture(t, func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (<-chan error, error) {
				offers++
				if table.ExitChange() != 7 || f.dev.size != 1430 || !f.c.tableApart {
					t.Errorf("return offer has change %d, mtu %d, tableApart %t", table.ExitChange(), f.dev.size, f.c.tableApart)
				}
				return answer, nil
			})
			c, run := f.c, f.run
			t.Cleanup(func() {
				c.reloadMu.Lock()
				done := c.endPending()
				c.reloadMu.Unlock()
				if done != nil {
					waitRecoverLate(t, done)
				}
			})

			var asked time.Time
			var done <-chan struct{}
			func() {
				c.reloadMu.Lock()
				defer c.reloadMu.Unlock()
				asked = run.asked
				if err, back := c.moveDevice(run); err != nil || back != nil {
					t.Fatalf("move device failed with %v, restoration %v", err, back)
				}
				if f.dev.size != 1360 || c.Mesh.Steering() != run.tun.steering {
					t.Fatal("device did not take the proposed settings")
				}
				wait, cancel := context.WithCancel(run.wait)
				run.wait = wait
				cancel()
				err := c.refuseFinal(run, cause)
				if !errors.Is(err, final) || !errors.Is(err, kernel.ErrUnrestored) {
					t.Fatalf("final refusal lost a cause in %v", err)
				}
				if offers != 1 || run.back != answer || !c.tableApart {
					t.Fatalf("got %d return offers, original answer %t, tableApart %t", offers, run.back == answer, c.tableApart)
				}
				held := c.pending
				if held == nil || held.run != run || held.answer != answer || held.stopped || held.done == nil ||
					!errors.Is(held.refusal, final) || !errors.Is(held.refusal, kernel.ErrUnrestored) {
					t.Fatal("restoration worker did not take the outstanding answer and refusal")
				}
				status := c.lateReload.Load()
				if status == nil || status.State != control.ReloadRestoring || status.Path != run.path ||
					status.Since != asked || !status.At.IsZero() || status.Error != cause.Error() {
					t.Fatalf("status before restoration answer = %+v", status)
				}
				done = held.done
			}()

			select {
			case <-done:
				t.Fatal("restoration worker ended before the answer")
			default:
			}
			answer <- tc.reply
			waitRecoverLate(t, done)

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			if c.pending != nil || !c.tableApart {
				t.Fatalf("after restoration answer pending = %t, tableApart = %t", c.pending != nil, c.tableApart)
			}
			served := c.serving.Load()
			if served.cfg != run.oldView.cfg || served.result.Applies || served.result.Failure != "apply failed: retable" {
				t.Fatal("late answer did not preserve the served configuration and trust refusal")
			}
			if c.requested.steering != f.prior || c.Mesh.Steering() != f.prior || f.dev.size != 1430 {
				t.Fatal("late answer changed the accepted exit or restored device")
			}
			status := c.lateReload.Load()
			if status == nil || status.State != control.ReloadRefused || status.Path != run.path ||
				status.Since != asked || status.At.IsZero() {
				t.Fatalf("status after restoration answer = %+v", status)
			}
			if tc.reply == nil {
				if status.Error != cause.Error() {
					t.Fatalf("late acceptance changed the final refusal to %q", status.Error)
				}
			} else if !strings.Contains(status.Error, cause.Error()) || !strings.Contains(status.Error, tc.reply.Error()) {
				t.Fatalf("late refusal lost a cause in %q", status.Error)
			}
		})
	}
}

func waitRecoverLate(t *testing.T, done <-chan struct{}) {
	t.Helper()
	const timeout = 5 * time.Second
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal("restoration worker did not finish")
	}
}
