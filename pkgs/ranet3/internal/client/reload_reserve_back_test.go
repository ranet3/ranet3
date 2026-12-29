// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReloadReserveBack(t *testing.T) {
	filter := errors.New("the antispoof filter refused the overlay")
	lost := errors.New("the reconciler refused the previous table")
	for _, test := range []struct {
		name      string
		immediate bool
		answer    error
		stop      bool
	}{
		{name: "accepted at handoff", immediate: true},
		{name: "accepted later"},
		{name: "refused later", answer: lost},
		{name: "abandoned on stop", stop: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, path, tables, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
			old := c.config()
			old.Overlay = overlayOf("192.0.2.0/24")
			border := &borderRecord{border: *old.Border()}
			c.SetBorder(border)
			next := *old
			next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
			next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
			writeConfig(t, path, &next)

			confirmed, back := make(chan error, 1), make(chan error, 1)
			confirmed <- nil
			if test.immediate {
				back <- nil
			}
			tables.answers = []chan error{confirmed, back}
			budget, end := context.WithCancelCause(context.Background())
			defer end(nil)
			c.passes = func() (context.Context, context.CancelFunc) { return budget, func() {} }

			following := followClientReload(t, c, tables)
			reloads := func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }
			var reserves, releases, eventsAtRelease int
			var statusAtRelease *control.ReloadStatus
			r := c.reconcilerNow()
			r.Reserve = func() (func(), <-chan struct{}, error) {
				reserves++
				if reserves != releases+1 {
					return nil, nil, errors.New("the previous reservation is still held")
				}
				n := reserves
				return func() {
					releases++
					if releases != n {
						t.Errorf("release %d belongs to reservation %d", releases, n)
					}
					if c.reloadMu.TryLock() {
						c.reloadMu.Unlock()
						t.Error("released without holding reloadMu")
					} else if c.pending != nil {
						t.Error("released while a reload was pending")
					}
					if n == 1 {
						statusAtRelease = c.lateReload.Load()
						eventsAtRelease = len(bus.Recorded(reloads, 0))
					}
				}, nil, nil
			}
			r.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
				answer, err := tables.setTable(table, overlay, announced)
				n := tables.handed()
				if reserves != 1 || releases != 0 {
					t.Errorf("table %d saw %d reservations and %d releases, want 1 and 0", n, reserves, releases)
				}
				// Only the filter request behind the proposal may fail.
				border.mu.Lock()
				if n == 1 {
					border.refusal = filter
				} else {
					border.refusal = nil
				}
				border.mu.Unlock()
				if n == 2 && !test.immediate {
					end(errPassWait)
				}
				return answer, err
			}
			c.SetReconciler(r)

			asked := time.Now()
			var err error
			within(t, "reload to return", func() {
				err = c.reloadFrom(path, TrustOrigin{Trigger: "socket"}, asked)
			})
			want := filter.Error()
			if !test.immediate {
				want += "\nconfig: the daemon has not recorded a result for restoring the previous cap.table"
			}
			if !errors.Is(err, filter) || errors.Is(err, errReloadPending) || err.Error() != want {
				t.Fatalf("reload returned %v, want %q", err, want)
			}
			if tables.handed() != 2 || reserves != 1 {
				t.Fatalf("reload handed over %d tables under %d reservations, want 2 and 1", tables.handed(), reserves)
			}
			if len(confirmed) != 0 || test.immediate && len(back) != 0 {
				t.Fatal("reload left an immediate answer unread")
			}
			if !test.immediate {
				if releases != 0 {
					t.Fatalf("caller released %d times with restoration pending", releases)
				}
				held := pendingOf(c)
				if held == nil || held.answer != back || !errors.Is(held.refusal, filter) {
					t.Fatal("reload did not leave the previous table awaiting its answer")
				}
				status := c.Status().Reload
				if status == nil || status.State != control.ReloadRestoring || status.Path != path ||
					status.Since != asked.UTC() || !status.At.IsZero() || status.Error != filter.Error() {
					t.Fatalf("status while restoring = %+v", status)
				}
				if c.config() != old {
					t.Fatal("reload replaced the configuration while restoration was pending")
				}
				attrs, pending := nextReload(t, c, following)
				if !pending || attrs["path"] != path || attrs["stage"] != "reborder" || attrs["err"] != want {
					t.Fatalf("event while restoring = %v, pending = %t", attrs, pending)
				}
				if test.stop {
					within(t, "stop without a restoration answer", c.BeginStop)
					awaited(t, "restoration worker to finish", held.done)
				} else {
					answerReload(t, c, back, test.answer)
				}
			}

			if reserves != 1 || releases != 1 {
				t.Fatalf("reload ended with %d reservations and %d releases, want 1 each", reserves, releases)
			}
			want = filter.Error()
			count, stage := 1, "reborder"
			if test.immediate {
				if statusAtRelease != nil {
					t.Errorf("status at release after immediate restoration = %+v, want none", statusAtRelease)
				}
			} else {
				count, stage = 2, "retable back"
				switch {
				case test.stop:
					want += "\n" + errBackUnjudged.Error()
				case test.answer != nil:
					want += "\nconfig: the cap.table before the reload could not be put back: " + test.answer.Error()
				}
				s := statusAtRelease
				if s == nil || s.State != control.ReloadRefused || s.Path != path ||
					s.Since != asked.UTC() || s.At.IsZero() || s.Error != want {
					t.Errorf("status at release = %+v, want refusal with %q", s, want)
				}
			}
			if total := len(bus.Recorded(reloads, 0)); eventsAtRelease != count || total != count {
				t.Errorf("had %d reload events at release and %d at completion, want %d", eventsAtRelease, total, count)
			}
			attrs, pending := nextReload(t, c, following)
			if pending || c.config() != old {
				t.Fatal("refusal left a pending reload or replaced the configuration")
			}
			if attrs["path"] != path || attrs["stage"] != stage || attrs["err"] != want {
				t.Errorf("final event = %v, want stage %q and error %q", attrs, stage, want)
			}
			if test.stop {
				return
			}
			release, err := c.admitTable(context.Background(), time.Now().Add(control.PassWait), "reload", "reload again", errAskedLate)
			if err != nil {
				t.Fatalf("next admission failed with %v", err)
			}
			release()
			c.reloadMu.Unlock()
			if reserves != 2 || releases != 2 {
				t.Errorf("after next admission got %d reservations and %d releases, want 2 each", reserves, releases)
			}
		})
	}
}
