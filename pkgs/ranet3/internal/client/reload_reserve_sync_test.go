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
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReloadReserveSync(t *testing.T) {
	refused := errors.New("the reconciler refused the table")
	for _, tc := range []struct {
		name      string
		noReserve bool
		missing   bool
		moved     bool
		ready     bool
		refusal   error
	}{
		{name: "without Reserve", noReserve: true, moved: true},
		{name: "missing file", missing: true},
		{name: "unchanged table"},
		{name: "accepted without an answer", moved: true},
		{name: "refused at handoff", moved: true, refusal: refused},
		{name: "refusal ready on entry", moved: true, ready: true, refusal: refused},
		{name: "acceptance ready on entry", moved: true, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, path, tables, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
			old := c.config()
			next := *old
			wantTables := 0
			if tc.moved {
				next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
				wantTables = 1
			}
			var loadErr error
			if tc.missing {
				path += ".missing"
				_, loadErr = config.Load(path)
				if loadErr == nil {
					t.Fatal("the missing file loaded")
				}
			} else {
				writeConfig(t, path, &next)
			}

			following := followClientReload(t, c, tables)
			reloadCount := func() int {
				return len(bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0))
			}
			var reserves, releases int
			r := c.reconcilerNow()
			if tc.noReserve {
				r.Reserve = nil
			} else {
				r.Reserve = func() (func(), <-chan struct{}, error) {
					reserves++
					if reserves != releases+1 {
						return nil, nil, errors.New("the previous reservation is still held")
					}
					return func() {
						releases++
						if c.reloadMu.TryLock() {
							defer c.reloadMu.Unlock()
							t.Error("release ran without reloadMu held")
						}
						if c.pending != nil {
							t.Error("release ran with a pending reload")
						}
						if n := reloadCount(); n != 1 {
							t.Errorf("release saw %d reload events, want one", n)
						}
					}, nil, nil
				}
			}
			c.SetReconciler(r)
			var answer chan error
			var err error
			if tc.ready {
				answer = make(chan error, 1)
				answer <- tc.refusal
				tables.answers = []chan error{answer}
				spentWait(c)
				err = c.ReloadFrom(path)
			} else {
				tables.refusal = tc.refusal
				err = reloadReserveSyncSocket(t, c, path)
			}

			if n := reloadCount(); n != 1 {
				t.Fatalf("got %d reload events, want one", n)
			}
			attrs, pending := nextReload(t, c, following)
			if pending || c.lateReload.Load() != nil {
				t.Fatal("the synchronous reload left a pending or late result")
			}
			if !tc.noReserve && (reserves != 1 || releases != 1) {
				t.Fatalf("the reload reserved %d times and released %d times, want one each", reserves, releases)
			}
			if got := tables.handed(); got != wantTables {
				t.Errorf("the reconciler got %d tables, want %d", got, wantTables)
			}
			if len(answer) != 0 {
				t.Error("the reload left the ready answer unread")
			}
			if tc.missing {
				if err == nil || err.Error() != loadErr.Error() {
					t.Fatalf("the reload returned %v, want the file error %v", err, loadErr)
				}
			} else if !errors.Is(err, tc.refusal) {
				t.Fatalf("the reload returned %v, want %v", err, tc.refusal)
			}

			if attrs["path"] != path || attrs["state"] != "" {
				t.Errorf("want the final event for the requested file, got %v", attrs)
			}
			if err != nil {
				stage := ""
				if tc.refusal != nil {
					stage = "retable"
				}
				if attrs["err"] != err.Error() || attrs["stage"] != stage || attrs["applied"] != "" {
					t.Errorf("the event %v did not record the refusal %v at stage %q", attrs, err, stage)
				}
				if c.config() != old {
					t.Error("the refused reload applied the file")
				}
			} else {
				if attrs["err"] != "" || attrs["stage"] != "" {
					t.Errorf("the successful reload recorded %v", attrs)
				}
				got := c.config()
				if tc.moved && (got == old || got.Cap.Table == nil || got.Cap.Table.Reconcile != next.Cap.Table.Reconcile) {
					t.Error("the accepted table did not reach the serving configuration")
				}
			}

			reloadReserveSyncNext(t, c)
			if !tc.noReserve && (reserves != 2 || releases != 2) {
				t.Errorf("after the next admission got %d reservations and %d releases, want two each", reserves, releases)
			}
		})
	}
}

func reloadReserveSyncSocket(t *testing.T, c *Client, path string) error {
	t.Helper()
	c.SetConfigPath(path)
	result, err := c.Reload(context.Background())
	if len(result.Missed) != 0 {
		t.Errorf("the synchronous reload missed %v", result.Missed)
	}
	if err == nil && (len(result.Acted) != 1 || result.Acted[0] != path) {
		t.Errorf("the reload acted on %v, want the requested file", result.Acted)
	}
	if err != nil && len(result.Acted) != 0 {
		t.Errorf("the refused reload acted on %v", result.Acted)
	}
	return err
}

func reloadReserveSyncNext(t *testing.T, c *Client) {
	t.Helper()
	release, err := c.admitTable(context.Background(), time.Now().Add(control.PassWait), "reload", "reload again", errAskedLate)
	if err != nil {
		t.Fatalf("the next admission failed with %v", err)
	}
	defer c.reloadMu.Unlock()
	if release == nil {
		t.Fatal("the next admission returned no release")
	}
	release()
}
