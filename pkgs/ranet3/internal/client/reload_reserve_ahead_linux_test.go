// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
)

// A reload of a node without cap.exit that has the lock ahead of a down, a disable of the reconciler or the daemon's stop
// is applied. Where it lets go of the lock until the reconciler has deleted a kill switch, it is applied behind a down and
// a disable, and a stop that begins meanwhile refuses it, with nothing of it handed over, served, pending or recorded.
func TestReloadOfANodeWithoutAnExitGivesWayToNoVerb(t *testing.T) {
	for name, verb := range map[string]func(*Client) error{
		"down": func(c *Client) error { _, err := c.Down(context.Background()); return err },
		"disable": func(c *Client) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false)
			return err
		},
		"stop": func(c *Client) error { c.BeginStop(); return nil },
	} {
		for _, deletes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, deletion %t", name, deletes), func(t *testing.T) {
				p := publishOf(t, nil)
				p.settle(p.stamp(), aheadOff)
				p.publish()
				adapter := p.c.reconcilerNow()
				reserve := adapter.Reserve
				ended := make(chan struct{})
				var failed error
				asked := false
				// yields counts the verbs that wait for the lock, by more.
				yields := func(more int) int {
					p.c.waitMu.Lock()
					defer p.c.waitMu.Unlock()
					p.c.yields += more
					return p.c.yields
				}
				if !deletes {
					// One asked for the lock before the reload has it, and the verb asks behind the reload's checks.
					yields(1)
				}
				adapter.Reserve = func() (func(), <-chan struct{}, error) {
					if asked {
						return reserve()
					}
					asked = true
					go func() {
						defer close(ended)
						failed = verb(p.c)
					}()
					if deletes {
						return nil, ended, nil
					}
					waitFor(t, 5*time.Second, "the verb to wait for the lock", func() bool { return yields(0) == 2 })
					yields(-1)
					return reserve()
				}
				p.c.SetReconciler(adapter)

				before, tables := p.c.config(), len(p.leaf.tables)
				next := *before
				publishTable(&next)
				writeConfig(t, p.path, &next)
				err := p.c.ReloadFrom(p.path)
				awaited(t, "the verb to end", ended)
				if failed != nil {
					t.Fatalf("the verb failed: %v", failed)
				}
				if name == "stop" && deletes {
					if want := "control: this node is stopping, so it cannot reload"; err == nil || err.Error() != want || p.c.config() != before || len(p.leaf.tables) != tables {
						t.Fatalf("the reload behind the stop ended with %v and %d tables, want %q and none", err, len(p.leaf.tables)-tables, want)
					}
					if !p.c.reloadMu.TryLock() {
						t.Fatal("the refused reload kept the lock from the stop")
					}
					defer p.c.reloadMu.Unlock()
					if p.c.pending != nil || p.c.lateReload.Load() != nil || p.c.steeringPending || yields(0) != 0 || p.leaf.released != len(p.leaf.writes) {
						t.Errorf("behind the stop the node keeps the reload %+v, the record %+v and a request %t, with %d verbs waiting and %d of %d reservations released",
							p.c.pending, p.c.lateReload.Load(), p.c.steeringPending, yields(0), p.leaf.released, len(p.leaf.writes))
					}
					return
				}
				if err != nil || len(p.leaf.tables) != tables+1 || p.c.config().Cap.Table.Reconcile != next.Cap.Table.Reconcile {
					t.Fatalf("the reload ended with %v and %d tables, want it applied with one", err, len(p.leaf.tables)-tables)
				}
				if got := lastReload(t, p.c.events); got["err"] != "" || !slices.Contains([]string{"", control.ReloadApplied}, got["state"]) {
					t.Errorf("the reload was recorded as %v", got)
				}
			})
		}
	}
}
