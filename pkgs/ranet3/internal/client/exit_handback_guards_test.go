// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestRetableBackGuards(t *testing.T) {
	for _, tc := range []struct {
		name       string
		noServed   bool
		noRequest  bool
		noStamp    bool
		noCallback bool
	}{
		{name: "missing served table", noServed: true},
		{name: "missing requested table", noRequest: true},
		{name: "unstamped request", noStamp: true},
		{name: "missing Table callback", noCallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, run, check := handbackPair(t, "path", true)
			served, requested := run.oldView.cfg.Cap.Table, c.requested.table
			if served == nil || run.cfg.Cap.Table == nil || served.Proto == run.cfg.Cap.Table.Proto {
				t.Fatal("expected distinct served and proposed tables")
			}
			if requested == nil {
				t.Fatal("missing prepared request")
			}
			change := requested.ExitChange()
			if change == 0 || c.exitChange <= change {
				t.Fatalf("want 0 < requested change (%d) < issued change (%d)", change, c.exitChange)
			}

			calls := 0
			var r Reconciler
			if !tc.noCallback {
				r.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					calls++
					answer := make(chan error, 1)
					answer <- nil
					return answer, nil
				}
			}
			c.SetReconciler(r)
			if (c.reconcilerNow().Table == nil) != tc.noCallback {
				t.Fatal("unexpected Table callback presence")
			}

			switch {
			case tc.noServed:
				run.oldView.cfg.Cap.Table = nil
			case tc.noRequest:
				c.requested.table = nil
			case tc.noStamp:
				*requested = requested.WithExitChange(0)
				if requested.ExitChange() != 0 {
					t.Fatal("could not clear the requested change")
				}
			}

			c.reloadMu.Lock()
			judged, err := c.retableBack(run)
			c.reloadMu.Unlock()
			if judged || err == nil {
				t.Errorf("retableBack = (%t, %v), want (false, error)", judged, err)
			}
			if calls != 0 {
				t.Errorf("Table calls = %d, want 0", calls)
			}
			if run.back != nil {
				t.Error("rejected handback left an outstanding answer")
			}

			switch {
			case tc.noServed:
				if run.oldView.cfg.Cap.Table != nil {
					t.Error("retableBack filled in the missing served table")
				}
				run.oldView.cfg.Cap.Table = served
			case tc.noRequest:
				if c.requested.table != nil {
					t.Error("retableBack filled in the missing requested table")
				}
				c.requested.table = requested
			case tc.noStamp:
				if c.requested.table != requested || requested.ExitChange() != 0 {
					t.Error("retableBack replaced or stamped the unstamped request")
				}
				*requested = requested.WithExitChange(change)
			case tc.noCallback:
				if c.reconcilerNow().Table != nil {
					t.Error("retableBack installed a Table callback")
				}
			}
			check()
		})
	}
}
