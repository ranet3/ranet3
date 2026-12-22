// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"testing"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitDeviceSteady(t *testing.T) {
	short, long := restorePath(t, 1), restorePath(t, 3)
	other := restorePath(t, 2)
	for _, tc := range []struct {
		name              string
		delayed, tables   bool
		prior, next, want *srv6.SteerTable
		final             int
	}{
		{name: "from nil", delayed: true, tables: true, next: short, want: short, final: 1400},
		{name: "to nil", delayed: true, tables: true, prior: long, next: nil, want: nil, final: 1400},
		{name: "replace", delayed: true, tables: true, prior: long, next: short, want: short, final: 1320},
		{name: "no tables", delayed: true, prior: short, next: restorePath(t, 1), want: short, final: 1400},
		{name: "ordinary", tables: true, prior: short, next: long, want: short, final: 1320},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const size = 1360
			c, dev := restoreClient(t, tc.prior, size)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			tun := tunPlan{tables: tc.tables, steering: tc.next, from: 1320, to: 1320, final: tc.final}
			run := &reloadRun{tun: tun}
			if tc.delayed {
				run.table.final = func() (<-chan error, error) {
					t.Fatal("device step offered the final table")
					return nil, nil
				}
			}

			if refused, restoreErr := c.moveDevice(run); refused != nil || restoreErr != nil {
				t.Fatalf("moveDevice returned (%v, %v), want (nil, nil)", refused, restoreErr)
			}
			if got := c.Mesh.Steering(); got != tc.want {
				t.Fatalf("steering after move = %p, want %p", got, tc.want)
			}
			if dev.reads != 0 || len(dev.writes) != 0 || dev.size != size {
				t.Fatalf("move left MTU %d after %d reads and writes %v", dev.size, dev.reads, dev.writes)
			}
			if run.tun != tun || (run.table.final != nil) != tc.delayed || c.serving.Load() != nil {
				t.Fatal("move changed the reload settings or published a configuration")
			}

			for attempt := 1; attempt <= 2; attempt++ {
				want := tc.prior
				if tc.want == tc.prior || attempt == 2 {
					// A restore with nothing to undo must leave a later table in place.
					c.Mesh.SetSteering(other)
					want = other
				}
				if err := c.restoreDevice(run); err != nil {
					t.Fatalf("restoreDevice call %d returned %v", attempt, err)
				}
				if got := c.Mesh.Steering(); got != want {
					t.Fatalf("steering after restore %d = %p, want %p", attempt, got, want)
				}
				if dev.reads != 0 || len(dev.writes) != 0 || dev.size != size {
					t.Fatalf("restore %d left MTU %d after %d reads and writes %v", attempt, dev.size, dev.reads, dev.writes)
				}
				if run.tun != tun || (run.table.final != nil) != tc.delayed || c.serving.Load() != nil {
					t.Fatalf("restore %d changed the reload settings or published a configuration", attempt)
				}
			}
		})
	}
}
