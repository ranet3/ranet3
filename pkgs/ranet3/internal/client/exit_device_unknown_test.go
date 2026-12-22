// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import "testing"

func TestExitDeviceUnknownMTU(t *testing.T) {
	const (
		from   = 1400
		actual = 1376
		to     = 1320
	)
	for _, tc := range []struct {
		name           string
		unknownPrior   bool
		unknownCurrent bool
		want           int
	}{
		{"prior", true, false, from},
		{"current", false, true, actual},
		{"both", true, true, from},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior, interim := restorePath(t, 3), restorePath(t, 1)
			c, dev := restoreClient(t, prior, actual)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			tun := tunPlan{tables: true, steering: interim, from: from, to: to, final: 1352}
			run := &reloadRun{tun: tun}
			run.table.final = func() (<-chan error, error) {
				t.Fatal("unexpected final table offer")
				return nil, nil
			}
			dev.unavailable = tc.unknownPrior
			dev.set = func(mtu int) error {
				if dev.reads != 1 {
					t.Fatalf("got %d MTU reads before write %d, want 1", dev.reads, len(dev.writes))
				}
				dev.size, dev.unavailable = mtu, false
				return nil
			}

			if refused, restoreErr := c.moveDevice(run); refused != nil || restoreErr != nil {
				t.Fatalf("moveDevice returned (%v, %v), want (nil, nil)", refused, restoreErr)
			}
			if dev.reads != 1 || len(dev.writes) != 1 || dev.writes[0] != to {
				t.Fatalf("moveDevice got %d reads and writes %v, want 1 read and [%d]", dev.reads, dev.writes, to)
			}
			if got := c.Mesh.Steering(); dev.seen[0] != interim || got != interim {
				t.Fatalf("steering during and after move was %p and %p, want %p both times", dev.seen[0], got, interim)
			}

			dev.unavailable = tc.unknownCurrent
			if err := c.restoreDevice(run); err != nil {
				t.Fatalf("restoreDevice failed with %v", err)
			}
			if dev.reads != 2 || len(dev.writes) != 2 || dev.writes[1] != tc.want {
				t.Fatalf("got %d reads and writes %v, want 2 reads and [%d %d]", dev.reads, dev.writes, to, tc.want)
			}
			if got := c.Mesh.Steering(); dev.seen[1] != interim || got != prior {
				t.Fatalf("steering during and after restore was %p and %p, want %p and %p", dev.seen[1], got, interim, prior)
			}
			if run.tun != tun {
				t.Fatalf("restore left tun %+v, want %+v", run.tun, tun)
			}
		})
	}
}
