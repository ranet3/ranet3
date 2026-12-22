// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitDeviceFailedRestore(t *testing.T) {
	const (
		oldMTU   = 1360
		budget   = 1384
		mismatch = "the old tun mtu did not read back"
	)
	short, long := restorePath(t, 1), restorePath(t, 3)
	for _, tc := range []struct {
		name           string
		prior, interim *srv6.SteerTable
		writeErr       error
		size           int
		unavailable    bool
		reads          int
	}{
		{name: "refused", prior: long, interim: short, writeErr: errors.New("old mtu refused"), reads: 1},
		{name: "unavailable", prior: short, interim: long, size: oldMTU, unavailable: true, reads: 2},
		{name: "different", prior: long, interim: short, size: budget, reads: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, dev := restoreClient(t, tc.prior, oldMTU)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			tun := tunPlan{tables: true, steering: tc.interim, from: budget, to: 1312, final: 1344}
			run := &reloadRun{tun: tun}
			run.table.final = func() (<-chan error, error) {
				t.Fatal("device change offered the final table")
				return nil, nil
			}

			if refused, restoreErr := c.moveDevice(run); refused != nil || restoreErr != nil {
				t.Fatalf("moveDevice returned %v and %v", refused, restoreErr)
			}
			if dev.reads != 1 || !slices.Equal(dev.writes, []int{tun.to}) || dev.size != tun.to {
				t.Fatalf("move got %d reads, writes %v and mtu %d, want 1, [%d] and %d", dev.reads, dev.writes, dev.size, tun.to, tun.to)
			}
			if c.Mesh.Steering() != tc.interim {
				t.Fatal("move did not install the interim steering")
			}

			dev.set = func(int) error {
				if dev.reads != 1 {
					t.Fatalf("got %d mtu reads before the reverse write, want 1", dev.reads)
				}
				if tc.writeErr == nil {
					dev.size, dev.unavailable = tc.size, tc.unavailable
				}
				return tc.writeErr
			}
			err := c.restoreDevice(run)
			if tc.writeErr != nil {
				if !errors.Is(err, tc.writeErr) || strings.Contains(err.Error(), mismatch) {
					t.Fatalf("restoreDevice returned %v, want the write refusal %v", err, tc.writeErr)
				}
			} else if err == nil || err.Error() != mismatch {
				t.Fatalf("restoreDevice returned %v, want %q", err, mismatch)
			}
			if dev.reads != tc.reads || !slices.Equal(dev.writes, []int{tun.to, oldMTU}) {
				t.Fatalf("got %d reads and writes %v, want %d and [%d %d]", dev.reads, dev.writes, tc.reads, tun.to, oldMTU)
			}
			if !slices.Equal(dev.seen, []*srv6.SteerTable{short, short}) {
				t.Fatal("both mtu writes must see the shorter path")
			}
			if c.Mesh.Steering() != tc.prior {
				t.Fatal("failed restore did not put back the prior steering")
			}
			if run.tun != tun || run.table.final == nil || c.serving.Load() != nil || c.tableApart {
				t.Fatal("failed restore changed the reload or committed state")
			}

			next := restorePath(t, 2)
			c.Mesh.SetSteering(next)
			if err := c.restoreDevice(run); err != nil {
				t.Fatalf("second restoreDevice returned %v", err)
			}
			if dev.reads != tc.reads || len(dev.writes) != 2 || c.Mesh.Steering() != next {
				t.Fatalf("second restore touched the device, got %d reads, writes %v and steering changed %t", dev.reads, dev.writes, c.Mesh.Steering() != next)
			}
		})
	}
}
