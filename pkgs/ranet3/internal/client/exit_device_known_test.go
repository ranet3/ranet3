// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitDeviceKnownMTUAfterGap(t *testing.T) {
	short, long := restorePath(t, 1), restorePath(t, 3)
	if short.Overhead() >= long.Overhead() {
		t.Fatalf("path overheads are %d and %d, want the first smaller", short.Overhead(), long.Overhead())
	}

	for _, tc := range []struct {
		name        string
		prior, next *srv6.SteerTable
		priorMTU    int
	}{
		{"longer path", short, long, 1408},
		{"shorter path", long, short, 1344},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, dev := restoreClient(t, tc.prior, tc.priorMTU)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			served := &servingState{}
			c.serving.Store(served)
			tun := tunPlan{tables: true, steering: tc.next, from: 1424, to: 1376, final: 1392}
			run := &reloadRun{oldView: served, tun: tun}
			run.table.final = func() (<-chan error, error) {
				t.Fatal("device change offered the final table")
				return nil, nil
			}
			dev.set = func(mtu int) error {
				if dev.reads != 1 {
					t.Fatalf("setting MTU to %d after %d reads, want 1", mtu, dev.reads)
				}
				dev.size = mtu
				return nil
			}

			if refused, restoreErr := c.moveDevice(run); refused != nil || restoreErr != nil {
				t.Fatalf("moveDevice returned (%v, %v), want (nil, nil)", refused, restoreErr)
			}
			if dev.reads != 1 || !slices.Equal(dev.writes, []int{tun.to}) || dev.size != tun.to {
				t.Fatalf("after move got %d reads, writes %v and MTU %d, want 1, [%d] and %d",
					dev.reads, dev.writes, dev.size, tun.to, tun.to)
			}
			if len(dev.seen) != 1 || dev.seen[0] != short || c.Mesh.Steering() != tc.next {
				t.Fatalf("move saw steering %v and left %p, want [%p] and %p", dev.seen, c.Mesh.Steering(), short, tc.next)
			}
			if run.tun != tun || run.table.final == nil || c.serving.Load() != served {
				t.Fatal("move changed the reload or the served configuration")
			}

			const operatorMTU = 1360
			c.reloadMu.Unlock()
			dev.size = operatorMTU
			c.reloadMu.Lock()

			if err := c.restoreDevice(run); err != nil {
				t.Fatalf("restoreDevice returned %v", err)
			}
			writes := []int{tun.to, tc.priorMTU}
			if dev.reads != 2 || !slices.Equal(dev.writes, writes) || dev.size != tc.priorMTU {
				t.Fatalf("after restore got %d reads, writes %v and MTU %d, want 2, %v and %d",
					dev.reads, dev.writes, dev.size, writes, tc.priorMTU)
			}
			if !slices.Equal(dev.seen, []*srv6.SteerTable{short, short}) || c.Mesh.Steering() != tc.prior {
				t.Fatalf("setters saw steering %v and restore left %p, want [%p %p] and %p",
					dev.seen, c.Mesh.Steering(), short, short, tc.prior)
			}
			if run.tun != tun || run.table.final == nil || c.serving.Load() != served {
				t.Fatal("restore changed the reload or the served configuration")
			}

			dev.size = operatorMTU
			c.Mesh.SetSteering(tc.next)
			if err := c.restoreDevice(run); err != nil {
				t.Fatalf("second restoreDevice returned %v", err)
			}
			if dev.reads != 2 || !slices.Equal(dev.writes, writes) || dev.size != operatorMTU || c.Mesh.Steering() != tc.next {
				t.Fatalf("second restore changed the device, got %d reads, writes %v, MTU %d and steering %p",
					dev.reads, dev.writes, dev.size, c.Mesh.Steering())
			}
		})
	}
}
