// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"testing"
)

func TestExitDeviceInitialRefusal(t *testing.T) {
	const (
		actual = 1376
		from   = 1360
		to     = 1328
	)
	first := errors.New("initial mtu write refused")
	reverse := errors.New("reverse mtu write refused")
	short, long := restorePath(t, 1), restorePath(t, 3)

	for _, tc := range []struct {
		name              string
		longer            bool
		priorUnavailable  bool
		current, readback int
		reverseErr        error
		wantWrites        []int
		wantReads         int
		wantMismatch      bool
	}{
		{
			name: "unchanged", current: actual,
			wantWrites: []int{to}, wantReads: 2,
		},
		{
			name: "unreadable prior", priorUnavailable: true, current: to,
			wantWrites: []int{to}, wantReads: 2,
		},
		{
			name: "unreadable current", current: 0,
			wantWrites: []int{to}, wantReads: 2,
		},
		{
			name: "restored", current: to, readback: actual,
			wantWrites: []int{to, actual}, wantReads: 3,
		},
		{
			name: "longer path and partial change", longer: true, current: from, readback: actual,
			wantWrites: []int{to, actual}, wantReads: 3,
		},
		{
			name: "reverse refused", current: to, reverseErr: reverse,
			wantWrites: []int{to, actual}, wantReads: 2,
		},
		{
			name: "wrong readback", current: to, readback: from,
			wantWrites: []int{to, actual}, wantReads: 3, wantMismatch: true,
		},
		{
			name: "unreadable readback", current: to, readback: 0,
			wantWrites: []int{to, actual}, wantReads: 3, wantMismatch: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior, next := long, short
			if tc.longer {
				prior, next = short, long
			}
			c, dev := restoreClient(t, prior, actual)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()

			tun := tunPlan{tables: true, steering: next, from: from, to: to, final: 1392}
			run := &reloadRun{tun: tun}
			run.table.final = func() (<-chan error, error) {
				t.Fatal("device step offered the final table")
				return nil, nil
			}
			dev.unavailable = tc.priorUnavailable
			dev.set = func(mtu int) error {
				n := len(dev.writes)
				if n > len(tc.wantWrites) || mtu != tc.wantWrites[n-1] {
					t.Fatalf("mtu writes %v, want %v", dev.writes, tc.wantWrites)
				}
				if dev.reads != n {
					t.Fatalf("write %d after %d reads, want %d reads", n, dev.reads, n)
				}
				// The shorter path must be in force at both writes.
				if got := dev.seen[n-1]; got != short {
					t.Fatalf("steering at write %d = %p, want %p", n, got, short)
				}

				size, err := tc.current, first
				if n == 2 {
					if tc.reverseErr != nil {
						return tc.reverseErr
					}
					size, err = tc.readback, nil
				}
				dev.unavailable = size == 0
				if !dev.unavailable {
					dev.size = size
				}
				return err
			}

			refused, restoreErr := c.moveDevice(run)
			if errors.Unwrap(refused) != first {
				t.Fatalf("initial refusal = %v, want the first setter error alone", refused)
			}
			switch {
			case tc.reverseErr != nil:
				if errors.Unwrap(restoreErr) != tc.reverseErr {
					t.Fatalf("restore error = %v, want the reverse setter error alone", restoreErr)
				}
			case tc.wantMismatch:
				if restoreErr == nil || restoreErr.Error() != "the old tun mtu did not read back" {
					t.Fatalf("restore error = %v, want the mtu readback error", restoreErr)
				}
			case restoreErr != nil:
				t.Fatalf("unexpected restore error %v", restoreErr)
			}
			if dev.reads != tc.wantReads || len(dev.writes) != len(tc.wantWrites) {
				t.Fatalf("got %d reads and writes %v, want %d reads and writes %v",
					dev.reads, dev.writes, tc.wantReads, tc.wantWrites)
			}
			if got := c.Mesh.Steering(); got != prior {
				t.Fatalf("steering after refusal = %p, want %p", got, prior)
			}

			later := restorePath(t, 2)
			c.Mesh.SetSteering(later)
			if err := c.restoreDevice(run); err != nil {
				t.Fatalf("restore after initial refusal returned %v", err)
			}
			if dev.reads != tc.wantReads || len(dev.writes) != len(tc.wantWrites) || c.Mesh.Steering() != later {
				t.Fatalf("restore touched the device after refusal, got %d reads, writes %v and steering %p",
					dev.reads, dev.writes, c.Mesh.Steering())
			}
			if run.tun != tun || run.table.final == nil || c.serving.Load() != nil {
				t.Fatal("initial refusal changed the reload or published a configuration")
			}
		})
	}
}
