// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
)

// While the first table of a reload waits for its switch, the report is of the
// table in force, which that wait keeps from being in place, and names no
// change as blocked. The log and the status tell of the wait.
func TestFirstReloadWaitsUnderNoIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const inForce, askedChange, lastChange uint64 = 1, 2, 3
		r, _, k := rejectingHarness(t, nil, coverAddresses...)
		r.plat = struct {
			platform
			coverer
			scoper
			lengthKeyer
		}{k, k, k, k}
		direct := r.Table()
		direct.change = inForce
		r.table = direct
		r.inForce.Store(&direct)
		asked := direct.WithExit(&ExitMode{Fallback: FallbackNone}, netip.Addr{}, nil, false, askedChange)
		last := direct.WithExit(nil, netip.Addr{}, nil, false, lastChange)
		first, delayed := last.FirstForReload(asked, false)
		if !delayed || first.change != 0 || !first.writesFallback() {
			t.Fatalf("the first table is %+v, want an unstamped one that keeps the switch", first)
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		fault := errors.New("reject refused")
		k.failReject = map[netip.Prefix]error{}
		for _, key := range rejectKeys[1:] {
			k.failReject[key] = fault
		}
		offer := func(table Table, holds uint64, blocked uint64) {
			t.Helper()
			if answer, err := r.SetTable(table, coverOverlay, nil); err != nil || answer != nil {
				t.Fatalf("the offer of %d returned %v, %v", table.change, answer, err)
			}
			synctest.Wait()
			report, _, _, _ := r.ExitReports()
			waits := holds != table.change
			if report.Change != holds || report.Blocked != blocked || strings.Contains(report.AdoptionError, fault.Error()) != (blocked != 0) {
				t.Fatalf("with %d offered the turn reports %+v, want %d in force and %d blocked", table.change, report, holds, blocked)
			}
			for _, change := range []uint64{0, inForce, askedChange, lastChange} {
				for _, asks := range []bool{false, true} {
					if want := !waits && change == holds && !asks; report.InPlace(change, asks) != want {
						t.Errorf("with %d offered the report has %d in place %t, asked for the switch %t: %+v", table.change, change, !want, asks, report)
					}
				}
			}
			if told := r.Stats().SwitchWaiting; strings.Contains(told, fault.Error()) != waits {
				t.Errorf("with %d offered the status says that %q waits", table.change, told)
			}
		}
		offer(asked, inForce, askedChange)
		offer(first, inForce, 0)
		offer(last, lastChange, 0)
	})
}
