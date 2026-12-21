// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestWaitingTUNSizeReload(t *testing.T) {
	oldCfg := prepareExitMatrixConfig(&exitchoice.File{})
	nextCfg := prepareExitMatrixConfig(&exitchoice.File{})
	nextCfg.Cap.Table.Addresses = nextCfg.Cap.Table.Addresses[1:]
	oldSource, nextSource := oldCfg.ExitSource(), nextCfg.ExitSource()

	short := []netip.Addr{prepareExitMatrixAddr(2)}
	long := []netip.Addr{prepareExitMatrixAddr(5), prepareExitMatrixAddr(3)}
	shortCost, longCost := srv6.Overhead(len(short)), srv6.Overhead(len(long))
	largest := nextCfg.Link.SessionMTU()
	fit := srv6.MinimumIPv6MTU + longCost

	for _, tc := range []struct {
		name                    string
		old, next               []netip.Addr
		largest, waiting, final int
		refuse, wantErr         bool
	}{
		{
			name: "longer", old: short, next: long, largest: largest,
			waiting: largest - longCost, final: largest - longCost,
		},
		{
			name: "shorter", old: long, next: short, largest: largest,
			waiting: largest - longCost, final: largest - shortCost,
		},
		{
			name: "old fits exactly", old: long, next: short, largest: fit,
			waiting: srv6.MinimumIPv6MTU, final: fit - shortCost,
		},
		{
			name: "old one byte too long", old: long, next: short, largest: fit - 1,
			waiting: fit - 1 - shortCost, final: fit - 1 - shortCost, refuse: true,
		},
		{
			name: "final fits exactly", old: short, next: long, largest: fit,
			waiting: srv6.MinimumIPv6MTU, final: srv6.MinimumIPv6MTU,
		},
		{
			name: "final one byte too long", old: short, next: long, largest: fit - 1,
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, err := prepareExit(oldCfg, &exitchoice.Choice{Kind: "list", SIDs: tc.old}, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			next, err := prepareExit(nextCfg, &exitchoice.Choice{Kind: "list", SIDs: tc.next}, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			checkInputs := func() {
				t.Helper()
				waitingTUNSizeDefault(t, "current", current.steering, oldSource, tc.old)
				waitingTUNSizeDefault(t, "final", next.steering, nextSource, tc.next)
			}
			checkInputs()
			steering, waiting, final, err := next.waitingTUN(current.steering, tc.largest)
			checkInputs()
			if tc.wantErr {
				if err == nil || steering != nil || waiting != 0 || final != 0 {
					t.Fatalf("waitingTUN = (%p, %d, %d, %v), want (nil, 0, 0, error)", steering, waiting, final, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if waiting != tc.waiting || final != tc.final {
				t.Errorf("waiting and final MTUs = %d and %d, want %d and %d", waiting, final, tc.waiting, tc.final)
			}
			if policy := steering.Lookup(oldSource, tc.next[0]); policy != nil {
				t.Errorf("unexpected explicit policy %v", policy)
			}
			if tc.refuse {
				if !steering.RefusesDefault() || steering.Default() != nil {
					t.Errorf("waiting default = %v, refusal = %t, want refusal only", steering.Default(), steering.RefusesDefault())
				}
				return
			}
			waitingTUNSizeDefault(t, "waiting", steering, oldSource, tc.old)
			if &steering.Default().Path[0] == &current.steering.Default().Path[0] {
				t.Error("waiting default shares the current path")
			}
		})
	}
}

func waitingTUNSizeDefault(t *testing.T, name string, table *srv6.SteerTable, source netip.Addr, path []netip.Addr) {
	t.Helper()
	policy := table.Default()
	if policy == nil || table.RefusesDefault() {
		t.Fatalf("%s default = %v, refusal = %t, want a path", name, policy, table.RefusesDefault())
	}
	if policy.Source != source || !slices.Equal(policy.Path, path) {
		t.Fatalf("%s default = %v via %v, want %v via %v", name, policy.Source, policy.Path, source, path)
	}
}
