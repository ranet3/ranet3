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

func TestWaitingTUNRetainedDefault(t *testing.T) {
	oldSource, newSource := prepareExitMatrixAddr(1), prepareExitMatrixAddr(9)
	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	oldPath, newPath := []netip.Addr{b, a}, []netip.Addr{a, b}

	var current *srv6.SteerTable
	current, err := current.WithDefault(oldSource, oldPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := prepareExitMatrixConfig(&exitchoice.File{})
	saved := &exitchoice.Choice{Kind: "list", SIDs: newPath}
	next, err := prepareExit(cfg, saved, nil, 1)
	if err != nil {
		t.Fatal(err)
	}

	checkDefault := func(name string, table *srv6.SteerTable, source netip.Addr, path []netip.Addr) []netip.Addr {
		t.Helper()
		if policy := table.Lookup(newSource, prepareExitMatrixAddr(8)); policy != nil {
			t.Errorf("%s matched unexpected explicit policy %v", name, policy)
		}
		policy := table.Default()
		if policy == nil || table.RefusesDefault() {
			t.Fatalf("%s default = %v, refusal = %t, want a path", name, policy, table.RefusesDefault())
		}
		if policy.Source != source || !slices.Equal(policy.Path, path) {
			t.Fatalf("%s default = %v via %v, want %v via %v", name, policy.Source, policy.Path, source, path)
		}
		return policy.Path
	}
	installed := checkDefault("installed", current, oldSource, oldPath)
	requested := checkDefault("requested", next.steering, newSource, newPath)

	largest := cfg.Link.SessionMTU()
	waiting, waitingMTU, finalMTU, err := next.waitingTUN(current, largest)
	if err != nil {
		t.Fatal(err)
	}
	wantMTU := largest - srv6.Overhead(2)
	if waitingMTU != wantMTU || finalMTU != wantMTU {
		t.Errorf("waiting MTU = %d, final MTU = %d, want both %d", waitingMTU, finalMTU, wantMTU)
	}

	retained := checkDefault("waiting", waiting, oldSource, oldPath)
	if &retained[0] == &installed[0] || &retained[0] == &requested[0] {
		t.Error("waiting default shares path storage with an input")
	}
	installedAfter := checkDefault("installed after waitingTUN", current, oldSource, oldPath)
	if &installedAfter[0] != &installed[0] {
		t.Error("waitingTUN replaced the installed path")
	}
	requestedAfter := checkDefault("requested after waitingTUN", next.steering, newSource, newPath)
	if &requestedAfter[0] != &requested[0] {
		t.Error("waitingTUN replaced the requested path")
	}
	if next.entries != nil || next.local != nil {
		t.Error("unexpected explicit steering or local segments")
	}
}
