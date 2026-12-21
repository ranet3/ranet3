// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

// Only the mesh counts packets on the selected path. The reconciler reports
// which steered defaults remain installed even when a SID is down.
func TestStatusAndDebugRulesCarryTheExitPath(t *testing.T) {
	c, _ := reloadFixture(t)
	path := func(steered, unrouted uint64) *control.KernelExitPath {
		return &control.KernelExitPath{
			SIDs:      []string{"3fff:b:0:206::1", "3fff:b:0:406::1", "3fff:b:0:306::3"},
			Source:    "3fff::2",
			State:     "down",
			Down:      "3fff:b:0:406::1",
			Verdict:   "held",
			Installed: []string{"ipv6"},
			Steered:   steered,
			Unrouted:  unrouted,
		}
	}
	c.SetReconciler(Reconciler{Status: func() control.KernelStatus {
		return control.KernelStatus{Enabled: true, Table: 200, ExitPath: path(7, 5)}
	}})
	status := c.kernel()
	counts := c.Mesh.PathCounters()
	wantPath := path(counts.Steered, counts.Unrouted)
	if !reflect.DeepEqual(status.ExitPath, wantPath) {
		t.Errorf("status carries the path %+v, want %+v", status.ExitPath, wantPath)
	}
	steered := c.DebugRules().Steered
	want := &control.SteeredDefaults{Table: 200, State: "down", Down: "3fff:b:0:406::1", Verdict: "held", Routes: []control.SteeredDefault{
		{Family: "ipv4", To: netip.MustParsePrefix("0.0.0.0/0")},
		{Family: "ipv6", To: netip.MustParsePrefix("::/0"), Installed: true},
	}}
	if steered == nil || steered.Table != want.Table || steered.State != want.State || steered.Down != want.Down || steered.Verdict != want.Verdict || !slices.Equal(steered.Routes, want.Routes) {
		t.Errorf("debug rules lists the steered defaults as %+v, want %+v", steered, want)
	}

	c.SetReconciler(Reconciler{Status: func() control.KernelStatus { return control.KernelStatus{Enabled: true, Table: 200} }})
	if status := c.kernel(); status.ExitPath != nil {
		t.Errorf("status reports a path when none is selected, got %+v", status.ExitPath)
	}
	if steered := c.DebugRules().Steered; steered != nil {
		t.Errorf("debug rules lists steered defaults without a selected path, got %+v", steered)
	}
}
