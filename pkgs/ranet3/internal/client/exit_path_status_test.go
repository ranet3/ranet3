// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/srv6"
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
	// the tun steers to no path, so neither count of the reconciler's stays
	wantPath := path(0, 0)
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

// The reconciler says what its own table holds, and only the tun knows which
// path its reads take. A path is up where both hold it.
func TestStatusNamesNoPathUpThatTheTUNDoesNotSteerTo(t *testing.T) {
	source, sid, other := netip.MustParseAddr("3fff::2"), netip.MustParseAddr("3fff:b:0:206::1"), netip.MustParseAddr("3fff:b:0:306::3")
	steer := func(source netip.Addr, path ...netip.Addr) *srv6.SteerTable {
		steering, err := (*srv6.SteerTable)(nil).WithDefault(source, path)
		if err != nil {
			t.Fatal(err)
		}
		return steering
	}
	const cause = "another route holds the key ::/0"
	waits := &exitWaiting{change: 2, cause: cause}
	for _, tc := range []struct {
		name     string
		steering *srv6.SteerTable
		state    string
		down     string
		asked    *srv6.SteerTable
		waits    *exitWaiting
		want     string
		verdict  string
	}{
		{"the tun steers to it", steer(source, sid), "up", "", steer(source, sid), nil, "up", ""},
		{"the tun steers to another one", steer(source, other), "up", "", steer(source, sid), waits, "waiting", cause},
		{"the tun waited for the change before", steer(source, other), "up", "", steer(source, sid), &exitWaiting{change: 1, cause: cause}, "waiting", ""},
		{"the change asks for another one", (*srv6.SteerTable)(nil).WithRefusal(), "up", "", steer(source, other), waits, "waiting", ""},
		{"the change asks for one past it", (*srv6.SteerTable)(nil).WithRefusal(), "up", "", steer(source, sid, other), waits, "waiting", ""},
		{"the change asks for it from another source", (*srv6.SteerTable)(nil).WithRefusal(), "up", "", steer(other, sid), waits, "waiting", ""},
		{"the change asks for the mesh's own default", (*srv6.SteerTable)(nil).WithRefusal(), "up", "", nil, waits, "waiting", ""},
		{"no pass has judged the change", steer(source, other), "up", "", steer(source, sid), nil, "waiting", ""},
		{"the tun steers past it", steer(source, sid, other), "up", "", steer(source, sid), nil, "waiting", ""},
		{"the tun steers to it from another source", steer(other, sid), "up", "", steer(source, sid), nil, "waiting", ""},
		{"the tun refuses", (*srv6.SteerTable)(nil).WithRefusal(), "up", "", steer(source, sid), nil, "waiting", ""},
		{"the tun has no default", nil, "up", "", steer(source, sid), nil, "waiting", ""},
		{"a segment does not resolve either", steer(source, other), "down", sid.String(), steer(source, sid), waits, "down", "held"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := reloadFixture(t)
			c.Mesh.SetSteering(tc.steering)
			c.exitNow.Store(&exitView{cfg: c.config(), requested: exitSelection{table: new(kernel.Table{}.WithExitChange(2)), steering: tc.asked}})
			c.exitWaits.Store(tc.waits)
			c.SetReconciler(Reconciler{
				Status: func() control.KernelStatus {
					path := &control.KernelExitPath{SIDs: []string{sid.String()}, Source: source.String(), State: tc.state, Down: tc.down, Steered: 7, Unrouted: 5}
					if tc.down != "" {
						path.Verdict = "held"
					}
					return control.KernelStatus{Enabled: true, Table: 200, ExitPath: path}
				},
				Lookups: func() []kernel.Lookup { return nil },
			})
			want := &control.KernelExitPath{SIDs: []string{sid.String()}, Source: source.String(), State: tc.want, Down: tc.down, Verdict: tc.verdict}
			if got := c.kernel().ExitPath; !reflect.DeepEqual(got, want) {
				t.Errorf("status carries the path %+v, want %+v", got, want)
			}
			if got := c.DebugRules().Steered; got == nil || got.State != tc.want || got.Verdict != tc.verdict {
				t.Errorf("debug rules gives the path as %+v, want %s with %q", got, tc.want, tc.verdict)
			}
		})
	}
}

// The debug view reads the reconciler's word for a family that gets to the tun as that, the one for rules it could not read as not known, and
// any other as the step that keeps it out.
func TestDebugExitReadsTheReconcilersLeads(t *testing.T) {
	for _, lead := range []kernel.ExitLead{kernel.ExitLeadTUN, kernel.ExitLeadNoRule, kernel.ExitLeadNoAddress, kernel.ExitLeadUnread} {
		var out strings.Builder
		control.RenderExitDebug(&out, control.ExitDebug{Report: &control.ExitReport{Judged: true, Leads: control.ExitLeads{IPv4: string(lead)}}})
		want, kept := "not led into the tun: "+string(lead), true
		switch lead {
		case kernel.ExitLeadTUN:
			want, kept = "IPv4 host traffic led into the tun", false
		case kernel.ExitLeadUnread:
			want, kept = "not known to be led into the tun: "+string(lead), false
		}
		if !strings.Contains(strings.ToLower(out.String()), strings.ToLower(want)) || strings.Contains(out.String(), "not led") != kept {
			t.Errorf("the view shows the lead %q as %q, want %q", lead, out.String(), want)
		}
	}
}
