// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// refusalStates is each state of an exit as a start resolves it, and the
// segments of the path west as a list.
func refusalStates(t *testing.T) map[string]exitSelection {
	t.Helper()
	west := map[string][]schema.Addr{"west": {{Addr: prepareExitMatrixAddr(2)}}}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(3)}}
	gone := &exitchoice.Choice{Kind: "path", Name: "gone"}
	same := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(2)}}
	out := map[string]exitSelection{}
	for name, state := range map[string]struct {
		file  *exitchoice.File
		saved *exitchoice.Choice
	}{
		"off":  {nil, nil},
		"none": {&exitchoice.File{Paths: west}, nil},
		"auto": {&exitchoice.File{Default: new("auto")}, nil},
		"path": {&exitchoice.File{Paths: west, Default: new("west")}, nil},
		"list": {&exitchoice.File{Paths: west}, list},
		"held": {&exitchoice.File{Paths: west}, gone},

		"list of the path": {&exitchoice.File{Paths: west}, same},
	} {
		selected, err := prepareExit(prepareExitMatrixConfig(state.file), state.saved, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		if want, _, _ := strings.Cut(name, " "); selected.resolution.State != want {
			t.Fatalf("the state %s resolves as %s", name, selected.resolution.State)
		}
		out[name] = selected
	}
	return out
}

// Until a request is settled the tun refuses a default, but for a settled exit
// that is left for direct egress and for what is already asked for, in whichever
// form. At every other time it steers to the request's own exit.
func TestWhatTheTunDoesUntilEachMoveIsSettled(t *testing.T) {
	states := refusalStates(t)
	uplink, err := prepareExit(prepareExitMatrixConfig(&exitchoice.File{
		Paths: map[string][]schema.Addr{"west": {{Addr: prepareExitMatrixAddr(2)}}}, Fallback: new("uplink"),
	}), &exitchoice.Choice{Kind: "path", Name: "gone"}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	states["held under uplink"] = uplink
	exits := []string{"auto", "path", "list", "list of the path"}
	alike := []string{"path", "list of the path"}
	direct := []string{"off", "none", "held under uplink"}
	cfg := prepareExitMatrixConfig(nil)
	for before, requested := range states {
		for asked, selected := range states {
			for _, settled := range []bool{false, true} {
				for _, carries := range []string{"", "auto"} {
					if settled && carries != "" {
						// A tun that steers to an exit already left waits for a report.
						continue
					}
					c := &Client{Mesh: netstack.NewRoutesOnly(), requested: requested, settled: settled, carries: carries}
					installed := requested.steering
					if carries != "" {
						installed = states[carries].steering
					}
					c.Mesh.SetSteering(installed)
					plan, err := c.planMove(cfg, cfg, selected, cfg.Link.SessionMTU(), true)
					if err != nil {
						t.Fatal(err)
					}
					want := tunPlan{refuse: true}
					switch {
					case installed.RefusesDefault():
					case settled && slices.Contains(exits, before) && slices.Contains(direct, asked):
						want = tunPlan{carries: requested.resolution.State}
					case before == asked, slices.Contains(alike, before) && slices.Contains(alike, asked):
						want = tunPlan{carries: carries}
					}
					if plan.refuse != want.refuse || plan.carries != want.carries {
						t.Errorf("%s, settled %t and carrying %q, then %s: the tun refuses %t and carries %q, want %t and %q",
							before, settled, carries, asked, plan.refuse, plan.carries, want.refuse, want.carries)
					}
					if refuses := plan.steering.RefusesDefault(); refuses != want.refuse || !refuses && !sameExitPath(plan.steering, installed) {
						t.Errorf("%s, settled %t and carrying %q, then %s: the tun steers to %v and refuses %t", before, settled, carries, asked, plan.steering.Default(), refuses)
					}
				}
			}
		}
	}
}

// The refusal is in as the reconciler takes the table, and stays where it does
// not, since the tun can hold what the host sent it meanwhile.
func TestTunRefusesAsTheTableGoesOut(t *testing.T) {
	west := map[string][]schema.Addr{"west": {{Addr: prepareExitMatrixAddr(2)}}}
	old, next := prepareExitMatrixConfig(nil), prepareExitMatrixConfig(&exitchoice.File{Paths: west, Default: new("west")})
	c, run, _, _ := beginPair(t, old, next, exitRecord{})
	device, _ := restoreClient(t, c.requested.steering, old.Link.SessionMTU())
	c.Mesh = device.Mesh
	c.sessions = newSessionSet()
	handed := 0
	c.SetReconciler(Reconciler{Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
		handed++
		if !c.Mesh.Steering().RefusesDefault() {
			t.Error("the tun follows the mesh's own default as the table goes out")
		}
		return nil, kernel.ErrMeshFailed
	}})
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.settled = true
	selected, tun, err := c.previewReload(old, next, old.Link.SessionMTU(), true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	run.tun = tun
	if err := c.beginTable(run, selected); err == nil || handed != 1 {
		t.Fatalf("the table was handed over %d times and answered %v, want one refusal", handed, err)
	}
	if !c.Mesh.Steering().RefusesDefault() || !c.steeringPending {
		t.Error("the tun follows the mesh again before a report says that the table before is still in")
	}
}
