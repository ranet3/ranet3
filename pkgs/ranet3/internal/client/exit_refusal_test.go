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
	"ranet3.com/pkgs/ranet3/srv6"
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
// form, as no exit chosen and no cap.exit are of one. At every other time it steers
// to the request's own exit.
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
	unasked := []string{"off", "none"}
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
					case before == asked, slices.Contains(alike, before) && slices.Contains(alike, asked),
						slices.Contains(unasked, before) && slices.Contains(unasked, asked):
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

// A path the file no longer names can go on under its request for direct egress. A
// lower link.mtu that the path does not fit ends it: the tun refuses a default,
// and nothing goes on any more. An exit by the mesh's own default has no path that
// has to fit and goes on.
func TestLowerMTUEndsTheExitThatGoesOn(t *testing.T) {
	states := refusalStates(t)
	file := &exitchoice.File{}
	old := prepareExitMatrixConfig(file)
	requested, err := prepareExit(old, nil, nil, 1)
	if err != nil || !requested.direct() {
		t.Fatalf("the file asks for %q, %v, want direct egress", requested.resolution.State, err)
	}
	for name, c := range map[string]struct {
		exit string
		mtu  int
		ends bool
	}{
		"the path fits":          {"path", srv6.MinimumIPv6MTU + srv6.Overhead(1), false},
		"the path does not fit":  {"path", srv6.MinimumIPv6MTU, true},
		"the mesh's own default": {"auto", srv6.MinimumIPv6MTU, false},
	} {
		t.Run(name, func(t *testing.T) {
			next := prepareExitMatrixConfig(file)
			next.Link.MTU = uint16(c.mtu)
			before := states[c.exit]
			from := old.Link.SessionMTU() - before.steering.Overhead()
			device, _ := restoreClient(t, before.steering, from)
			device.requested, device.carries, device.carriedAs, device.steeringPending, device.tunBudget = requested, c.exit, before.resolution.Name, true, from
			device.reloadMu.Lock()
			defer device.reloadMu.Unlock()
			selected, tun, err := device.previewReload(old, next, from, true, true, false)
			if err != nil {
				t.Fatal(err)
			}
			if refuses := tun.steering.RefusesDefault(); refuses != c.ends || tun.refuse {
				t.Fatalf("at mtu %d the tun refuses a default %v, want %v", c.mtu, refuses, c.ends)
			}
			device.commitReloadExit(&reloadRun{oldView: &servingState{cfg: old}, cfg: next, tun: tun, table: reloadTable{selected: selected}})
			if ended := device.carries == ""; ended != c.ends {
				t.Errorf("behind the reload the exit that went on is %q, want it ended %v", device.carries, c.ends)
			}
		})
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
