// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

// statusLab is the two-exit lab whose leaf sends without a pause while its exit's status is read
type statusLab struct {
	*pathLab
	c       *Client
	traffic *exitTraffic
}

func startStatusLab(t *testing.T) *statusLab {
	t.Helper()
	lab := startPathLab(t, pathSIDA)
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	c.record.dir = t.TempDir()
	c.reloadMu.Unlock()
	return &statusLab{pathLab: lab, c: c, traffic: lab.traffic(t, sendTagged)}
}

// statusStep is a state of the leaf and what the status says there
type statusStep struct {
	name string
	do   func()
	// traffic is the word the status gives, and by the uplink that carries where an exit does
	traffic, by string
	// leftOut is the family the exit does not carry and where the status says that it goes
	leftOut, goes string
	// strays is the family that goes nowhere although the status names the uplink
	strays int
	// says has to stand in the answer
	says string
}

// ask runs a command of the leaf, whose change can still wait when it returns
func (lab *statusLab) ask(t *testing.T, run func(context.Context) (control.Result, error)) func() {
	return func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if err := lab.nodes[pathLeaf].ns.Do(func() error { _, err := run(ctx); return err }); err != nil {
			t.Fatal(err)
		}
	}
}

func (lab *statusLab) use(t *testing.T, name string, sids ...netip.Addr) func() {
	return lab.ask(t, func(ctx context.Context) (control.Result, error) { return lab.c.UseExit(ctx, exitNamed(name, sids...)) })
}

func (lab *statusLab) reloads(t *testing.T, change func(*config.Config)) func() {
	return func() { t.Helper(); lab.change(t, change) }
}

func (lab *statusLab) fallback(t *testing.T, value string) func() {
	return lab.reloads(t, func(cfg *config.Config) { cfg.Cap.Exit.Fallback = &value })
}

func all(steps ...func()) func() {
	return func() {
		for _, step := range steps {
			step()
		}
	}
}

// uplinkOf is the uplink that choice ends at, b being the mesh's own
func uplinkOf(choice control.ExitChoice) string {
	if len(choice.SIDs) != 0 && choice.SIDs[len(choice.SIDs)-1] == pathSIDA {
		return "a"
	}
	return "b"
}

// tells takes the leaf to each step and holds the status there against what left it from sockets with no address of their own
func (lab *statusLab) tells(t *testing.T, steps []statusStep) {
	t.Helper()
	for _, step := range steps {
		step.do()
		var exit control.ExitStatus
		shown := func() bool {
			exit = lab.c.Exits().Exit
			var out control.ExitLeftOut
			if exit.LeftOut != nil {
				out = *exit.LeftOut
			}
			return exit.Traffic == step.traffic && (step.by == "" || step.by == uplinkOf(exit.Applied)) && out.Family == step.leftOut && out.Traffic == step.goes &&
				strings.Contains(strings.Join(control.ExitText(exit), " "), step.says)
		}
		for deadline := time.Now().Add(convergeBudget); !shown() && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
		}
		if !shown() {
			t.Fatalf("%s: the status is %+v, left out %+v, and says %q, want %+v", step.name, exit, exit.LeftOut, strings.Join(control.ExitText(exit), " "), step)
		}
		// what was sent ahead of the last write can still be on its way
		time.Sleep(100 * time.Millisecond)
		from := time.Since(lab.traffic.start)
		time.Sleep(200 * time.Millisecond)
		// a sender that stalled throughout has sent again behind this
		lab.traffic.drained(t)
		to := time.Since(lab.traffic.start)
		// what left by a wrong uplink at the end of the window is captured by then as well
		time.Sleep(50 * time.Millisecond)
		places := map[string]string{control.ExitTrafficExit: step.by, control.ExitTrafficUplink: "the leaf", control.ExitTrafficRefused: "nowhere"}
		wants := map[int]string{4: places[step.traffic], 6: places[step.traffic]}
		for family, name := range map[int]string{4: "ipv4", 6: "ipv6"} {
			switch {
			case name == step.leftOut:
				wants[family] = places[step.goes]
			case family == step.strays:
				wants[family] = "nowhere"
			}
		}
		var left map[int]map[string]int
		// arrived says that each family that has to leave by an uplink has done so
		arrived := func() bool {
			left = map[int]map[string]int{4: {}, 6: {}}
			for _, s := range lab.traffic.all() {
				if !s.bound && s.sent >= from && s.sent < to {
					left[s.family][s.place]++
				}
			}
			return !slices.ContainsFunc([]int{4, 6}, func(family int) bool {
				return wants[family] != "" && wants[family] != "nowhere" && len(left[family]) == 0
			})
		}
		// the window is over, so this second is for the captures alone, and nothing sent in it counts
		for deadline := time.Now().Add(time.Second); !arrived() && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
		}
		if !shown() {
			t.Errorf("%s: the status moved on to %+v", step.name, exit)
		}
		for family, want := range wants {
			by := slices.Collect(maps.Keys(left[family]))
			if len(by) == 0 {
				by = []string{"nowhere"}
			}
			if want != "" && !slices.Equal(by, []string{want}) {
				t.Errorf("%s: ipv%d left by %v, want %s, by the answer %q", step.name, family, left[family], want, strings.Join(control.ExitText(exit), " "))
			}
		}
	}
}

const (
	byExit, byUplink, refusedAll = control.ExitTrafficExit, control.ExitTrafficUplink, control.ExitTrafficRefused
	// notSaid is the traffic of a state whose report does not settle it
	notSaid = ""
)

// The status tells where the host's internet traffic goes, and that is where it goes, in each state between two choices, beside another
// program's routes, with a dead exit, under a held choice and without a reconciler. The one state it does not know is another program's
// route into the tun beside a dead exit.
func TestTUNExitStatusTellsWhereTheTrafficGoes(t *testing.T) {
	lab := startStatusLab(t)
	leaf, c := lab.nodes[pathLeaf], lab.c
	metrics := map[string]string{"-4": "0", "-6": "1024"}
	// another program holds the key of a family's default, at the metric the mesh's own takes there
	hold := func(family, verb string) func() {
		return func() {
			t.Helper()
			lab.ip(t, family, "route", verb, "unreachable", "default", "metric", metrics[family], "table", "200", "proto", "static")
		}
	}
	// another program's default leads into the tun
	stray := func(verb string) func() {
		return func() {
			t.Helper()
			lab.ip(t, "-6", "route", verb, "default", "dev", c.Mesh.Name, "metric", metrics["-6"], "table", "200", "proto", "static")
		}
	}
	lives := func(place int, sid netip.Addr, alive bool) func() {
		return func() {
			t.Helper()
			lab.exits[place].SetEnabled(alive)
			waitFor(t, convergeBudget, "the leaf to follow the exit's segment", func() bool { return pathLost(leaf, sid) != alive })
		}
	}
	subsystem := func(on bool) func() {
		return lab.ask(t, func(context.Context) (control.Result, error) {
			return c.SetSubsystem(context.Background(), control.SubsystemReconciler, on)
		})
	}
	block := *c.config().Cap.Exit
	other := labExitPath(exitchoice.File{}, pathSIDB).Paths["route"]
	renamed := lab.reloads(t, func(cfg *config.Config) {
		cfg.Cap.Exit.Default, cfg.Cap.Exit.Paths = nil, map[string][]schema.Addr{"other": other}
	})
	restored := lab.reloads(t, func(cfg *config.Config) { cfg.Cap.Exit.Default, cfg.Cap.Exit.Paths = block.Default, block.Paths })
	a, b, clear := lab.use(t, "default"), lab.use(t, "", pathSIDB), lab.ask(t, c.ClearExit)
	var release func()
	lab.tells(t, []statusStep{
		{name: "a", do: func() {}, traffic: byExit, by: "a"},
		{name: "a while b waits", do: all(hold("-6", "replace"), b), traffic: refusedAll, says: "waiting for the routes: "},
		{name: "a dead while b waits", do: lives(pathExitA, pathSIDA, false), traffic: refusedAll},
		{name: "b", do: hold("-6", "del"), traffic: byExit, by: "b"},
		{name: "b dead", do: lives(pathExitB, pathSIDB, false), traffic: refusedAll},
		{name: "auto", do: all(lives(pathExitA, pathSIDA, true), lives(pathExitB, pathSIDB, true), lab.use(t, "auto")), traffic: byExit, by: "b"},
		{name: "auto while a waits", do: all(hold("-6", "replace"), a), traffic: refusedAll, says: "waiting for the routes: "},
		{name: "a again", do: hold("-6", "del"), traffic: byExit, by: "a"},
		{name: "direct egress", do: clear, traffic: byUplink},
		{name: "direct egress beside another route", do: stray("replace"), traffic: byUplink},
		{name: "direct egress while b waits", do: all(stray("del"), hold("-6", "replace"), b), traffic: refusedAll},
		{name: "direct egress while b waits for both", do: hold("-4", "replace"), traffic: refusedAll},
		{name: "b from direct egress", do: all(hold("-4", "del"), hold("-6", "del")), traffic: byExit, by: "b"},
		{name: "a held", do: all(lab.use(t, *block.Default), renamed), traffic: refusedAll},
		{name: "a no longer held", do: restored, traffic: byExit, by: "a"},

		{name: "a beside another route that comes later", do: all(hold("-6", "replace"), lab.wake), traffic: byExit, by: "a", leftOut: "ipv6", goes: refusedAll},
		{name: "a without the switch", do: all(hold("-6", "del"), lab.fallback(t, "uplink")), traffic: byExit, by: "a"},
		{name: "a dead without the switch", do: lives(pathExitA, pathSIDA, false), traffic: byUplink},
		{name: "a dead without the switch beside another route into the tun", do: stray("replace"), traffic: byUplink, strays: 6},
		{name: "a dead without the switch while b waits", do: all(stray("del"), hold("-6", "replace"), b), traffic: notSaid},
		{name: "a dead without the switch while b waits for both", do: hold("-4", "replace"), traffic: notSaid},
		{name: "b without the switch", do: all(hold("-4", "del"), hold("-6", "del")), traffic: byExit, by: "b"},
		{name: "direct egress without the switch", do: clear, traffic: byUplink},
		{name: "direct egress without the switch while b waits for both", do: all(hold("-4", "replace"), hold("-6", "replace"), b), traffic: notSaid},
		{name: "b from direct egress without the switch", do: all(hold("-4", "del"), hold("-6", "del")), traffic: byExit, by: "b"},
		{name: "a held without the switch", do: all(lives(pathExitA, pathSIDA, true), lab.use(t, *block.Default), renamed), traffic: byUplink},
		{name: "a no longer held without the switch", do: restored, traffic: byExit, by: "a"},

		{name: "the reconciler disabled", do: subsystem(false), traffic: byUplink},
		{name: "the reconciler enabled", do: subsystem(true), traffic: byExit, by: "a"},
		{name: "no block", do: lab.reloads(t, func(cfg *config.Config) { cfg.Cap.Exit = nil }), traffic: byUplink},
		{name: "no block beside a reservation", do: func() {
			t.Helper()
			var wait <-chan struct{}
			var err error
			if release, wait, err = lab.routes.ReserveTable(); err != nil || wait != nil {
				t.Fatalf("reserve: %v, %v", wait, err)
			}
			lab.wake()
			waitFor(t, convergeBudget, "a pass beside the reservation", func() bool { report, _, _, _ := lab.routes.ExitReports(); return report.StillDeleted })
		}, traffic: byUplink},
		{name: "no block and no reservation", do: func() { release(); lab.wake() }, traffic: byUplink},
	})
}

// While no pass can write the kill switch, or finds it as written, the status of a node that asks for an exit under it says that the traffic is
// refused and names the switch, and so it is. An exit that was in before carries on, which the status says without calling it taken, and one
// under fallback = "uplink" waits for no switch, whether or not the old one can be deleted.
func TestTUNExitStatusTellsOfAKillSwitchThatDoesNotStand(t *testing.T) {
	for _, fault := range switchFaults() {
		t.Run(fault.name, func(t *testing.T) {
			lab := startStatusLab(t)
			waitFor(t, convergeBudget, "b's default to be the leaf's better", func() bool { return !lab.lostDefault() })
			breaks := func(stands bool) func() { return func() { t.Helper(); lab.breakSwitch(t, fault, stands) } }
			mends := func() { t.Helper(); lab.mendSwitch(t) }
			const waits, carries = "waiting for the kill switch: ", ", and its kill switch is not confirmed. "
			a, b, auto := lab.use(t, "default"), lab.use(t, "", pathSIDB), lab.use(t, "auto")
			lab.tells(t, []statusStep{
				{name: "a", do: func() {}, traffic: byExit, by: "a", says: "This node takes "},
				{name: "a once its switch is gone", do: breaks(true), traffic: byExit, by: "a", says: carries},
				{name: "b behind it", do: b, traffic: refusedAll, says: waits},
				{name: "b with the switch", do: mends, traffic: byExit, by: "b", says: "This node takes the segments "},
				{name: "auto", do: all(breaks(true), auto), traffic: refusedAll, says: waits},
				{name: "auto with the switch", do: mends, traffic: byExit, by: "b", says: "This node takes auto, "},
				{name: "auto once its switch is gone", do: breaks(true), traffic: byExit, by: "b", says: carries},
				{name: "auto under uplink", do: lab.fallback(t, "uplink"), traffic: byExit, by: "b", says: "This node takes auto, "},
				{name: "auto under uplink with the switch deleted", do: mends, traffic: byExit, by: "b", says: "No kill switch, since the fallback is the uplink."},
				{name: "a under uplink", do: a, traffic: byExit, by: "a", says: "No kill switch, since the fallback is the uplink."},
				{name: "direct egress", do: lab.ask(t, lab.c.ClearExit), traffic: byUplink},
				{name: "a from direct egress", do: all(breaks(false), lab.fallback(t, "none"), a), traffic: refusedAll, says: waits},
				{name: "a from direct egress with the switch", do: mends, traffic: byExit, by: "a", says: "This node takes "},
			})
		})
	}
}

// A leaf whose one overlay address is IPv6 names IPv4 as left out by its exit and where that goes, and says that the mesh's exit carries nothing
// once that offers it a default of IPv4 alone.
func TestTUNExitStatusTellsOfAFamilyLeftOut(t *testing.T) {
	lab := startStatusLab(t)
	// an exit that forwards no IPv6 takes its IPv6 default back
	withdraw := func() {
		t.Helper()
		for _, place := range []int{pathExitA, pathExitB} {
			if err := lab.nodes[place].ns.Do(func() error {
				return os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("0\n"), 0o644)
			}); err != nil {
				t.Fatal(err)
			}
		}
		waitFor(t, convergeBudget, "the mesh's IPv6 defaults to go", func() bool {
			return !slices.ContainsFunc(lab.c.Mesh.Routes.Debug(), func(line string) bool { return strings.HasPrefix(line, "::/0 ") })
		})
	}
	alone := lab.reloads(t, func(cfg *config.Config) {
		table := *cfg.Cap.Table
		table.Addresses = slices.DeleteFunc(slices.Clone(table.Addresses), func(p schema.Prefix) bool { return p.Addr().Is4() })
		cfg.Cap.Table = &table
	})
	auto := lab.use(t, "auto")
	lab.tells(t, []statusStep{
		{name: "a", do: func() {}, traffic: byExit, by: "a"},
		{name: "a on an IPv6 address alone", do: alone, traffic: byExit, by: "a", leftOut: "ipv4", goes: refusedAll},
		{name: "auto", do: auto, traffic: byExit, by: "b", leftOut: "ipv4", goes: refusedAll},
		{name: "auto without the switch", do: lab.fallback(t, "uplink"), traffic: byExit, by: "b", leftOut: "ipv4", goes: byUplink},
		{name: "a without the switch", do: lab.use(t, "default"), traffic: byExit, by: "a", leftOut: "ipv4", goes: byUplink},
		{name: "auto beside a default of IPv4 alone without the switch", do: all(auto, withdraw), traffic: byUplink},
		{name: "auto beside a default of IPv4 alone", do: lab.fallback(t, "none"), traffic: refusedAll},
	})
}
