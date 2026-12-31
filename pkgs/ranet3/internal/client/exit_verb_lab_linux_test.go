// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// Each command moves the sockets of the two-exit lab's leaf once it has answered,
// between a's uplink through the waypoint, b's, whose default is the better one,
// and the leaf's own, and the kernel holds the switch in each state but the last.
func TestTUNExitCommandsMoveTheHostsTraffic(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	leaf, waypoint := lab.nodes[pathLeaf], lab.nodes[pathWaypoint].client
	leaf.client.reloadMu.Lock()
	leaf.client.record.dir = t.TempDir()
	leaf.client.reloadMu.Unlock()
	use := func(name string, sids ...netip.Addr) func() (control.Result, error) {
		return func() (control.Result, error) {
			return leaf.client.UseExit(context.Background(), exitNamed(name, sids...))
		}
	}
	// auto takes the better default, which reaches the leaf after a's
	b := "via example/" + lab.nodes[pathExitB].name + ":"
	waitFor(t, convergeBudget, "b's defaults selected", func() bool {
		routes := leaf.client.Mesh.Routes.Debug()
		return !slices.ContainsFunc([]string{"0.0.0.0/0 ", "::/0 "}, func(every string) bool {
			return !slices.ContainsFunc(routes, func(line string) bool { return strings.HasPrefix(line, every+b) })
		})
	})
	next := 0
	for _, step := range []struct {
		name     string
		ask      func() (control.Result, error)
		record   string
		leaves   string
		waypoint bool
		state    kernel.FallbackState
	}{
		{"a list through the waypoint", use("", pathSIDW, pathSIDA), "saved", "a", true, kernel.FallbackPassing},
		{"auto", use("auto"), "saved", "b", false, kernel.FallbackPassing},
		{"clear", func() (control.Result, error) { return leaf.client.ClearExit(context.Background()) }, "saved", "the leaf", false, "off"},
		{"default", use("default"), "ended", "a", false, kernel.FallbackPassing},
	} {
		t.Run(step.name, func(t *testing.T) {
			var result control.Result
			if err := leaf.ns.Do(func() (err error) { result, err = step.ask(); return err }); err != nil {
				t.Fatal(err)
			}
			if want := (control.ExitResult{State: control.ExitApplied, Record: step.record}); result.Exit == nil || *result.Exit != want {
				t.Fatalf("the command answered %+v with %q, want %+v", result.Exit, result.Detail, want)
			}
			if state := lab.switchState(); state != string(step.state) {
				t.Errorf("the switch reads %s once the command answered, want %s", state, step.state)
			}
			forwarded := waypoint.Mesh.SegmentCounters().Forwarded
			if step.leaves == leafUplink {
				lab.leaves(t, "behind "+step.name, &next)
			} else {
				lab.expect(t, &next, step.leaves)
			}
			if step.waypoint {
				labCounted(t, func() uint64 { return waypoint.Mesh.SegmentCounters().Forwarded }, forwarded, "the waypoint counted %d forwarded, as before the probes")
			}
			if exit := leaf.client.Status().Exit; !exit.Verified || exit.Uncarried != "" {
				t.Errorf("status shows %+v, want the exit in place and carrying", exit)
			}
		})
	}
}

// While another program's route holds a key the change needs, the answer opens with what the host's traffic does and names
// the cause, and the probes show that it is so: nothing leaves, whether the exit before was live or dead or the node had none.
func TestTUNExitAnswerSaysWhatCarriesWhileTheChangeWaits(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	c := leaf.client
	c.reloadMu.Lock()
	c.record.dir = t.TempDir()
	c.reloadMu.Unlock()
	ask := func(run func(context.Context) (control.Result, error), wait time.Duration) (result control.Result) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		if err := leaf.ns.Do(func() (err error) { result, err = run(ctx); return err }); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// it leads into the tun as the mesh's own does, at the key and the metric of the steered default
	foreign := func(verb string) {
		t.Helper()
		lab.ip(t, "-6", "route", verb, "default", "dev", c.Mesh.Name, "metric", "1024", "table", "200", "proto", "static")
	}
	next := 0
	const opens = "This node takes no exit, and its internet traffic is refused. "
	// waits asks for sid while the other program's route keeps the change from being applied, then takes the route away
	waits := func(sid netip.Addr, then string) {
		t.Helper()
		foreign("replace")
		result := ask(func(ctx context.Context) (control.Result, error) { return c.UseExit(ctx, exitNamed("", sid)) }, time.Second)
		if result.Exit == nil || result.Exit.State != control.ExitWaits || !strings.HasPrefix(result.Detail, opens) ||
			!strings.Contains(result.Detail, " It was asked for the segments "+sid.String()+", chosen with ranet3 exit use --sids at ") ||
			!strings.Contains(result.Detail, "waiting for the routes: another route holds the key ::/0.") {
			t.Fatalf("the command answered %+v with %q, want it to open with %q", result.Exit, result.Detail, opens)
		}
		lab.refused(t, &next)
		foreign("del")
		waitFor(t, convergeBudget, then+" in place", func() bool { return c.Status().Exit.Verified })
		lab.expect(t, &next, then)
	}
	waits(pathSIDB, "b")

	lab.exits[pathExitB].SetEnabled(false)
	waitFor(t, convergeBudget, "the leaf to lose b's SID", func() bool { return pathLost(leaf, pathSIDB) })
	waits(pathSIDA, "a")

	lab.exits[pathExitB].SetEnabled(true)
	pathFound(t, leaf, pathSIDB)
	if result := ask(c.ClearExit, control.ExitWait); result.Exit.State != control.ExitApplied {
		t.Fatalf("exit clear answered %+v with %q", result.Exit, result.Detail)
	}
	waits(pathSIDB, "b")
}

// Another program's rule takes the lookups of the overlay. That fails each pass and touches nothing an exit needs, so a command is
// applied beside it, the host's traffic leaves where the answer says, and the answer and the status name the fault until the rule is gone.
func TestTUNExitCommandsAreAppliedBesideATakenLookup(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	c := leaf.client
	c.reloadMu.Lock()
	c.record.dir = t.TempDir()
	c.reloadMu.Unlock()
	take := func(verb string) {
		t.Helper()
		for _, prefix := range labOverlay {
			family := "-6"
			if prefix.Addr().Is4() {
				family = "-4"
			}
			if verb == "add" {
				lab.ip(t, family, "route", "add", prefix.String(), "dev", "ua", "table", "300")
			}
			lab.ip(t, family, "rule", verb, "pref", "100", "to", prefix.String(), "lookup", "300")
		}
	}
	const fault = " The reconciler's last pass failed at something else: kernel: lookup of "
	next := 0
	step := func(name string, run func(context.Context) (control.Result, error), says, leaves string, taken bool) {
		t.Helper()
		var result control.Result
		if err := leaf.ns.Do(func() (err error) { result, err = run(context.Background()); return err }); err != nil {
			t.Fatal(err)
		}
		if result.Exit == nil || result.Exit.State != control.ExitApplied || !strings.HasPrefix(result.Detail, "This node "+says) {
			t.Fatalf("%s: the command answered %+v with %q, want it applied and to open with %q", name, result.Exit, result.Detail, says)
		}
		exit := c.Status().Exit
		if strings.Contains(result.Detail, fault) != taken || !exit.Verified || strings.Contains(exit.Fault, " is taken by table 300 dev ua") != taken {
			t.Errorf("%s: the command says %q and the status %+v, want both to name the lookup taken = %t", name, result.Detail, exit, taken)
		}
		if leaves == leafUplink {
			lab.leaves(t, "behind "+name, &next)
		} else {
			lab.expect(t, &next, leaves)
		}
	}
	use := func(name string, sids ...netip.Addr) func(context.Context) (control.Result, error) {
		return func(ctx context.Context) (control.Result, error) { return c.UseExit(ctx, exitNamed(name, sids...)) }
	}
	lab.awaitDefault(t)
	take("add")
	step("use", use("", pathSIDB), "takes the segments "+pathSIDB.String()+", ", "b", true)
	step("clear", c.ClearExit, "sends its internet traffic by its own uplink, ", "the leaf", true)
	step("use from direct egress", use("default"), "takes route, ", "a", true)
	take("del")
	step("use once the rule is gone", use("", pathSIDB), "takes the segments "+pathSIDB.String()+", ", "b", false)
}

// The commands move the leaf's exit between any 2 of the choices they save, and out of a hold a reload left, and leave the file alone.
func TestTUNExitMovesByCommand(t *testing.T) {
	var states []exitState
	for _, state := range exitStates() {
		if state.name == "held" {
			states = append(states, state)
		}
	}
	block := states[0].block
	states = append(states,
		exitState{name: "the default", unbound: "b", bound: "b", needs: true},
		exitState{name: "auto", saved: exitAsked("auto"), unbound: "b", bound: "b", needs: true},
		exitState{name: "a", saved: exitAsked("a"), unbound: "a", bound: "a", needs: true},
		exitState{name: "b", saved: exitAsked("b"), unbound: "b", bound: "b", needs: true},
		exitState{name: "list", saved: exitAsked("", pathSIDW, pathSIDA), unbound: "a", bound: "a", needs: true},
		exitState{name: "clear", saved: &exitchoice.Choice{Kind: "clear"}, unbound: "the leaf", bound: "b", bare: "the leaf"},
	)
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	c := leaf.client
	c.reloadMu.Lock()
	c.record.dir = t.TempDir()
	c.reloadMu.Unlock()
	// the default is b, so between those two a command asks for what is in force, which interrupts nothing
	asksForB := func(state exitState) bool { return state.name == "b" || state.name == "the default" }
	lab.throughEachMove(t, states, func(from, to exitState) bool { return !asksForB(from) || !asksForB(to) }, func(to exitState, waits bool) {
		t.Helper()
		if to.block != nil {
			lab.reloadTo(t, to)
			return
		}
		budget, want := control.ExitWait, control.ExitApplied
		if waits {
			budget, want = 200*time.Millisecond, control.ExitWaits
		}
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		var result control.Result
		if err := leaf.ns.Do(func() (err error) {
			if to.name == "clear" {
				result, err = c.ClearExit(ctx)
			} else {
				result, err = c.UseExit(ctx, (*control.ExitChoice)(to.saved))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if result.Exit.State != want {
			t.Errorf("the command to %s answered %+v with %q, want %s", to.name, result.Exit, result.Detail, want)
		}
		if got := c.config().Cap.Exit; !reflect.DeepEqual(got, block) {
			t.Errorf("the command to %s left cap.exit as %+v, want %+v", to.name, got, block)
		}
	})
}

// A command comes before the leaf's client has read that the pass on a block without a default is done, and reads nothing before
// the pass on its own table is done as well. Nothing the host sends without a source may leave by the exit that is the mesh's own
// choice then, which nobody asked for.
func TestTUNExitCommandBehindABlockNotInYet(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	c.record.dir = t.TempDir()
	c.reloadMu.Unlock()
	states := exitStates()
	off, none := states[0], states[1]
	traffic := lab.traffic(t, sendTagged)
	passed := func(what string) {
		t.Helper()
		change := c.exitView().change()
		waitFor(t, convergeBudget, "a pass to put in "+what, func() bool { report, _, _, _ := lab.routes.ExitReports(); return report.Applied(change) })
	}
	for i, name := range []string{"a", "list"} {
		choice := exitAsked("a")
		if name == "list" {
			choice = exitAsked("", pathSIDW, pathSIDA)
		}
		lab.reloadTo(t, off)
		waitFor(t, convergeBudget, "mode off to be published", lab.published)
		lab.reports.hold()
		asked, before := time.Since(traffic.start), lab.requested()
		// the block alone asks for the table that is in, so the file changes that beside it
		lab.change(t, func(cfg *config.Config) {
			table := *cfg.Cap.Table
			table.Reconcile = schema.Duration(time.Minute + time.Duration(i)*time.Second)
			cfg.Cap.Table, cfg.Cap.Exit = &table, none.block
		})
		if lab.requested() == before {
			t.Fatal("the reload hands no table over, so nothing is pending behind it and this proves nothing")
		}
		passed("the block")
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		if err := lab.nodes[pathLeaf].ns.Do(func() error { _, err := c.UseExit(ctx, (*control.ExitChoice)(choice)); return err }); err != nil {
			t.Fatal(err)
		}
		cancel()
		passed(name)
		time.Sleep(100 * time.Millisecond)
		// a whole burst, so a datagram of each family, goes while the client has read of neither pass
		traffic.sent(t)
		lab.reports.release()
		waitFor(t, convergeBudget, name+" to be published", lab.published)
		published := time.Since(traffic.start)
		traffic.arrive(t, exitState{name: name, unbound: "a"}, published)
		left := map[string]int{}
		for _, s := range traffic.all() {
			if !s.bound && s.sent >= asked {
				left[s.place]++
			}
		}
		if left["b"] != 0 || left["a"] == 0 {
			t.Errorf("asked for %s, the host's traffic left by %v, want none by b", name, left)
		}
	}
}
