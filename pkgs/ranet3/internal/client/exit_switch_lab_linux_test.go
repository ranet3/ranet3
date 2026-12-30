// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// nft runs script in the leaf's namespace as one transaction
func (lab *pathLab) nft(t *testing.T, script string) {
	t.Helper()
	if err := lab.nodes[pathLeaf].ns.Do(func() error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s\n%s", err, out, script)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// switchFault is a way for each pass to find the kill switch not as written, by a rule of another program's chain other that holds one of
// the switch's sets, and what stands of the switch meanwhile
type switchFault struct {
	name string
	// script makes it, where stands says that the switch stands
	script func(stands bool) string
	// refused says that the kernel refuses each write of the switch as well
	refused bool
}

const switchChains = `
flush chain inet ranet3 fallback
flush chain inet ranet3 output
flush chain inet ranet3 routed
`

func switchFaults() []switchFault {
	held := func(stands bool) string {
		script := ""
		if stands {
			script = switchChains + "delete set inet ranet3 lan4\n"
		}
		return script + `
add set inet ranet3 lan4 { type ipv4_addr; }
add chain inet ranet3 other
add rule inet ranet3 other ip daddr @lan4 accept
`
	}
	return []switchFault{
		{name: "nothing of it stands", refused: true, script: held},
		{name: "it stands for IPv4 alone", refused: true, script: func(stands bool) string {
			script := held(stands)
			for chain, hook := range map[string]string{"output": "output", "fallback": "postrouting"} {
				script += fmt.Sprintf("add chain inet ranet3 %s { type filter hook %s priority 2147483646; policy accept; }\n", chain, hook)
				// with this version's mark, since a reload that begins to ask for the switch is refused beside chains without it
				script += fmt.Sprintf("add rule inet ranet3 %s oifname != { \"lo\", \"mesh*\" } meta mark != %#x meta nfproto ipv4 counter drop comment \"counter drop, managed by the owner of table ranet3switch\"\n", chain, schema.UnderlayMark)
			}
			return script
		}},
		{name: "one of its sets reads back wrong", script: func(stands bool) string {
			script := ""
			if !stands {
				script = "add set inet ranet3 forwarded { type ifname; }\n"
			}
			return script + `
add chain inet ranet3 other
add rule inet ranet3 other add @forwarded { iifname }
`
		}},
	}
}

func (lab *pathLab) breakSwitch(t *testing.T, fault switchFault, stands bool) {
	t.Helper()
	lab.nft(t, fault.script(stands))
	if stands {
		lab.wake()
		lab.awaitSwitch(t, kernel.FallbackNotHolding)
	}
}

// mendSwitch takes the other program's chain out and has a pass write the switch
func (lab *pathLab) mendSwitch(t *testing.T) {
	t.Helper()
	lab.nft(t, "flush chain inet ranet3 other\ndelete chain inet ranet3 other\n")
	lab.wake()
}

// switchKinds are exitKinds and what a socket bound to the uplink's address sends
var switchKinds = append(slices.Clone(exitKinds), exitKind{family: 4, uplink: true}, exitKind{family: 6, uplink: true})

func sendPastTheSwitch(e *exitTraffic, stop *atomic.Bool) error {
	return sendKinds(switchKinds, e, stop)
}

// switchMove is a change of the leaf's exit while no pass finds the switch as written
type switchMove struct {
	exitMove
	fault string
	// sealed is from when on nothing leaves by the uplink where the change asks for the switch, a pass having run on its table
	sealed time.Duration
}

func (m switchMove) String() string { return m.exitMove.String() + ", and of the switch " + m.fault }

// check adds to exitMove.check that nothing leaves by the uplink from sealed on
func (m switchMove) check(t *testing.T, seen []exitSeen) {
	t.Helper()
	m.exitMove.check(t, seen)
	left := map[string]int{}
	for _, s := range seen {
		if s.sent < m.sealed || s.sent >= m.over {
			continue
		}
		when := "once the tun followed"
		switch {
		case s.sent < m.turned:
			when = "as it was asked for"
		case s.sent < m.released:
			when = "while it waited"
		case s.sent < m.published:
			when = "as the report came"
		}
		left[when+" by "+s.place]++
		if s.place == leafUplink && m.to.asksSwitch() {
			t.Errorf("%s: a datagram of %s left by the uplink %v after the change was asked for", m, s.exitKind, s.sent-m.asked)
		}
	}
	t.Logf("%s, %v until the tun followed: %v", m, (m.published - m.asked).Round(time.Millisecond), left)
}

// wait has the change asked for wait on the switch: a pass has run on its table, the tun refuses, and the log and the status say that the
// switch does not stand. Once the switch is mended the report that says so opens the tun, and none before
// alone says that the pass puts in the routes and the rules without it
func (m *switchMove) wait(t *testing.T, lab *pathLab, traffic *exitTraffic, written *syncBuffer, alone bool) {
	t.Helper()
	c := lab.nodes[pathLeaf].client
	refuses := func(when string) {
		t.Helper()
		if !c.Mesh.Steering().RefusesDefault() || lab.followed() {
			t.Errorf("%s: the tun follows %s", m, when)
		}
	}
	defer func() {
		if t.Failed() {
			report, _, _, _ := lab.routes.ExitReports()
			t.Logf("%s: the last report of change %d reads %+v, and the tun waits for %+v", m, lab.asked(), report, c.exitWaits.Load())
		}
	}()
	waitFor(t, convergeBudget, m.String()+" to wait for the switch", func() bool {
		report, _, _, _ := lab.routes.ExitReports()
		return report.Applied(lab.asked()) == alone && report.Switch == kernel.ExitSwitchNotHolding && c.exitWaits.Load() != nil
	})
	time.Sleep(100 * time.Millisecond)
	refuses("without the switch")
	const says = "the kill switch does not stand: "
	if waits := c.exitWaits.Load(); waits == nil || !strings.Contains(waits.cause, says) {
		t.Errorf("%s: the tun waits for %+v, want the switch", m, waits)
	}
	if lines := written.lines("the tun waits for the reconciler to apply the exit asked for"); len(lines) == 0 || !strings.Contains(lines[len(lines)-1], says) {
		t.Errorf("%s: the log says what the tun waits for in %q, want the switch named last", m, lines)
	}
	if status := c.Status().Kernel; status.Exit == nil || status.Exit.Fallback == nil || status.Exit.Fallback.State != string(kernel.FallbackNotHolding) || status.Exit.Fallback.Reason == "" ||
		alone && m.to.name != "auto" && (status.ExitPath == nil || status.ExitPath.State != "waiting" || !strings.Contains(status.ExitPath.Verdict, says)) {
		t.Errorf("%s: status reads the switch %+v and the path %+v, want both to say that the switch does not stand", m, status.Exit, status.ExitPath)
	}

	lab.reports.hold()
	lab.mendSwitch(t)
	waitFor(t, convergeBudget, "a pass to write the switch", func() bool {
		report, _, _, _ := lab.routes.ExitReports()
		return report.Settles(lab.asked(), true)
	})
	time.Sleep(50 * time.Millisecond)
	refuses("ahead of the report on the switch")
	m.released = traffic.drained(t)
	lab.reports.release()
}

// asked is the number of the change the leaf's client asks for
func (lab *pathLab) asked() uint64 {
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	return c.requested.table.ExitChange()
}

// followed says that the leaf's tun follows the exit asked for
func (lab *pathLab) followed() bool {
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	return c.pending == nil && !c.steeringPending && c.settled
}

func (m *switchMove) arrives(t *testing.T, traffic *exitTraffic) {
	t.Helper()
	m.published = time.Since(traffic.start)
	traffic.arrive(t, m.to, m.published)
	m.over = traffic.drained(t)
}

// statesOfSwitch are exitStates and b with fallback = "uplink"
func statesOfSwitch() map[string]exitState {
	uplink := "uplink"
	b := "b"
	states := map[string]exitState{"b under uplink": {
		name: "b under uplink", unbound: "b", bound: "b", needs: true,
		block: &exitchoice.File{Default: &b, Fallback: &uplink, Paths: map[string][]schema.Addr{"b": {schema.AddrFrom(pathSIDB)}}},
	}}
	for _, state := range exitStates() {
		states[state.name] = state
	}
	return states
}

// the leaf's exit moves while no pass can write the kill switch, or finds it as written, so its routes and rules go in alone
// the tun refuses until a report says that the switch stands as well, and until then nothing leaves by an exit or by the uplink, from a
// socket that is unbound or bound to the overlay's or the uplink's address
// from direct egress the uplink carries until the first pass on the new table, as before the change
// a change to an exit with fallback = "uplink" needs no switch and waits for none
func TestTUNExitMovesWithoutTheSwitch(t *testing.T) {
	for _, fault := range switchFaults() {
		t.Run(fault.name, func(t *testing.T) {
			written := capturedLog(t)
			lab := startPathLab(t, pathSIDA)
			states := statesOfSwitch()
			lab.awaitDefault(t)
			traffic := lab.traffic(t, sendPastTheSwitch)
			now := func() time.Duration { return time.Since(traffic.start) }
			var moves []switchMove
			for _, names := range [][2]string{
				{"a", "b"}, {"b", "auto"}, {"auto", "a"}, {"none", "a"}, {"off", "auto"}, {"a", "b under uplink"}, {"none", "b under uplink"},
			} {
				from, to := states[names[0]], states[names[1]]
				lab.reloadTo(t, from)
				waitFor(t, convergeBudget, from.name+" to be published", lab.published)
				m := switchMove{exitMove: exitMove{from: from, to: to, waits: to.asksSwitch()}, fault: fault.name}
				lab.breakSwitch(t, fault, from.asksSwitch())
				m.asked = now()
				m.sealed = m.asked
				lab.reloadTo(t, to)
				m.turned = now()
				lab.passed(t, to)
				if !from.asksSwitch() {
					m.sealed = traffic.drained(t)
				}
				if m.waits {
					m.wait(t, lab, traffic, written, true)
				}
				waitFor(t, convergeBudget, "the tun to follow "+to.name, lab.followed)
				m.arrives(t, traffic)
				moves = append(moves, m)
				if !m.waits {
					lab.mendSwitch(t)
				}
				waitFor(t, convergeBudget, to.name+" to be published with its switch", lab.published)
			}
			traffic.finish()
			seen := traffic.all()
			for _, m := range moves {
				m.check(t, seen)
			}
		})
	}
}

// the leaf starts, comes up and has its reconciler enabled into an exit while no pass can write the kill switch
func TestTUNExitStartsWithoutTheSwitch(t *testing.T) {
	stopped := exitState{name: "no daemon", unbound: leafUplink, bound: leafUplink}
	fault := switchFaults()[0]
	for _, name := range []string{"a", "auto"} {
		state := statesOfSwitch()[name]
		t.Run(name, func(t *testing.T) {
			written := capturedLog(t)
			lab := newPathLab(t, startSpecs(state))
			c := lab.nodes[pathLeaf].client
			traffic := lab.traffic(t, sendPastTheSwitch)
			now := func() time.Duration { return time.Since(traffic.start) }
			var moves []switchMove
			begin := func(from string, alone bool, start func()) {
				t.Helper()
				m := switchMove{exitMove: exitMove{from: stopped, to: state, waits: true}, fault: fault.name}
				m.from.name = from
				lab.breakSwitch(t, fault, false)
				m.asked = now()
				start()
				m.turned = now()
				lab.passed(t, state)
				m.sealed = traffic.drained(t)
				lab.awaitDefault(t)
				m.wait(t, lab, traffic, written, alone)
				waitFor(t, convergeBudget, "the start to be verified", lab.published)
				m.arrives(t, traffic)
				moves = append(moves, m)
			}
			verb := func(ask func(context.Context) (control.Result, error)) {
				t.Helper()
				if err := lab.nodes[pathLeaf].ns.Do(func() error { _, err := ask(context.Background()); return err }); err != nil {
					t.Fatal(err)
				}
			}
			withdrawn := func() {
				t.Helper()
				waitFor(t, convergeBudget, "the withdrawal", func() bool {
					report, _, _, _ := lab.routes.ExitReports()
					return report.Stopped && report.OtherError == ""
				})
			}
			begin("no daemon", false, func() { lab.startRoutes(t) })
			verb(c.Down)
			withdrawn()
			begin("a node that is down", true, func() { verb(c.Up) })
			set := func(on bool) func(context.Context) (control.Result, error) {
				return func(ctx context.Context) (control.Result, error) {
					return c.SetSubsystem(ctx, control.SubsystemReconciler, on)
				}
			}
			verb(set(false))
			withdrawn()
			begin("a disabled reconciler", true, func() { verb(set(true)) })
			traffic.finish()
			seen := traffic.all()
			for _, m := range moves {
				m.check(t, seen)
			}
		})
	}
}

// another program deletes the switch of a settled exit, and a pass writes it again on its own
// that exit carries on throughout, and nothing unbound or from the overlay address leaves by the uplink
// where no pass can write it, the exit is no longer known to be in, so a change to direct egress has the tun refuse at once
func TestTUNSwitchDeletedBehindASettledExit(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	states := statesOfSwitch()
	lab.awaitDefault(t)
	traffic := lab.traffic(t, sendPastTheSwitch)
	now := func() time.Duration { return time.Since(traffic.start) }
	type gap struct{ deleted, back, over time.Duration }
	gaps := map[string][]gap{}
	for _, name := range []string{"a", "auto"} {
		lab.reloadTo(t, states[name])
		waitFor(t, convergeBudget, name+" to be published", lab.published)
		for range 5 {
			traffic.arrive(t, states[name], now())
			g := gap{deleted: now()}
			script := switchChains
			for _, chain := range []string{"fallback", "output", "routed"} {
				script += "delete chain inet ranet3 " + chain + "\n"
			}
			lab.nft(t, script)
			waitFor(t, convergeBudget, "a pass to write the switch again", func() bool {
				var held kernel.FallbackDebug
				if err := lab.nodes[pathLeaf].ns.Do(func() (err error) { held, err = kernel.ReadFallback(); return err }); err != nil {
					t.Fatal(err)
				}
				return held.Held
			})
			g.back = traffic.drained(t)
			waitFor(t, convergeBudget, "the switch to be verified", lab.published)
			traffic.arrive(t, states[name], now())
			g.over = traffic.drained(t)
			gaps[name] = append(gaps[name], g)
		}
	}

	from, to := states["a"], states["none"]
	lab.reloadTo(t, from)
	waitFor(t, convergeBudget, "a to be published", lab.published)
	lab.breakSwitch(t, switchFaults()[0], true)
	waitFor(t, convergeBudget, "a pass to report the switch", func() bool {
		report, _, _, _ := lab.routes.ExitReports()
		return report.Switch == kernel.ExitSwitchNotHolding
	})
	lab.wake()
	time.Sleep(20 * time.Millisecond)
	m := exitMove{from: from, to: to, unsettled: true, asked: now()}
	lab.reloadTo(t, to)
	m.turned = now()
	// the tun refuses or follows none by now, whether or not a datagram falls into the time between
	if path := lab.nodes[pathLeaf].client.Mesh.Steering().Default(); path != nil {
		t.Errorf("right behind the request for none the tun still steers to %v", path.Path)
	}
	lab.passed(t, to)
	waitFor(t, convergeBudget, "the tun to follow none", lab.followed)
	m.published = now()
	traffic.arrive(t, to, m.published)
	m.over = now()
	traffic.finish()
	lab.mendSwitch(t)

	seen := traffic.all()
	m.check(t, seen)
	for name, all := range gaps {
		for _, g := range all {
			left := map[string]int{}
			for _, s := range seen {
				if s.sent < g.deleted || s.sent >= g.over {
					continue
				}
				when := "while it was gone"
				if s.sent >= g.back {
					when = "behind it"
				}
				left[s.exitKind.String()+" by "+s.place+" "+when]++
				if s.place != states[name].carries(s.exitKind) && !(s.uplink && s.place == leafUplink && s.sent < g.back) {
					t.Errorf("%s with the switch deleted: a datagram of %s left by %s %s", name, s.exitKind, s.place, when)
				}
			}
			t.Logf("%s with the switch deleted for %v: %v", name, (g.back - g.deleted).Round(time.Millisecond), left)
		}
	}
}
