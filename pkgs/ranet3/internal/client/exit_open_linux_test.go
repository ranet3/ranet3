// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// offFails is each way a pass in mode off can fail. routed says that it fails at a route alone, so that no rule of an exit is left behind it.
var offFails = []struct {
	name   string
	routed bool
	pass   func(*kernel.ExitReport)
}{
	{"a route that failed", true, func(r *kernel.ExitReport) { aheadOff(r); r.RouteError = "no such device" }},
	{"routes that were not listed", true, func(r *kernel.ExitReport) { aheadOff(r); r.RoutesJudged, r.RouteError = false, "list routes" }},
	{"a rule that failed", false, func(r *kernel.ExitReport) { aheadOff(r); r.RuleError = "no buffer space" }},
	{"rules that were not listed", false, func(r *kernel.ExitReport) { aheadOff(r); r.RulesJudged, r.RuleError = false, "list rules" }},
	{"something left of a refused table", false, func(r *kernel.ExitReport) { aheadOff(r); r.Left = "an address stayed" }},
}

// opensToMesh holds the tun to the mesh's own default.
func (p *publishCase) opensToMesh(t *testing.T, when string) {
	t.Helper()
	if steering := p.c.Mesh.Steering(); !leavesToMesh(steering) {
		t.Errorf("%s the tun steers a default to %v and refuses it %t, want the mesh's own", when, steering.Default(), steering.RefusesDefault())
	}
}

// Without cap.exit and with nothing left of an exit, no start and no stop costs the traffic the mesh's own default carries, whatever its passes
// come to. A kill switch of an earlier run can still refuse what the host sends beside it, so the answer tells of the uplink once a pass has
// the switch gone and failed at no rule, and from one that failed at nothing on whatever a later one fails at.
func TestStartWithoutAnExitCarriesWhilePassesFail(t *testing.T) {
	for _, tc := range offFails {
		t.Run(tc.name, func(t *testing.T) {
			p := publishStarted(t, nil)
			p.c.noteExit()
			drains := slowDrains(p)
			tells := func(when string, uplink bool) {
				t.Helper()
				exit := p.c.requestedExit(nil)
				text := strings.Join(control.ExitText(exit), " ")
				if (exit.Traffic == control.ExitTrafficUplink) != uplink || strings.Contains(text, "uplink") != uplink {
					t.Errorf("%s the traffic reads %q and the answer is %q, want the uplink told of %t", when, exit.Traffic, text, uplink)
				}
			}
			p.opensToMesh(t, "ahead of the first pass")
			tells("ahead of the first pass", false)
			fails := func(when string) {
				t.Helper()
				p.settle(p.stamp(), tc.pass)
				p.publish()
				p.opensToMesh(t, "behind "+tc.name+" "+when)
			}
			fails("at the start")
			tells("behind "+tc.name, p.report.RuleError == "")
			ctx := context.Background()
			switches := func(on bool) func() error {
				return func() error { _, err := p.c.SetSubsystem(ctx, control.SubsystemReconciler, on); return err }
			}
			for _, step := range []struct {
				name string
				ask  func() error
			}{
				{"disable", switches(false)},
				{"enable", switches(true)},
				{"down", func() error { _, err := p.c.Down(ctx); return err }},
				{"up", func() error { _, err := p.c.Up(ctx); return err }},
			} {
				if err := step.ask(); err != nil {
					t.Fatalf("%s: %v", step.name, err)
				}
				p.opensToMesh(t, "ahead of a pass on "+step.name)
				fails("on " + step.name)
			}
			p.settle(p.stamp(), aheadOff)
			p.publish()
			tells("behind a pass that failed at nothing", true)
			fails("later on")
			tells("behind "+tc.name+" later on", true)
			if len(drains) != 0 {
				t.Errorf("the tun was drained %d times", len(drains))
			}
		})
	}
}

// Beside the rule of an exit that a crash left, and where the rules cannot be read, a start without cap.exit refuses a default until a pass has
// every rule in and the tun is drained. A route that fails holds that up no longer, and no pass behind it closes the tun again.
func TestStartBesideTheRuleOfAnExitRefusesUntilItIsOut(t *testing.T) {
	left := kernel.DumpedRule{Protocol: kernel.DefaultProtocol, Priority: 5440, IIF: "lo", Action: "lookup", Table: uint32(kernel.DefaultTable)}
	hosts := map[string]func() ([]kernel.DumpedRule, error){
		"a rule left":               func() ([]kernel.DumpedRule, error) { return []kernel.DumpedRule{left}, nil },
		"rules that cannot be read": func() ([]kernel.DumpedRule, error) { return nil, errors.New("no rules") },
	}
	lifts := map[string]func(*kernel.ExitReport){"a pass that failed at nothing": aheadOff}
	for _, tc := range offFails {
		if tc.routed {
			lifts[tc.name] = tc.pass
		}
	}
	refuses := publishWant{sids: publishRefuses, mtu: 1400, owed: true}
	for host, rules := range hosts {
		for name, lifted := range lifts {
			t.Run(fmt.Sprintf("%s, lifted by %s", host, name), func(t *testing.T) {
				p := publishStartedOver(t, nil, rules)
				drains := slowDrains(p)
				p.want(t, "ahead of the first pass", refuses)
				for _, tc := range offFails {
					if tc.routed {
						continue
					}
					p.settle(p.stamp(), tc.pass)
					p.publish()
					p.want(t, "behind "+tc.name, refuses)
				}
				if len(drains) != 0 {
					t.Fatal("the tun was drained while a rule of an exit can stand")
				}
				p.settle(p.stamp(), lifted)
				p.publish()
				over := drainAsked(t, drains)
				p.want(t, "with the tun not drained", refuses)
				close(over)
				p.publish()
				p.want(t, "once it is drained", aheadFollows)
				for _, tc := range offFails {
					p.settle(p.stamp(), tc.pass)
					p.publish()
					p.want(t, "behind "+tc.name+" later on", aheadFollows)
				}
			})
		}
	}
}

// A reload that drops cap.exit keeps the exit it leaves until a pass has every rule in and the tun is drained, and a route that fails does not
// hold that up.
func TestDroppedExitIsLeftThoughARouteFails(t *testing.T) {
	for _, tc := range offFails {
		t.Run(tc.name, func(t *testing.T) {
			p := nearSettled(t)
			drains := slowDrains(p.publishCase)
			p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
			carries := publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}
			p.settle(p.stamp(), tc.pass)
			p.publish()
			p.want(t, "behind "+tc.name, carries)
			if !tc.routed {
				if len(drains) != 0 {
					t.Fatal("the tun was drained while a rule of the exit can stand")
				}
				return
			}
			close(drainAsked(t, drains))
			p.publish()
			p.want(t, "once it is drained", aheadFollows)
		})
	}
}

// A refused reload costs a node that never had an exit nothing, also where the table before it could not be put back.
func TestRefusedReloadWithoutAnExitLeavesTheTunOpen(t *testing.T) {
	unrestored := fmt.Errorf("%w: a route stayed", kernel.ErrUnrestored)
	for name, change := range map[string]func(*config.Config){
		"another table": publishEqual,
		"another table and no exit chosen": func(next *config.Config) {
			publishEqual(next)
			next.Cap.Exit = publishExitOf("near", "uplink", "near", "far")
			next.Cap.Exit.Default = nil
		},
		"another table and link.mtu": func(next *config.Config) {
			publishEqual(next)
			next.Link.MTU = 1380
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := aheadOf(t)
			p.at[1] = func() error { return unrestored }
			if err := p.fails(t, change); !errors.Is(err, kernel.ErrUnrestored) {
				t.Fatalf("the reload was refused with %v, want %v", err, unrestored)
			}
			p.opensToMesh(t, "behind the refused reload")
		})
	}
	// One that asked for an exit led the host's traffic into the tun.
	p := aheadOf(t)
	p.at[1] = func() error { return unrestored }
	_ = p.fails(t, publishNear)
	p.want(t, "behind a refused exit", publishWant{sids: publishRefuses, mtu: 1400, owed: true})
}
