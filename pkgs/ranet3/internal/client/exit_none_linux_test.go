// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// publishNone writes the block with no exit chosen.
func publishNone(next *config.Config) {
	next.Cap.Exit = publishExitOf("near", "none", "near", "far")
	next.Cap.Exit.Default, next.Cap.Exit.Fallback = nil, nil
}

// A change that leaves an exit for none keeps the exit, or the refusal of one that never settled, while a pass fails at a route or a rule.
// Only one that put in all of them opens the tun to the mesh's own default, and once the tun is drained of what it held for the exit. A kill
// switch that the pass could not delete holds that up as little as without cap.exit, since its chains keep the uplink closed.
func TestChangeToNoExitKeepsItsProtectionUntilItsRoutesAndRulesAreIn(t *testing.T) {
	for _, from := range []struct {
		name  string
		start func(*testing.T) *aheadCase
		// keeps holds the state of the tun until the change is in
		keeps publishWant
	}{
		{"a settled exit", nearSettled, publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}},
		{"an exit that is not in yet", func(t *testing.T) *aheadCase {
			p := aheadOf(t)
			p.reload(t, publishNear)
			p.settle(p.stamp(), func(r *kernel.ExitReport) { r.RouteError = "the write failed" })
			p.publish()
			p.want(t, "with the exit not in", aheadWaits)
			return p
		}, publishWant{sids: publishRefuses, mtu: 1336, waiting: 1400, owed: true}},
	} {
		for _, tc := range offFails {
			for _, in := range []struct {
				name string
				pass func(*kernel.ExitReport)
			}{{"the switch deleted", aheadOff}, {"a switch that stays", aheadBeside}} {
				t.Run(from.name+", "+tc.name+", then "+in.name, func(t *testing.T) {
					p := from.start(t)
					drains := slowDrains(p.publishCase)
					p.reload(t, publishNone)
					p.want(t, "ahead of a pass", from.keeps)
					for _, when := range []string{"behind ", "behind another pass with "} {
						p.settle(p.stamp(), tc.pass)
						p.publish()
						p.want(t, when+tc.name, from.keeps)
					}
					if len(drains) != 0 {
						t.Fatal("the tun was drained for a change that is not in")
					}
					p.settle(p.stamp(), in.pass)
					p.publish()
					over := drainAsked(t, drains)
					p.want(t, "with the tun not drained", from.keeps)
					close(over)
					p.publish()
					p.want(t, "once it is drained", aheadFollows)
				})
			}
		}
	}
}

// A second change that comes while the first, to no exit, waits for the end of the drain takes the place of that: the tun does not come to follow
// the mesh for the first once the drain is over.
func TestChangeAheadOfTheEndOfADrainForNoExit(t *testing.T) {
	p := nearSettled(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, publishNone)
	p.settle(p.stamp(), aheadOff)
	p.publish()
	over := drainAsked(t, drains)
	p.reload(t, publishFar)
	refuses := publishWant{sids: publishRefuses, mtu: 1320, owed: true}
	p.want(t, "behind the second change", refuses)
	close(over)
	p.publish()
	p.want(t, "with the drain for the first one over", refuses)
	p.settle(p.stamp(), nil)
	p.publish()
	p.want(t, "with the second one in", publishWant{sids: 2, mtu: 1320})
}

// With no exit chosen and nothing left of one, no start, stop or failed pass closes the tun, as without cap.exit, and a block that comes or goes is
// no change to the tun.
func TestNoExitChosenKeepsTheTunOpen(t *testing.T) {
	for _, tc := range offFails {
		t.Run(tc.name, func(t *testing.T) {
			empty := publishExitOf("near", "none", "near", "far")
			empty.Default, empty.Fallback = nil, nil
			written := capturedLog(t)
			p := publishStarted(t, empty)
			drains := slowDrains(p)
			p.opensToMesh(t, "ahead of the first pass")
			fails := func(when string) {
				t.Helper()
				p.settle(p.stamp(), tc.pass)
				p.publish()
				p.opensToMesh(t, "behind "+tc.name+" "+when)
			}
			fails("at the start")
			ctx := context.Background()
			for _, verb := range []struct {
				name string
				ask  func(context.Context) (control.Result, error)
			}{{"down", p.c.Down}, {"up", p.c.Up}} {
				if _, err := verb.ask(ctx); err != nil {
					t.Fatalf("%s: %v", verb.name, err)
				}
				p.opensToMesh(t, "ahead of a pass on "+verb.name)
				fails("on " + verb.name)
			}
			for _, file := range []struct {
				name   string
				change func(*config.Config)
			}{{"a file without the block", func(next *config.Config) { next.Cap.Exit = nil }}, {"a file with it", publishNone}} {
				p.reload(t, file.change)
				p.opensToMesh(t, "ahead of a pass on "+file.name)
				fails("on " + file.name)
			}
			p.settle(p.stamp(), aheadOff)
			p.publish()
			p.want(t, "behind a pass that failed at nothing", aheadFollows)
			if len(drains) != 0 {
				t.Errorf("the tun was drained %d times", len(drains))
			}
			if got := written.lines("the tun waits for the reconciler"); len(got) != 0 {
				t.Errorf("the log has a tun that follows the mesh wait for an exit: %q", got)
			}
		})
	}
}

// Beside the rule of an exit that a killed run left, a start with no exit chosen refuses a default until a pass has failed at nothing and the tun is
// drained. A start without cap.exit needs no more than the rules for that.
func TestStartWithNoExitChosenBesideTheRuleOfAnExit(t *testing.T) {
	left := kernel.DumpedRule{Protocol: kernel.DefaultProtocol, Priority: 5440, IIF: "lo", Action: "lookup", Table: uint32(kernel.DefaultTable)}
	for name, rules := range map[string]func() ([]kernel.DumpedRule, error){
		"a rule left":               func() ([]kernel.DumpedRule, error) { return []kernel.DumpedRule{left}, nil },
		"rules that cannot be read": func() ([]kernel.DumpedRule, error) { return nil, errors.New("no rules") },
	} {
		t.Run(name, func(t *testing.T) {
			empty := publishExitOf("near", "none", "near", "far")
			empty.Default, empty.Fallback = nil, nil
			p := publishStartedOver(t, empty, rules)
			drains := slowDrains(p)
			refuses := publishWant{sids: publishRefuses, mtu: 1400, owed: true}
			p.want(t, "ahead of the first pass", refuses)
			for _, tc := range offFails {
				p.settle(p.stamp(), tc.pass)
				p.publish()
				p.want(t, "behind "+tc.name, refuses)
			}
			if len(drains) != 0 {
				t.Fatal("the tun was drained while a rule of an exit can stand")
			}
			p.settle(p.stamp(), aheadOff)
			p.publish()
			close(drainAsked(t, drains))
			p.publish()
			p.want(t, "once it is drained", aheadFollows)
		})
	}
}

// The exit the mesh selects for what the host sends from its overlay address is that of the mesh's own lookup: the destination goes ahead of the
// source, a default of another node's sources counts for nothing, and a family without an overlay address is left out.
func TestStatusNamesTheExitTheMeshSelects(t *testing.T) {
	route := func(destination, from, via string) control.Route {
		out := control.Route{Destination: netip.MustParsePrefix(destination), Via: via, RouterID: "of " + via}
		if from != "" {
			out.From = netip.MustParsePrefix(from)
		}
		return out
	}
	exit := func(family, via string) control.ExitMesh {
		return control.ExitMesh{Family: family, Router: "of " + via, Via: via}
	}
	overlay := []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/20")}
	both := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24"), netip.MustParsePrefix("3fff::2/20")}
	check := func(name string, own []netip.Prefix, routes []control.Route, want ...control.ExitMesh) {
		t.Helper()
		if got := meshExits(routes, own, overlay); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the status names %+v, want %+v", name, got, want)
		}
	}
	none := []control.ExitMesh{{Family: "ipv4"}, {Family: "ipv6"}}
	check("no route", both, nil, none...)
	check("one exit for both", both, []control.Route{route("0.0.0.0/0", "", "a"), route("::/0", "", "a")}, exit("ipv4", "a"), exit("ipv6", "a"))
	for at, family := range []struct{ name, every, longer, sources, others, inside string }{
		{"ipv4", "0.0.0.0/0", "128.0.0.0/1", "192.0.2.0/24", "198.51.100.0/24", "192.0.2.128/25"},
		{"ipv6", "::/0", "2000::/3", "3fff::/20", "2001:db8::/32", "3fff:1::/32"},
	} {
		withdrawn, own := route(family.every, family.sources, ""), route(family.every, family.sources, "this node")
		own.Originated = true
		// the other family has no route in any of these
		by := func(via string) []control.ExitMesh {
			want := slices.Clone(none)
			if via != "" {
				want[at] = exit(family.name, via)
			}
			return want
		}
		// the kernel holds no IPv4 route of a source, so none leads what the overlay address sends into the tun
		alone := map[string]string{"ipv4": "", "ipv6": "b"}[family.name]
		for _, tc := range []struct {
			name   string
			routes []control.Route
			want   string
		}{
			{"a default of the overlay's sources beside one of every source", []control.Route{route(family.every, "", "a"), route(family.every, family.sources, "b")}, "b"},
			{"a default of the overlay's sources alone", []control.Route{route(family.every, family.sources, "b")}, alone},
			{"a default of other sources", []control.Route{route(family.every, family.others, "b")}, ""},
			{"a default of other sources beside one of every source", []control.Route{route(family.every, family.others, "b"), route(family.every, "", "a")}, "a"},
			{"a longer route that counts as a default", []control.Route{route(family.every, family.sources, "b"), route(family.longer, "", "a")}, "a"},
			{"a route inside the overlay", []control.Route{route(family.inside, "", "a")}, ""},
			{"a withdrawn default and this node's own", []control.Route{withdrawn, own}, ""},
		} {
			check(family.name+", "+tc.name, both, tc.routes, by(tc.want)...)
		}
		check("an address of "+family.name+" alone", both[at:at+1], []control.Route{route("0.0.0.0/0", "", "a"), route("::/0", "", "a")}, exit(family.name, "a"))
		// cap.table can assign an address outside the overlay, and the sources of b tell whose address was asked for
		outside, sourced := netip.MustParsePrefix(family.others), []control.Route{route(family.every, "", "a"), route(family.every, family.sources, "b")}
		outside = netip.PrefixFrom(outside.Addr().Next(), outside.Bits())
		check("an address of "+family.name+" behind one outside the overlay", []netip.Prefix{outside, both[at]}, sourced, exit(family.name, "b"))
		check("an address of "+family.name+" outside the overlay alone", []netip.Prefix{outside}, sourced)
	}
}
