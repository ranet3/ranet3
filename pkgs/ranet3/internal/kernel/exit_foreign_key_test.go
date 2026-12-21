// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"net/netip"
	"testing"
)

// foreignKeyKernel is the rejecting fake with another writer's route at each
// key of foreign, an add there answered with its error
type foreignKeyKernel struct {
	*rejectingKernel
	foreign map[netip.Prefix]error
}

func (k *foreignKeyKernel) AddRoute(route Route) error {
	if err := k.foreign[route.Destination]; err != nil {
		return err
	}
	return k.rejectingKernel.AddRoute(route)
}

// A change of exit waits for a key another writer holds only where the exit
// needs the route: a default, a part of one or a route at a key of the switch.
// Any other route of the mesh stays out for as long as the key is held and
// keeps no change waiting.
func TestExitForeignKey(t *testing.T) {
	uplink, refuse := &ExitMode{Fallback: FallbackUplink}, &ExitMode{Fallback: FallbackNone}
	both := []Family{FamilyIPv4, FamilyIPv6}
	source := prefix("3fff:c::/64")
	at := func(destination string, source netip.Prefix) Route {
		p := prefix(destination)
		return Route{Destination: p, Source: source, Metric: routeMetric(p, false)}
	}
	plain := func(destination string) Route { return at(destination, netip.Prefix{}) }
	for _, tc := range []struct {
		name     string
		mode     *ExitMode
		families []Family
		route    Route
		foreign  string
		cause    error
		waits    bool
	}{
		{"IPv6 prefix of the mesh", uplink, nil, plain("2001:db8:7::/48"), "2001:db8:7::/48", errRouteSkipped, false},
		{"IPv4 prefix of the mesh", uplink, both, plain("198.51.100.0/24"), "198.51.100.0/24", errRouteSkipped, false},
		{"prefix of the mesh from a source", uplink, nil, at("2001:db8:7::/48", source), "2001:db8:7::/48", errRouteSkipped, false},
		{"two sources of one prefix of the mesh", uplink, nil, at("2001:db8:7::/48", source), "2001:db8:7::/48", omitConflict, false},
		{"prefix of the mesh under the switch", refuse, both, plain("2001:db8:7::/48"), "2001:db8:7::/48", errRouteSkipped, false},
		{"half of a prefix of the mesh over a key of the switch", refuse, both, plain("64:ff9b::/40"), "64:ff9b::/97", errRouteSkipped, false},
		{"IPv6 default", uplink, nil, plain("::/0"), "::/0", errRouteSkipped, true},
		{"IPv4 default", uplink, nil, plain("0.0.0.0/0"), "0.0.0.0/0", errRouteSkipped, true},
		{"default from a source", uplink, nil, at("::/0", source), "::/0", errRouteSkipped, true},
		{"two sources of the default", uplink, nil, at("::/0", source), "::/0", omitConflict, true},
		{"route as wide as a default", uplink, nil, plain("3000::/12"), "3000::/12", errRouteSkipped, true},
		{"member of the cover", uplink, both, plain("::/0"), "8000::/1", errRouteSkipped, true},
		{"half of a member under the switch", refuse, both, plain("::/0"), "c000::/2", errRouteSkipped, true},
		{"half of a route as wide as a default under the switch", refuse, both, plain("1000::/4"), "1800::/5", errRouteSkipped, true},
		{"half of a route at a key of the switch", refuse, both, plain("1.0.0.0/8"), "1.128.0.0/9", errRouteSkipped, true},
		{"route at that key with no switch", uplink, both, plain("1.0.0.0/8"), "1.0.0.0/8", errRouteSkipped, false},
		{"default with no exit asked for", nil, nil, plain("::/0"), "::/0", errRouteSkipped, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, rejecting := rejectingHarness(t, tc.mode, coverAddresses...)
			foreign := prefix(tc.foreign)
			k := &foreignKeyKernel{rejecting, map[netip.Prefix]error{foreign: tc.cause}}
			r.use(k)
			r.rules, r.look = nil, nil
			r.tun = coverAddresses
			r.switchAsked = tc.mode != nil && tc.mode.Refuses()
			r.fallbackClear = !r.switchAsked
			want := ""
			if tc.waits {
				want = "another route holds the key " + foreign.String()
			}
			// as lasting as the other writer's route, so not of one pass alone
			for pass := range 3 {
				if got := pendingSkipPass(t, r, []Route{tc.route}, tc.families, !tc.waits, nil); got != want {
					t.Fatalf("pass %d waits for %q, want %q", pass, got, want)
				}
				if r.routePass.Skipped == 0 {
					t.Fatalf("pass %d skipped no route at %s, installed %v", pass, foreign, r.installed)
				}
			}
			delete(k.foreign, foreign)
			pendingSkipPass(t, r, []Route{tc.route}, tc.families, true, nil)
			if s := r.routePass; s.Skipped != 0 || s.Installed != s.Desired || s.Installed == 0 {
				t.Fatalf("with the key free the pass left %+v", s)
			}
		})
	}
}
