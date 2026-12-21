// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type lsixPieceKernel struct {
	*coveringKernel
	offers []Route
}

func (k *lsixPieceKernel) AddRoute(route Route) error {
	k.offers = append(k.offers, route)
	return k.coveringKernel.AddRoute(route)
}

func lsixPieceScoped(route Route) Route {
	route.Scoped = true
	return route
}

func TestExitPieceLsix(t *testing.T) {
	zero := Route{Destination: prefix("::/8"), Metric: defaultIPv6Metric}
	// The ordinary /96 withholds its own member. Only handback puts the /48 ahead of it.
	wellKnown := Route{Destination: prefix("64:ff9b::/96"), Metric: zero.Metric}
	member := Route{Destination: prefix("64:ff9b:1::/48"), Metric: zero.Metric, Cover: true}
	parent := Route{Destination: netip.PrefixFrom(wellKnown.Destination.Addr(), 47), Metric: zero.Metric}
	host := netip.PrefixFrom(wellKnown.Destination.Addr(), 46)
	sourced := parent
	sourced.Source = prefix("2001:db8:1::/64")
	parentFault := errors.New("parent add failed")
	memberFault := errors.New("member add failed")
	handback := []Route{parent, member, wellKnown}
	initial := []Route{sourced, wellKnown, member}
	skippedMember := "another route holds the key " + member.Destination.String()

	for _, tc := range []struct {
		name                     string
		ordinary                 Route
		ordinaryErr, memberErr   error
		offers, held, unanswered []Route
		skipped                  int
		pending                  string
	}{
		{
			name: "ParentInstalledWithMemberWithheld", ordinary: parent,
			offers: []Route{parent, wellKnown}, held: []Route{parent, wellKnown},
		},
		{
			name: "FailedParentHandbackInstalled", ordinary: parent, ordinaryErr: parentFault,
			offers: handback, held: []Route{member, wellKnown},
			unanswered: []Route{parent},
		},
		{
			name: "FailedParentHandbackSkipped", ordinary: parent, ordinaryErr: parentFault, memberErr: errRouteSkipped,
			offers: handback, held: []Route{wellKnown},
			unanswered: []Route{parent}, skipped: 1, pending: skippedMember,
		},
		{
			name: "ParentAndHandedBackMemberBothFail", ordinary: parent, ordinaryErr: parentFault, memberErr: memberFault,
			offers: handback, held: []Route{wellKnown},
			unanswered: []Route{parent, member},
		},
		{
			name: "NonlocalSourceLeavesMemberInInitialDiff", ordinary: sourced, ordinaryErr: omitNonlocal,
			offers: initial, held: []Route{wellKnown, member}, skipped: 1,
		},
		{
			name:     "NonlocalSourceCannotExcuseSkippedMember",
			ordinary: sourced, ordinaryErr: omitNonlocal, memberErr: errRouteSkipped,
			offers: initial, held: []Route{wellKnown}, skipped: 2, pending: skippedMember,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts := hostTable{mesh: 1, routes: []hostRoute{{destination: host, index: 2}}}
			rt := Runtime{Selection: &listingStepKernel{hosts: hosts}}
			r, _, covering := coveredHarness(t, Table{}.WithMode(&ExitMode{}), rt, coverAddresses[0], coverAddresses[1])
			k := &lsixPieceKernel{coveringKernel: covering}
			r.use(k)
			r.rules, r.look = nil, nil
			r.tun = coverAddresses
			k.failAdd[lsixPieceScoped(tc.ordinary)] = tc.ordinaryErr
			k.failAdd[lsixPieceScoped(member)] = tc.memberErr

			input := &routeInput{listed: true}
			done, err := r.applyRoutes([]Route{zero, tc.ordinary, wellKnown}, []Family{FamilyIPv6}, input, nil)
			if !slices.Equal(k.offers, tc.offers) {
				t.Fatalf("AddRoute offers = %#v, want %#v", k.offers, tc.offers)
			}
			if !k.scopes(tc.ordinary) || !k.scopes(member) {
				t.Fatalf("expected both %v and %v to be scoped", tc.ordinary, member)
			}
			s := r.routePass
			beneath := []Beneath{{Route: parent.Destination, Host: host}, {Route: wellKnown.Destination, Host: host}}
			if tc.ordinary == sourced {
				beneath = []Beneath{{Route: wellKnown.Destination, Host: host}, {Route: member.Destination, Host: host}}
			}
			if !slices.Equal(s.Beneath, beneath) {
				t.Fatalf("initial routes beneath host = %v, want %v", s.Beneath, beneath)
			}
			if done != (tc.pending == "") || input.pending != tc.pending {
				t.Fatalf("complete = %t, pending = %q, want %t and %q", done, input.pending, tc.pending == "", tc.pending)
			}
			if (err == nil) != (len(tc.unanswered) == 0) || errors.Is(err, errRouteSkipped) ||
				errors.Is(err, parentFault) != slices.Contains(tc.unanswered, parent) ||
				errors.Is(err, memberFault) != slices.Contains(tc.unanswered, member) ||
				!slices.Equal(r.unanswered, tc.unanswered) {
				t.Fatalf("error %v, unanswered %v, want failures only for %v", err, r.unanswered, tc.unanswered)
			}
			n := len(tc.held)
			if adds, dels := k.counts(); adds != n || dels != 0 || len(k.routes) != n || len(r.installed) != n {
				t.Fatalf("got %d adds and %d deletes, held %v, installed %v, want %v", adds, dels, k.routes, r.installed, tc.held)
			}
			for _, route := range tc.held {
				if !k.has(lsixPieceScoped(route)) || !r.installed[route] {
					t.Fatalf("missing %v from scoped routes %v or installed %v", route, k.routes, r.installed)
				}
			}
			var members []netip.Prefix
			if slices.Contains(tc.held, member) {
				members = []netip.Prefix{member.Destination}
			}
			if s.Desired != len(tc.offers) || s.Added != n || s.Installed != n || s.Removed != 0 ||
				s.Skipped != tc.skipped || !slices.Equal(s.Members, members) {
				t.Fatalf("route stats = %+v, want %d desired, %d added and installed, %d skipped and members %v",
					s, len(tc.offers), n, tc.skipped, members)
			}
		})
	}
}
