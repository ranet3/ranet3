// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"
)

type recutPieceKernel struct {
	*coveringKernel
	offers []Route
}

func (k *recutPieceKernel) AddRoute(r Route) error {
	r.Scoped = k.scopes(r)
	k.offers = append(k.offers, r)
	return k.fakeKernel.AddRoute(r)
}

type recutPieceWant struct {
	offers, held, unanswered []Route
	removed                  int
	pending                  string
	err                      error
}

func recutPieceStep(t *testing.T, r *Reconciler, k *recutPieceKernel, desired []Route, want recutPieceWant) {
	t.Helper()
	k.offers = nil
	adds, dels := k.counts()
	input := routeInput{listed: true}
	done, err := r.applyRoutes(desired, []Family{FamilyIPv6}, &input, nil)
	if !slices.Equal(k.offers, want.offers) || !slices.Equal(r.unanswered, want.unanswered) {
		t.Fatalf("offers %v, unanswered %v, want %v and %v", k.offers, r.unanswered, want.offers, want.unanswered)
	}
	if done != (want.pending == "") || input.pending != want.pending || !errors.Is(err, want.err) || errors.Is(err, errRouteSkipped) {
		t.Fatalf("applyRoutes returned (%t, %v) with %q, want (%t, %v) with %q",
			done, err, input.pending, want.pending == "", want.err, want.pending)
	}
	held := make(map[Route]bool)
	var members []netip.Prefix
	for _, route := range want.held {
		held[route] = true
		if route.Cover {
			members = append(members, route.Destination)
		}
	}
	slices.SortFunc(members, comparePrefixes)
	if !maps.Equal(k.routes, held) || !maps.Equal(r.installed, held) {
		t.Fatalf("kernel holds %v, installed %v, want %v", k.routes, r.installed, held)
	}
	a, d := k.counts()
	s := r.routePass
	if a-adds != len(held) || d-dels != want.removed || s.Added != len(held) || s.Removed != want.removed ||
		s.Desired != len(want.offers) || s.Installed != len(held) || s.Skipped != 1 || !slices.Equal(s.Members, members) {
		t.Fatalf("got %d adds, %d deletes and %+v, want %+v", a-adds, d-dels, s, want)
	}
}

func TestExitPieceRecut(t *testing.T) {
	// Only the first NAT64 member lies beneath the host route, so the /47 withholds both members without being cut.
	zero := Route{Destination: prefix("::/8"), Metric: defaultIPv6Metric}
	first := prefix("64:ff9b::/96")
	parent := Route{Destination: netip.PrefixFrom(first.Addr(), 47), Metric: zero.Metric}
	second := Route{Destination: prefix("64:ff9b:1::/48"), Metric: zero.Metric, Cover: true}
	parts := halves(first)
	inside := Route{Destination: parts[0], Metric: zero.Metric, Cover: true}
	skip := Route{Destination: parts[1], Source: prefix("2001:db8:2::/64"), Metric: zero.Metric, Scoped: true}
	other := skip
	other.Destination = prefix("2001:db8:3::/64")
	reject := Route{Destination: parts[1], Metric: zero.Metric, Unreachable: true, Scoped: true}
	fault := errors.New("parent add failed")
	const displaced = "a skipped source displaced a required route"

	// Handback inserts the uncut member before the inside half. The initial diff would reverse them.
	for _, tc := range []struct {
		name    string
		omitted Route
		promote bool
		offers  []Route
		pending string
	}{
		{"NonlocalBeforeHandback", skip, true, []Route{skip, parent, second, inside}, displaced},
		{"HandbackBeforeNonlocal", skip, false, []Route{parent, second, inside, skip}, displaced},
		{"NonlocalAtDifferentKey", other, true, []Route{other, parent, second, inside, reject}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selection := &listingStepKernel{hosts: hostTable{mesh: 1, routes: []hostRoute{{destination: first, index: 2}}}}
			address := prefix("2001:db8:1::1/64")
			rt := Runtime{Selection: selection, Overlay: prefixes(address.Masked(), inside.Destination)}
			r, _, fake := harness(t, Table{}.WithMode(&ExitMode{}), rt)
			k := &recutPieceKernel{coveringKernel: &coveringKernel{fakeKernel: fake}}
			r.use(k)
			r.rules, r.look = nil, nil
			r.tun = []netip.Prefix{address}
			k.addrs[address] = true
			k.failAdd[tc.omitted] = omitNonlocal
			source := tc.omitted
			source.Scoped = false
			if tc.promote {
				recutPieceStep(t, r, k, []Route{source}, recutPieceWant{offers: []Route{tc.omitted}})
			}
			target := []Route{zero, parent, source}
			held := []Route{inside, second}
			if tc.omitted == other {
				target = append(target, reject)
				held = append(held, reject)
			}
			k.failAdd[parent] = fault
			recutPieceStep(t, r, k, target, recutPieceWant{
				offers: tc.offers, held: held, unanswered: []Route{parent}, err: fault, pending: tc.pending,
			})
			if tc.omitted == skip {
				t.Run("ParentRecoversWithSameOmission", func(t *testing.T) {
					delete(k.failAdd, parent)
					recutPieceStep(t, r, k, target, recutPieceWant{
						offers: []Route{skip, parent}, held: []Route{parent}, removed: 2,
					})
				})
			}
		})
	}
}
