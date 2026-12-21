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

type bareSkipKernel struct {
	*coveringKernel
	dumps  int
	offers []Route
}

func (*bareSkipKernel) sampledAddrs() ([]netip.Prefix, bool) { return nil, false }

func (k *bareSkipKernel) Routes() ([]Route, error) {
	k.dumps++
	return k.coveringKernel.Routes()
}

func (k *bareSkipKernel) AddRoute(route Route) error {
	k.offers = append(k.offers, route)
	if slices.Contains(k.bare, familyOf(route.Destination.Addr())) {
		return omitBare
	}
	return k.coveringKernel.AddRoute(route)
}

func bareSkipHarness(t *testing.T, table Table, held ...netip.Prefix) (*Reconciler, *bareSkipKernel) {
	t.Helper()
	r, _, p := coveredHarness(t, table, Runtime{}, held...)
	k := &bareSkipKernel{coveringKernel: p}
	r.use(k)
	r.rules, r.look = nil, nil
	return r, k
}

func bareSkipList(t *testing.T, r *Reconciler, listed bool, wantErr error) *routeInput {
	t.Helper()
	held, ok, err := r.applyAddresses()
	if ok != listed || !errors.Is(err, wantErr) {
		t.Fatalf("address step returned (%v, %t, %v), want listed %t and error %v", held, ok, err, listed, wantErr)
	}
	if ok {
		r.bare, r.tun = bareFamilies(held), held
	}
	return &routeInput{bare: r.bare, listed: ok}
}

func bareSkipPass(t *testing.T, r *Reconciler, k *bareSkipKernel, in *routeInput, complete bool, written *Route, routes ...Route) {
	t.Helper()
	k.dumps, k.offers, k.bare = 0, nil, nil
	reads := k.listed
	done, err := r.applyRoutes(slices.Clone(routes), nil, in, nil)
	if err != nil || done != complete || (in.pending == "") != complete {
		t.Fatalf("routes %v returned (%t, %v), pending %q, want complete %t", routes, done, err, in.pending, complete)
	}
	if k.listed != reads {
		t.Fatalf("route step for %v read addresses %d more times", routes, k.listed-reads)
	}
	if k.dumps != 1 || !slices.Equal(k.offers, routes) || !slices.Equal(k.bare, in.bare) {
		t.Fatalf("got %d dumps, offers %v, bare %v, want one dump, offers %v, bare %v", k.dumps, k.offers, k.bare, routes, in.bare)
	}
	held := map[Route]bool{}
	if written != nil {
		held[*written] = true
	}
	if adds, dels := k.counts(); adds != len(held) || dels != 0 {
		t.Fatalf("offers %v made %d adds and %d deletes, want only %v added", routes, adds, dels, held)
	}
	if !maps.Equal(k.routes, held) || !maps.Equal(r.installed, held) || len(r.unanswered) != 0 {
		t.Fatalf("held %v, installed %v, unanswered %v, want only %v", k.routes, r.installed, r.unanswered, held)
	}
	for _, route := range routes {
		if r.refused.last[route] == held[route] {
			t.Fatalf("route %v held %t, refusals %v", route, held[route], r.refused.last)
		}
	}
	s := r.routePass
	if s.Desired != len(routes) || s.Added != len(held) || s.Installed != len(held) || s.Removed != 0 || s.Skipped != len(routes)-len(held) {
		t.Fatalf("want %v added and the rest of %v skipped, got %+v", held, routes, s)
	}
}

func TestExitSkipBare(t *testing.T) {
	dst := prefix("192.0.2.64/26")
	reject := prefix("198.51.100.128/26")
	live := Route{Destination: dst, Metric: routeMetric(dst, false)}
	hold := Route{Destination: reject, Metric: routeMetric(reject, true), Unreachable: true}
	host := prefix("203.0.113.17/27")
	other := prefix("2001:db8:1::7/64")
	listErr := errors.New("address listing failed")
	assignErr := errors.New("address assignment failed")

	t.Run("mode off without a first listing still writes", func(t *testing.T) {
		r, k := bareSkipHarness(t, Table{})
		k.failAddrs = listErr
		empty := bareSkipList(t, r, false, nil)
		bareSkipPass(t, r, k, empty, false, nil)
		work := bareSkipList(t, r, false, nil)
		bareSkipPass(t, r, k, work, false, &live, live)
		if work.pending != empty.pending {
			t.Fatalf("missing listing with an add gave %q, want %q", work.pending, empty.pending)
		}
	})

	for _, tc := range []struct {
		name string
		held []netip.Prefix
		bare []Family
	}{
		{"empty listing", nil, []Family{FamilyIPv4, FamilyIPv6}},
		{"IPv6-only listing", []netip.Prefix{other}, []Family{FamilyIPv4}},
	} {
		t.Run("mode off loses and recovers "+tc.name, func(t *testing.T) {
			r, k := bareSkipHarness(t, Table{}, tc.held...)
			fresh := bareSkipList(t, r, true, nil)
			if !slices.Equal(r.tun, tc.held) || !slices.Equal(fresh.bare, tc.bare) {
				t.Fatalf("held %v, bare %v, want %v and %v", r.tun, fresh.bare, tc.held, tc.bare)
			}
			bareSkipPass(t, r, k, fresh, true, nil)
			k.failAddrs = listErr
			stale := bareSkipList(t, r, false, nil)
			bareSkipPass(t, r, k, stale, false, nil)
			work := bareSkipList(t, r, false, nil)
			bareSkipPass(t, r, k, work, false, nil, live)
			if work.pending != stale.pending {
				t.Fatalf("bare skip replaced missing listing %q with %q", stale.pending, work.pending)
			}
			k.failAddrs = nil
			recovered := bareSkipList(t, r, true, nil)
			bareSkipPass(t, r, k, recovered, true, nil, live)
		})
	}

	t.Run("ordinary route and tun hold with only IPv6 held and requested", func(t *testing.T) {
		r, k := bareSkipHarness(t, Table{Addresses: prefixes(other)}, coverAddresses[1])
		k.failAssign[other] = assignErr
		in := bareSkipList(t, r, true, assignErr)
		if !slices.Equal(in.bare, []Family{FamilyIPv4}) || k.addrs[other] {
			t.Fatalf("failed add of %v left addresses %v, bare %v", other, k.addrs, in.bare)
		}
		bareSkipPass(t, r, k, in, true, nil, live, hold)
	})

	t.Run("held host outside overlay contradicts bare input", func(t *testing.T) {
		r, k := bareSkipHarness(t, Table{}, host)
		in := bareSkipList(t, r, true, nil)
		if !slices.Equal(r.tun, []netip.Prefix{host}) || r.owned[host] {
			t.Fatalf("want unmanaged %v, held %v, owned %v", host, r.tun, r.owned)
		}
		in.bare = []Family{FamilyIPv4, FamilyIPv6}
		bareSkipPass(t, r, k, in, false, nil, live)
	})

	t.Run("requested host outside overlay blocks until assignment succeeds", func(t *testing.T) {
		r, k := bareSkipHarness(t, Table{Addresses: prefixes(host)}, coverAddresses[1])
		k.failAssign[host] = assignErr
		failed := bareSkipList(t, r, true, assignErr)
		if k.addrs[host] || slices.Contains(r.tun, host) || !slices.Equal(failed.bare, []Family{FamilyIPv4}) {
			t.Fatalf("failed add of %v left addresses %v, tun %v, bare %v", host, k.addrs, r.tun, failed.bare)
		}
		bareSkipPass(t, r, k, failed, false, nil, live)
		k.failAssign = nil
		retry := bareSkipList(t, r, true, nil)
		if !k.addrs[host] || !slices.Contains(r.tun, host) || len(retry.bare) != 0 {
			t.Fatalf("retry of %v left addresses %v, tun %v, bare %v", host, k.addrs, r.tun, retry.bare)
		}
		bareSkipPass(t, r, k, retry, true, &live, live)
	})
}
