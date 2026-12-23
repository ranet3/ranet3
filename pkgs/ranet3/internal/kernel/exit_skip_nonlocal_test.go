// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func nonlocalSkipList(t *testing.T, r *Reconciler, wantListed bool, wantErr error) *routeInput {
	t.Helper()
	held, listed, err := r.applyAddresses()
	if listed != wantListed || !errors.Is(err, wantErr) {
		t.Fatalf("applyAddresses returned %v, listed %t, error %v, want listed %t, error %v", held, listed, err, wantListed, wantErr)
	}
	if listed {
		r.bare, r.tun = bareFamilies(held), held
	}
	return &routeInput{bare: r.bare, listed: listed}
}

func nonlocalSkipCheck(t *testing.T, r *Reconciler, k *keyKernel, in *routeInput, wantDone bool, offers ...failedAdd) string {
	t.Helper()
	k.failed = nil
	desired := make([]Route, len(offers))
	for i, offer := range offers {
		desired[i] = offer.route
		k.flaky[offer.route.Destination] = offer.err
	}
	reads := k.listed
	done, err := r.applyRoutes(desired, nil, in, nil)
	if !slices.Equal(k.failed, offers) || k.listed != reads {
		t.Fatalf("failed adds %+v, want %+v, extra address reads %d", k.failed, offers, k.listed-reads)
	}
	if done != wantDone || err != nil {
		t.Fatalf("applyRoutes for %v returned (%t, %v), want (%t, nil)", desired, done, err, wantDone)
	}
	if s := r.routePass; s.Desired != len(offers) || s.Skipped != len(offers) || s.Added != 0 || s.Removed != 0 || s.Installed != 0 {
		t.Fatalf("want only %d skipped routes, got %+v", len(offers), s)
	}
	if len(k.routes) != 0 || len(r.installed) != 0 || len(r.unanswered) != 0 {
		t.Fatalf("skipped routes left held %v, installed %v, unanswered %v", k.routes, r.installed, r.unanswered)
	}
	for _, route := range desired {
		if !r.refused.last[route] {
			t.Fatalf("missing refusal for %v, got %v", route, r.refused.last)
		}
	}
	if in == nil {
		return ""
	}
	if (in.pending == "") != wantDone {
		t.Fatalf("applyRoutes for %v returned done %t with pending %q", desired, done, in.pending)
	}
	return in.pending
}

func TestExitSkipNonlocal(t *testing.T) {
	outside := prefix("3fff:c::2/64")
	inside := prefix("3fff:c::ab/64")
	route := Route{Destination: prefix("3fff:c:1::/64"), Source: prefix("3fff:c::80/121")}
	own := Route{Destination: prefix("2000::/3"), Source: route.Source}
	skip := failedAdd{route, omitNonlocal}
	assignErr := errors.New("address assignment failed")

	for _, tc := range []struct {
		name  string
		cause error
		own   bool
	}{
		{"overlapping network with newly assigned host outside source", omitNonlocal, true},
		{"wrapped nonlocal cause", fmt.Errorf("%w", omitNonlocal), false},
		{"generic skip", errRouteSkipped, false},
		{"wrapped generic skip", fmt.Errorf("%w", errRouteSkipped), false},
		{"unknown omission", routeOmission(0), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k, _ := keyHarness(t)
			r.addresses = []netip.Prefix{outside}
			in := nonlocalSkipList(t, r, true, nil)
			if !slices.Equal(r.assigned, r.addresses) || !slices.Contains(r.tun, outside) {
				t.Fatalf("want %v assigned and held, assigned %v, tun %v", outside, r.assigned, r.tun)
			}
			nonlocalSkipCheck(t, r, k, in, true, failedAdd{route, tc.cause})
			nonlocalSkipCheck(t, r, k, in, tc.own, failedAdd{own, tc.cause})
		})
	}

	t.Run("unmanaged matching host disappears after listing", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		k.addrs[inside] = true
		in := nonlocalSkipList(t, r, true, nil)
		if !slices.Contains(r.tun, inside) || r.owned[inside] || slices.Contains(r.addresses, inside) {
			t.Fatalf("want %v held only by another writer, tun %v, owned %v, requested %v", inside, r.tun, r.owned, r.addresses)
		}
		delete(k.addrs, inside)
		nonlocalSkipCheck(t, r, k, in, false, skip)
		in = nonlocalSkipList(t, r, true, nil)
		if slices.Contains(r.tun, inside) {
			t.Fatalf("next listing still holds %v", inside)
		}
		nonlocalSkipCheck(t, r, k, in, true, skip)
	})

	t.Run("failed assignment outside source", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		r.addresses = []netip.Prefix{outside}
		k.failAssign[outside] = assignErr
		in := nonlocalSkipList(t, r, true, assignErr)
		nonlocalSkipCheck(t, r, k, in, true, skip)
	})

	t.Run("failed matching assignment stays first across later skips", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		r.addresses = []netip.Prefix{inside}
		k.failAssign[inside] = assignErr
		in := nonlocalSkipList(t, r, true, assignErr)
		if slices.Contains(r.tun, inside) || k.addrs[inside] {
			t.Fatalf("failed assignment of %v left tun %v, held %v", inside, r.tun, k.addrs)
		}
		first := nonlocalSkipCheck(t, r, k, in, false, skip)
		in = nonlocalSkipList(t, r, true, assignErr)
		if got := nonlocalSkipCheck(t, r, k, in, false, failedAdd{own, errRouteSkipped}); got == first {
			t.Fatalf("generic skip of %v and unmet assignment for %v both reported %q", own, route, got)
		}
		generic := failedAdd{Route{Destination: prefix("4000::/3")}, errRouteSkipped}
		other := failedAdd{Route{Destination: prefix("3fff:c:3::/64"), Source: prefix("3fff:c::100/120")}, omitNonlocal}
		in = nonlocalSkipList(t, r, true, assignErr)
		if got := nonlocalSkipCheck(t, r, k, in, false, skip, other, generic); got != first {
			t.Fatalf("later skips changed pending from %q to %q", first, got)
		}
	})

	t.Run("failed listing with cached addresses then retry", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		in := nonlocalSkipList(t, r, true, nil)
		nonlocalSkipCheck(t, r, k, in, true, skip)
		listErr := errors.New("address listing failed")
		k.failAddrs = listErr
		in = nonlocalSkipList(t, r, false, listErr)
		k.failAddrs = nil
		nonlocalSkipCheck(t, r, k, in, false, skip)
		in = nonlocalSkipList(t, r, true, nil)
		nonlocalSkipCheck(t, r, k, in, true, skip)
	})

	t.Run("source lookup error remains an attempted add then retries", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		in := nonlocalSkipList(t, r, true, nil)
		lookupErr := errors.New("source lookup failed")
		k.flaky[route.Destination] = lookupErr
		done, err := r.applyRoutes([]Route{route}, nil, in, nil)
		if !done || !errors.Is(err, lookupErr) || !slices.Equal(k.failed, []failedAdd{{route, lookupErr}}) {
			t.Fatalf("add of %v returned (%t, %v), want (true, %v), failed adds %+v", route, done, err, lookupErr, k.failed)
		}
		if s := r.routePass; s.Skipped != 0 || s.Installed != 0 || r.refused.last[route] || !slices.Equal(r.unanswered, []Route{route}) {
			t.Fatalf("want only %v unanswered, got %v, refused %v, stats %+v", route, r.unanswered, r.refused.last, s)
		}
		in = nonlocalSkipList(t, r, true, nil)
		nonlocalSkipCheck(t, r, k, in, true, skip)
	})

	t.Run("nil input gives no credit", func(t *testing.T) {
		r, k, _ := keyHarness(t)
		nonlocalSkipList(t, r, true, nil)
		nonlocalSkipCheck(t, r, k, nil, false, skip)
	})
}
