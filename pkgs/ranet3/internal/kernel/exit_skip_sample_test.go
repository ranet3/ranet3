// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"
)

type sampleSkipKernel struct {
	*coveringKernel
	calls    []listingStepCall
	next     []netip.Prefix
	assigned []netip.Prefix
	sampled  bool
}

func (k *sampleSkipKernel) Routes() ([]Route, error) {
	k.calls = append(k.calls, listingStepCall{method: "Routes"})
	k.assigned, k.sampled = nil, false
	return k.coveringKernel.Routes()
}

func (k *sampleSkipKernel) Addrs() ([]netip.Prefix, error) {
	k.calls = append(k.calls, listingStepCall{method: "Addrs"})
	return slices.Clone(k.next), nil
}

func (k *sampleSkipKernel) AddRoute(route Route) error {
	k.calls = append(k.calls, listingStepCall{"AddRoute", route})
	if slices.Contains(k.bare, familyOf(route.Destination.Addr())) {
		return omitBare
	}
	if !route.Source.IsValid() {
		return k.fakeKernel.AddRoute(route)
	}
	addresses, err := k.Addrs()
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if route.Source.Contains(address.Addr()) {
			k.t.Fatalf("cannot omit %v as nonlocal with %v on the tun", route, address)
		}
	}
	k.assigned, k.sampled = addresses, true
	return omitNonlocal
}

type sampleSkipReader struct{ *sampleSkipKernel }

func (k *sampleSkipReader) sampledAddrs() ([]netip.Prefix, bool) {
	k.calls = append(k.calls, listingStepCall{method: "sampledAddrs"})
	return k.assigned, k.sampled
}

func sampleSkipHarness(t *testing.T, held netip.Prefix, reader bool) (*Reconciler, *sampleSkipKernel) {
	t.Helper()
	r, _, covering := coveredHarness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{}, held)
	k := &sampleSkipKernel{coveringKernel: covering}
	if reader {
		r.use(&sampleSkipReader{k})
	} else {
		r.use(k)
	}
	r.rules, r.look = nil, nil
	r.tun = []netip.Prefix{held}
	r.bare = bareFamilies(r.tun)
	return r, k
}

func (k *sampleSkipKernel) sampleSkipPass(r *Reconciler, wantPending string, desired []Route, calls ...listingStepCall) {
	t := k.t
	t.Helper()
	input := &routeInput{bare: r.bare, listed: true}
	done, err := r.applyRoutes(desired, nil, input, nil)
	if !slices.Equal(k.calls, calls) {
		t.Fatalf("route calls = %v, want %v", k.calls, calls)
	}
	k.calls = nil
	wantDone := wantPending == ""
	if err != nil || done != wantDone || input.pending != wantPending {
		t.Fatalf("applyRoutes(%v) = (%t, %v), pending %q, want (%t, nil), pending %q", desired, done, err, input.pending, wantDone, wantPending)
	}
	s := r.routePass
	if s.Desired != len(desired) || s.Skipped != len(desired) || s.Added != 0 || s.Removed != 0 || s.Installed != 0 {
		t.Fatalf("want every offer in %v skipped, got %+v", desired, s)
	}
	if adds, dels := k.counts(); adds != 0 || dels != 0 {
		t.Fatalf("skipped offers %v wrote %d adds and %d deletes", desired, adds, dels)
	}
	if len(k.routes) != 0 || len(r.installed) != 0 || len(r.unanswered) != 0 {
		t.Fatalf("after skipping %v, held %v, installed %v, unanswered %v", desired, k.routes, r.installed, r.unanswered)
	}
}

func TestExitSkipSample(t *testing.T) {
	v6 := prefix("2001:db8:1::1/64")
	v4 := prefix("203.0.113.7/24")
	bare := Route{Destination: prefix("192.0.2.128/25")}
	other := Route{Destination: prefix("198.51.100.0/24")}
	plain := Route{Destination: prefix("2001:db8:2::/64")}
	own := Route{Destination: prefix("2000::/3")}
	nonlocal := Route{Destination: prefix("2001:db8:3::/64"), Source: prefix("2001:db8:4::/64")}

	dump := listingStepCall{method: "Routes"}
	read := listingStepCall{method: "Addrs"}
	query := listingStepCall{method: "sampledAddrs"}
	addBare := listingStepCall{"AddRoute", bare}
	addPlain := listingStepCall{"AddRoute", plain}
	addOwn := listingStepCall{"AddRoute", own}
	addSource := listingStepCall{"AddRoute", nonlocal}

	for _, tc := range []struct {
		name    string
		sample  []netip.Prefix
		pending string
	}{
		{"IPv4 appears", []netip.Prefix{v6, v4}, "a later tun listing contradicts a bare family"},
		{"only IPv6 changes", []netip.Prefix{v6, prefix("2001:db8:1::2/64")}, ""},
		{"unchanged", []netip.Prefix{v6}, ""},
	} {
		t.Run("bare before lookup/"+tc.name, func(t *testing.T) {
			r, k := sampleSkipHarness(t, v6, true)
			k.next = tc.sample
			k.sampleSkipPass(r, tc.pending, []Route{nonlocal, bare}, dump, addBare, addSource, read, query)
		})
		t.Run("lookup before bare/"+tc.name, func(t *testing.T) {
			r, k := sampleSkipHarness(t, v6, true)
			// A refusal in the previous pass puts the IPv6 offer ahead of IPv4.
			k.next = []netip.Prefix{v6}
			k.sampleSkipPass(r, "", []Route{nonlocal}, dump, addSource, read)
			k.next = tc.sample
			k.sampleSkipPass(r, tc.pending, []Route{bare, nonlocal}, dump, addSource, read, addBare, query)
		})
	}

	t.Run("previous IPv4 sample without bare credit", func(t *testing.T) {
		r, k := sampleSkipHarness(t, v6, true)
		k.next = []netip.Prefix{v6, v4}
		k.sampleSkipPass(r, "", []Route{nonlocal}, dump, addSource, read)
		k.sampleSkipPass(r, "", []Route{bare}, dump, addBare, query)
	})
	t.Run("two bare IPv4 offers without a lookup", func(t *testing.T) {
		r, k := sampleSkipHarness(t, v6, true)
		k.sampleSkipPass(r, "", []Route{bare, other}, dump, addBare, listingStepCall{"AddRoute", other}, query)
	})
	t.Run("bare IPv6 without a lookup", func(t *testing.T) {
		r, k := sampleSkipHarness(t, v4, true)
		k.sampleSkipPass(r, "", []Route{plain}, dump, addPlain, query)
	})
	t.Run("bare IPv4 without sampledAddrs", func(t *testing.T) {
		r, k := sampleSkipHarness(t, v6, false)
		k.sampleSkipPass(r, "bare family evidence is unavailable", []Route{bare}, dump, addBare)
	})

	const unavailable = "another route holds the key 2000::/3"
	t.Run("earlier refusal prevents bare credit", func(t *testing.T) {
		r, k := sampleSkipHarness(t, v6, true)
		k.failAdd[own] = errRouteSkipped
		k.sampleSkipPass(r, unavailable, []Route{own}, dump, addOwn)
		k.next = []netip.Prefix{v6, v4}
		k.sampleSkipPass(r, unavailable, []Route{bare, nonlocal, own}, dump, addOwn, addBare, addSource, read)
	})
	t.Run("earlier refusal survives conflicting sample", func(t *testing.T) {
		r, k := sampleSkipHarness(t, v6, true)
		k.failAdd[own] = errRouteSkipped
		k.next = []netip.Prefix{v6, v4}
		k.sampleSkipPass(r, unavailable, []Route{bare, nonlocal, own}, dump, addBare, addOwn, addSource, read, query)
	})
}
