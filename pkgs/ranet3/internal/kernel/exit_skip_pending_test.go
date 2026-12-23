// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type pendingSkipOpen struct {
	*rejectingKernel
	key netip.Prefix
}

func (k *pendingSkipOpen) stageFallback() error {
	if err := k.rejectingKernel.stageFallback(); err != nil {
		return err
	}
	k.smu.Lock()
	defer k.smu.Unlock()
	if !k.rejects[k.key] || k.rows.fault([]netip.Prefix{k.key}) != "" {
		return errors.New("switch key has no staged reject")
	}
	delete(k.rejects, k.key)
	delete(k.rows, k.key)
	return nil
}

type pendingSkipBare struct{ *rejectingKernel }

func (*pendingSkipBare) sampledAddrs() ([]netip.Prefix, bool) { return nil, false }

func pendingSkipPass(t *testing.T, r *Reconciler, desired []Route, families []Family, complete bool, wantErr error) string {
	t.Helper()
	in := routeInput{listed: true, bare: r.bare}
	done, err := r.applyRoutes(desired, families, &in, nil)
	if done != complete || !errors.Is(err, wantErr) {
		t.Fatalf("applyRoutes returned (%t, %v), want (%t, %v), pending %q", done, err, complete, wantErr, in.pending)
	}
	if done && in.pending != "" {
		t.Fatalf("completed pass left %q pending", in.pending)
	}
	if !done && err == nil && in.pending == "" {
		t.Fatal("incomplete pass returned no error or pending reason")
	}
	return in.pending
}

func TestExitSkipPending(t *testing.T) {
	child := Route{Destination: prefix("192.0.2.128/25")}
	key := zeroFreeCover[true][len(zeroFreeCover[true])-1]

	t.Run("UnknownSelectionOnCleanDiff", func(t *testing.T) {
		r, k := listingStepHarness(t, true)
		k.routes[child] = true
		k.hosts.unknown = true
		for _, complete := range []bool{false, true} {
			const want = "host route selection is unknown"
			got := pendingSkipPass(t, r, []Route{child}, nil, complete, nil)
			if !complete && got != want {
				t.Fatalf("got pending reason %q, want %q", got, want)
			}
			k.listingStepCalls(t, listingStepCall{method: "table"}, listingStepCall{method: "Routes"})
			listingStepInstalled(t, r, k, child, 0)
		}
	})

	t.Run("OpenRejectProtectsWithdrawal", func(t *testing.T) {
		r, k := keysStepHarness(t, child)
		families := []Family{FamilyIPv4, FamilyIPv6}
		r.sw = &pendingSkipOpen{k, key}
		const want = "route deletion would expose an unguarded switch key"
		if got := pendingSkipPass(t, r, nil, families, false, nil); got != want {
			t.Fatalf("got pending reason %q, want %q", got, want)
		}
		open := unguarded(k.unrejected(), []Route{child})
		if k.rejects[key] || !slices.Contains(k.ops, "reject "+key.String()) || !slices.Contains(open, key) {
			t.Fatalf("want %s open over %s after staging, ops %v", key, child, k.ops)
		}
		keysStepState(t, r, k, 0, 0, child)

		r.sw = k
		pendingSkipPass(t, r, nil, families, true, nil)
		if !k.rejects[key] || slices.Contains(k.unrejected(), key) {
			t.Fatalf("withdrew %s without reject at %s, ops %v", child, key, k.ops)
		}
		keysStepState(t, r, k, 0, 1)
	})

	late := []Route{{Destination: key}}
	fault := errors.New("child add failed")
	for _, tc := range []struct {
		name            string
		held            []Route
		addErr, wantErr error
		skipped         int
	}{
		{"SettledBareSkip", nil, omitBare, nil, 1},
		{"SettledBareSkipRetainsLateRoute", late, omitBare, nil, 1},
		{"CompletedAddError", nil, fault, fault, 0},
		{"AddErrorRetainsLateRoute", late, fault, fault, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tun := coverAddresses
			families := []Family{FamilyIPv4, FamilyIPv6}
			var unanswered []Route
			if tc.addErr == omitBare {
				tun = tun[1:]
				families = families[1:]
			} else {
				unanswered = []Route{child}
			}
			r, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, tun...)
			r.use(&pendingSkipBare{k})
			r.rules = nil
			r.switchAsked = true
			r.tun, r.bare = tun, bareFamilies(tun)
			for _, route := range tc.held {
				k.routes[route] = true
			}
			k.failAdd[child] = tc.addErr
			const want = "route retained until its replacements cover the switch key"
			got := pendingSkipPass(t, r, []Route{child}, families, len(tc.held) == 0, tc.wantErr)
			if len(tc.held) != 0 && got != want {
				t.Fatalf("got pending reason %q, want %q", got, want)
			}
			if !slices.Contains(k.ops, "add "+child.Destination.String()) || !slices.Equal(r.unanswered, unanswered) {
				t.Fatalf("want add of %s returning %v, ops %v, unanswered %v", child, tc.addErr, k.ops, r.unanswered)
			}
			if slices.Contains(unguarded(k.unrejected(), tc.held), key) {
				t.Fatalf("open reject at %s would protect the withdrawal before the add", key)
			}
			keysStepState(t, r, k, 0, 0, tc.held...)
			if s := r.routePass; s.Desired != 1 || s.Installed != len(tc.held) || s.Skipped != tc.skipped {
				t.Fatalf("unexpected accounting for %s returning %v, got %+v", child, tc.addErr, s)
			}
		})
	}

	t.Run("UnprovedSkipBeforeSettledOmission", func(t *testing.T) {
		first := failedAdd{Route{
			Destination: prefix("2000::/3"), Source: prefix("3fff:c::/64"), Metric: defaultIPv6Metric,
		}, omitConflict}
		last := failedAdd{Route{
			Destination: prefix("2001:db8:2::/64"), Source: prefix("3fff:c:1::/64"), Metric: defaultIPv6Metric,
		}, omitNonlocal}
		pendingSkipOffers := func(complete bool, offers ...failedAdd) string {
			t.Helper()
			r, k, _ := keyHarness(t)
			r.tun = coverAddresses
			var desired []Route
			for _, offer := range offers {
				k.flaky[offer.route.Destination] = offer.err
				desired = append(desired, offer.route)
			}
			reason := pendingSkipPass(t, r, desired, []Family{FamilyIPv4, FamilyIPv6}, complete, nil)
			if !slices.Equal(k.failed, offers) {
				t.Fatalf("failed adds were %#v, want %#v", k.failed, offers)
			}
			if s := r.routePass; s.Desired != len(offers) || s.Skipped != len(offers) || s.Installed != 0 || len(r.unanswered) != 0 {
				t.Fatalf("unexpected results for %v, got %+v, unanswered %v", offers, s, r.unanswered)
			}
			return reason
		}
		pendingSkipOffers(true, last)
		const want = "another route holds the key 2000::/3"
		if got := pendingSkipOffers(false, first); got != want {
			t.Fatalf("got pending reason %q, want %q", got, want)
		}
		generic := failedAdd{Route{Destination: prefix("4000::/3"), Metric: defaultIPv6Metric}, errRouteSkipped}
		for _, next := range []failedAdd{last, generic} {
			if got := pendingSkipOffers(false, first, next); got != want {
				t.Fatalf("after skipping %#v got %q, want first reason %q for %s", next, got, want, first.route)
			}
		}
	})
}
