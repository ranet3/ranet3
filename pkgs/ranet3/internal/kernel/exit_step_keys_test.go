// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func keysStepHarness(t *testing.T, held ...Route) (*Reconciler, *rejectingKernel) {
	t.Helper()
	r, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	r.switchAsked = true
	r.tun = coverAddresses
	for _, route := range held {
		k.routes[route] = true
	}
	return r, k
}

func keysStepState(t *testing.T, r *Reconciler, k *rejectingKernel, adds, dels int, routes ...Route) {
	t.Helper()
	if a, d := k.counts(); a != adds || d != dels {
		t.Fatalf("got %d adds and %d deletes, want %d and %d, ops %v", a, d, adds, dels, k.ops)
	}
	want := make(map[Route]bool, len(routes))
	for _, route := range routes {
		want[route] = true
	}
	if !maps.Equal(k.routes, want) || !maps.Equal(r.installed, want) {
		t.Fatalf("kernel holds %v, installed %v, want %v", k.routes, r.installed, routes)
	}
}

func TestExitStepKeys(t *testing.T) {
	key := zeroFreeCover[true][0]
	parts := halves(key)
	left, right := Route{Destination: parts[0]}, Route{Destination: parts[1]}
	families := []Family{FamilyIPv4}
	rejectErr := errors.New("reject write failed")
	childErr := errors.New("second half failed")
	add := "add " + right.Destination.String()

	checkOpen := func(t *testing.T, k *rejectingKernel, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), rejectErr.Error()) {
			t.Fatalf("missing reject error for %s, got %v", key, err)
		}
		if k.rejects[key] || !slices.Contains(k.ops, "reject "+key.String()) {
			t.Fatalf("want an attempted reject with %s still open, ops %v", key, k.ops)
		}
	}

	t.Run("ordinary delete", func(t *testing.T) {
		r, k := keysStepHarness(t, left)
		k.failReject = map[netip.Prefix]error{key: rejectErr}
		done, err := r.applyRoutes(nil, families, nil, nil)
		checkOpen(t, k, err)
		if done {
			t.Fatal("protected delete counted as complete")
		}
		keysStepState(t, r, k, 0, 0, left)

		k.failReject = nil
		done, err = r.applyRoutes(nil, families, nil, nil)
		if !done || err != nil || !k.rejects[key] {
			t.Fatalf("delete after staging returned (%t, %v), ops %v", done, err, k.ops)
		}
		keysStepState(t, r, k, 0, 1)
	})

	t.Run("cover cleanup", func(t *testing.T) {
		// This zero route covers just the first IPv4 member, so no add follows the failed half.
		desired := []Route{{Destination: netip.PrefixFrom(netip.IPv4Unspecified(), key.Bits()-1)}}
		first, second := left, right
		first.Cover, second.Cover = true, true
		r, k := keysStepHarness(t, first)
		k.failReject = map[netip.Prefix]error{key: rejectErr}
		k.failAdd[second] = childErr
		done, err := r.applyRoutes(desired, families, nil, nil)
		checkOpen(t, k, err)
		if done || !errors.Is(err, childErr) || !slices.Contains(k.ops, add) {
			t.Fatalf("protected cover cleanup returned (%t, %v), ops %v", done, err, k.ops)
		}
		keysStepState(t, r, k, 0, 0, first)

		delete(k.failAdd, second)
		k.ops = nil
		done, err = r.applyRoutes(desired, families, nil, nil)
		checkOpen(t, k, err)
		if !done || errors.Is(err, childErr) {
			t.Fatalf("intact cover over the same open reject returned (%t, %v), ops %v", done, err, k.ops)
		}
		keysStepState(t, r, k, 1, 0, first, second)

		k.failReject = nil
		done, err = r.applyRoutes(desired, families, nil, nil)
		if !done || err != nil || !k.rejects[key] {
			t.Fatalf("intact cover after staging returned (%t, %v), ops %v", done, err, k.ops)
		}
		keysStepState(t, r, k, 1, 0, first, second)
	})

	parent := Route{Destination: key}
	for _, tc := range []struct {
		name     string
		held     []Route
		complete bool
		deletes  int
	}{
		{"failed child alone", []Route{left}, true, 0},
		{"failed child with late key", []Route{left, parent}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := keysStepHarness(t, tc.held...)
			k.failAdd[right] = childErr
			done, err := r.applyRoutes([]Route{parent}, families, nil, nil)
			if done != tc.complete || !errors.Is(err, childErr) || !slices.Contains(k.ops, add) {
				t.Fatalf("failed child returned (%t, %v), want completion %t and the add error, ops %v", done, err, tc.complete, k.ops)
			}
			keysStepState(t, r, k, 0, 0, tc.held...)

			delete(k.failAdd, right)
			done, err = r.applyRoutes([]Route{parent}, families, nil, nil)
			if !done || err != nil {
				t.Fatalf("child retry returned (%t, %v), ops %v", done, err, k.ops)
			}
			keysStepState(t, r, k, 1, tc.deletes, left, right)
		})
	}
}
