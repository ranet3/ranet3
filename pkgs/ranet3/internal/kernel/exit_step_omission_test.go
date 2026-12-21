// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
)

func TestExitStepOmission(t *testing.T) {
	first := Route{Destination: prefix("198.0.0.0/7")}
	second := Route{Destination: prefix("203.0.113.0/24")}
	sample, list := listingStepCall{method: "table"}, listingStepCall{method: "Routes"}
	addFirst, addSecond := listingStepCall{"AddRoute", first}, listingStepCall{"AddRoute", second}

	for _, tc := range []struct {
		name    string
		failure error
	}{
		{"skip then success", nil},
		{"skip then error", errors.New("second add failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := listingStepHarness(t, true)
			r.table = r.table.WithMode(&ExitMode{Fallback: FallbackUplink})
			desired := []Route{second, first}
			k.failAdd[first] = fmt.Errorf("first add: %w", errRouteSkipped)
			if tc.failure != nil {
				k.failAdd[second] = tc.failure
			}

			omissionStepState := func(pass string, added, skipped int, held map[Route]bool, unanswered ...Route) {
				t.Helper()
				s := r.routePass
				if s.Desired != 2 || s.Installed != len(held) || s.Added != added || s.Removed != 0 || s.Skipped != skipped {
					t.Fatalf("%s stats = %+v, want 2 desired, %d installed, %d added, 0 removed, %d skipped", pass, s, len(held), added, skipped)
				}
				if !maps.Equal(k.routes, held) || !maps.Equal(r.installed, held) {
					t.Fatalf("%s held %v, installed %v, want both %v", pass, k.routes, r.installed, held)
				}
				if !slices.Equal(r.unanswered, unanswered) {
					t.Fatalf("%s unanswered = %v, want %v", pass, r.unanswered, unanswered)
				}
			}

			done, err := r.applyRoutes(desired, nil, nil, nil)
			k.listingStepCalls(t, sample, list, addFirst, addSecond)
			if done {
				t.Fatalf("%s marked the pass complete", tc.name)
			}
			if tc.failure == nil {
				if err != nil {
					t.Fatalf("skip then success returned %v, want nil", err)
				}
				omissionStepState(tc.name, 1, 1, map[Route]bool{second: true})
			} else {
				want := fmt.Sprintf("add route %s: %v", second, tc.failure)
				if !errors.Is(err, tc.failure) || errors.Is(err, errRouteSkipped) || err.Error() != want {
					t.Fatalf("skip then error returned %v, want only the wrapped error %q", err, want)
				}
				omissionStepState(tc.name, 0, 1, nil, second)
			}

			delete(k.failAdd, first)
			delete(k.failAdd, second)
			k.duringList = hostTable{unknown: true}
			done, err = r.applyRoutes(desired, nil, nil, nil)
			if !done || err != nil {
				t.Fatalf("retry with known selection returned (%t, %v), want (true, nil)", done, err)
			}
			both := map[Route]bool{first: true, second: true}
			if tc.failure == nil {
				k.listingStepCalls(t, sample, list, addFirst)
				omissionStepState("retry", 1, 0, both)
			} else {
				k.listingStepCalls(t, sample, list, addFirst, addSecond)
				omissionStepState("retry", 2, 0, both)
			}

			k.duringList = hostTable{}
			done, err = r.applyRoutes(desired, nil, nil, nil)
			if done || err != nil {
				t.Fatalf("clean diff with unknown selection returned (%t, %v), want (false, nil)", done, err)
			}
			k.listingStepCalls(t, sample, list)
			omissionStepState("unknown selection", 0, 0, both)

			done, err = r.applyRoutes(desired, nil, nil, nil)
			if !done || err != nil {
				t.Fatalf("clean diff after selection recovered returned (%t, %v), want (true, nil)", done, err)
			}
			k.listingStepCalls(t, sample, list)
			omissionStepState("recovered selection", 0, 0, both)
		})
	}
}
