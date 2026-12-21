// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"testing"
)

func TestExitEvidenceResetReason(t *testing.T) {
	selection := &listingStepKernel{}
	r, _, k := coveredHarness(t, Table{}, Runtime{Selection: selection}, coverAddresses...)
	selection.fakeKernel = k.fakeKernel
	r.tun = coverAddresses

	route := Route{Destination: prefix("192.0.2.128/25")}
	desired := []Route{route}
	failure := errors.New("route add failed")
	const unknown = "host route selection is unknown"

	var in routeInput
	for _, step := range []struct {
		name            string
		listed, unknown bool
		desired         []Route
		addErr          error
		pending         string
	}{
		{"missing listing and unknown selection", false, true, nil, nil, "tun addresses were not listed"},
		{"listing recovered", true, true, nil, nil, unknown},
		{"clean diff", true, false, nil, nil, ""},
		{"failed add with unknown selection", true, true, desired, failure, unknown},
		{"failed add alone", true, false, desired, failure, ""},
		{"successful retry", true, false, desired, nil, ""},
	} {
		in.listed = step.listed
		selection.hosts.unknown = step.unknown
		k.failAdd[route] = step.addErr
		done, err := r.applyRoutes(step.desired, nil, &in, nil)
		if k.hosts.unknown != step.unknown {
			t.Fatalf("%s passed unknown = %t to cover, want %t", step.name, k.hosts.unknown, step.unknown)
		}
		wantDone := step.pending == ""
		if done != wantDone || !errors.Is(err, step.addErr) || in.pending != step.pending {
			t.Fatalf("%s returned (%t, %v) with pending %q, want (%t, %v) with pending %q",
				step.name, done, err, in.pending, wantDone, step.addErr, step.pending)
		}
		if step.addErr != nil && (!slices.Equal(r.unanswered, desired) || k.has(route) || r.installed[route] || r.routePass.Skipped != 0) {
			t.Fatalf("%s left unanswered %v, held %v, installed %v, skipped %d",
				step.name, r.unanswered, k.routes, r.installed, r.routePass.Skipped)
		}
	}
	listingStepInstalled(t, r, selection, route, 1)
}
