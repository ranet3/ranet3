// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

type retainedEvidenceKernel struct{ *pendingSkipBare }

func (k *retainedEvidenceKernel) DelRoute(route Route) error {
	k.note("del " + route.Destination.String())
	return k.rejectingKernel.DelRoute(route)
}

func TestExitEvidenceRetained(t *testing.T) {
	keys := zeroFreeCover[true]
	addErr := errors.New("second half failed")
	delErr := errors.New("parent withdrawal failed")
	for _, tc := range []struct {
		name           string
		addErr, delErr error
	}{
		{"Bare", omitBare, nil},
		{"BareDeleteRetry", omitBare, delErr},
		{"SplitDeleteRetry", addErr, delErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, base := keysStepHarness(t)
			k := &retainedEvidenceKernel{&pendingSkipBare{base}}
			r.use(k)
			r.rules = nil
			families := []Family{FamilyIPv4, FamilyIPv6}
			var parent, child, desired Route
			var sibling, unanswered []Route
			var firstErr error
			skipped := 0
			if tc.addErr == omitBare {
				delete(k.addrs, coverAddresses[0])
				r.tun = coverAddresses[1:]
				r.bare = bareFamilies(r.tun)
				families = families[1:]
				parent.Destination = keys[len(keys)-1]
				child.Destination = prefix("192.0.2.128/25")
				desired, skipped = child, 1
			} else {
				parent.Destination = keys[0]
				parts := halves(parent.Destination)
				sibling = []Route{{Destination: parts[0]}}
				child.Destination = parts[1]
				desired, firstErr = parent, tc.addErr
				unanswered = []Route{child}
			}
			initial := append(sibling, parent)
			replacements := append(sibling, child)
			for _, route := range initial {
				k.routes[route] = true
			}

			add := "add " + child.Destination.String()
			del := "del " + parent.Destination.String()
			pass := func(wantErr error, reason string, want ...string) {
				t.Helper()
				got := pendingSkipPass(t, r, []Route{desired}, families, reason == "", wantErr)
				if got != reason {
					t.Fatalf("pending after %v = %q, want %q", want, got, reason)
				}
				ops := slices.DeleteFunc(k.ops, func(op string) bool { return strings.HasPrefix(op, "reject ") })
				if !slices.Equal(ops, want) {
					t.Fatalf("calls excluding reject writes = %v, want %v", ops, want)
				}
				k.ops = nil
				s := r.routePass
				if s.Desired != len(replacements) || s.Installed != len(k.routes) || s.Skipped != skipped {
					t.Fatalf("after %v got %d desired, %d installed, %d skipped, want %d, %d, %d",
						want, s.Desired, s.Installed, s.Skipped, len(replacements), len(k.routes), skipped)
				}
				if !slices.Equal(r.unanswered, unanswered) {
					t.Fatalf("after %v unanswered = %v, want %v", want, r.unanswered, unanswered)
				}
			}

			k.failAdd[child] = tc.addErr
			pass(firstErr, "route retained until its replacements cover the switch key", "stage", add)
			keysStepState(t, r, base, 0, 0, initial...)
			if open := k.unrejected(); len(open) != 1 || open[0] != parent.Destination {
				t.Fatalf("keys without rejects = %v, want only %s", open, parent.Destination)
			}

			delete(k.failAdd, child)
			if tc.addErr == omitBare {
				k.addrs[coverAddresses[0]] = true
				r.tun, r.bare = coverAddresses, bareFamilies(coverAddresses)
				families = []Family{FamilyIPv4, FamilyIPv6}
			}
			skipped, unanswered = 0, nil
			k.failDel[parent] = tc.delErr
			pass(tc.delErr, "", "stage", add, del)
			if tc.delErr != nil {
				keysStepState(t, r, base, 1, 0, append(replacements, parent)...)
				delete(k.failDel, parent)
				pass(nil, "", "stage", del)
			}
			keysStepState(t, r, base, 1, 1, replacements...)
		})
	}
}
