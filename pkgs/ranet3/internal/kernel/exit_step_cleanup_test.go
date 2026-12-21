// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestExitStepCleanup(t *testing.T) {
	r, k, _ := keyHarness(t)
	zero := Route{Destination: prefix("::/8"), Metric: defaultIPv6Metric}
	wellKnown := Route{Destination: prefix("64:ff9b::/96"), Metric: zero.Metric, Cover: true}
	local := Route{Destination: prefix("64:ff9b:1::/48"), Metric: zero.Metric, Cover: true}
	ordinary := Route{Destination: wellKnown.Destination, Metric: zero.Metric}
	coverStep(t, r, k, []Route{zero, ordinary}, coverStepWant{
		complete: true, added: 2, desired: 2, held: []Route{ordinary, local},
	})

	target := []Route{zero}
	addErr := errors.New("member add failed")
	delErr := errors.New("sibling cleanup failed")
	k.taken[wellKnown.Destination] = addErr
	k.stuck[local.Destination] = delErr
	adds, dels := k.counts()
	complete, err := r.applyRoutes(target, []Family{FamilyIPv6}, nil, nil)
	if !slices.Equal(k.failed, []failedAdd{{wellKnown, addErr}}) {
		t.Fatalf("failed adds were %v, want only the well-known member", k.failed)
	}
	if len(k.kept) != 1 || !k.kept[local.Destination] {
		t.Fatalf("failed cleanup attempts were %v, want only %v", k.kept, local.Destination)
	}
	if !complete {
		t.Error("route step reported incomplete after attempting the add and sibling cleanup")
	}
	if !errors.Is(err, addErr) {
		t.Errorf("route error %v lost the member add failure", err)
	}
	if !errors.Is(err, delErr) {
		t.Errorf("route error %v lost the sibling cleanup failure", err)
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != 2 {
		t.Fatalf("got %v, want exactly two joined route errors", err)
	}
	failures := joined.Unwrap()
	if errors.Unwrap(failures[0]) != addErr || errors.Unwrap(failures[1]) != delErr {
		t.Fatalf("joined errors were %v, want the member add before sibling cleanup", failures)
	}
	if want := fmt.Sprintf("add route %s: %v\ndelete route %s: %v", wellKnown, addErr, local, delErr); err.Error() != want {
		t.Errorf("route error was %q, want %q", err.Error(), want)
	}

	if a, d := k.counts(); a != adds || d != dels+1 {
		t.Errorf("added %d and removed %d, want only the ordinary route removed", a-adds, d-dels)
	}
	if held := k.snapshot(); !slices.Equal(held, []Route{local}) {
		t.Errorf("kernel holds %v after failed cleanup, want only %v", held, local)
	}
	if len(r.installed) != 1 || !r.installed[local] {
		t.Errorf("installed routes after failed cleanup were %v, want only %v", r.installed, local)
	}
	if !slices.Equal(r.unanswered, []Route{wellKnown}) {
		t.Errorf("unanswered writes were %v, want only %v", r.unanswered, wellKnown)
	}
	s := r.routePass
	if s.Desired != 2 || s.Installed != 1 || s.Skipped != 0 || s.Added != 0 || s.Removed != 1 {
		t.Errorf("failed cleanup counted %d desired, %d installed, %d skipped, %d added and %d removed, want 2, 1, 0, 0 and 1",
			s.Desired, s.Installed, s.Skipped, s.Added, s.Removed)
	}
	if len(s.Members) != 1 || s.Members[0] != local.Destination {
		t.Errorf("reported members were %v, want only %v", s.Members, local.Destination)
	}

	delete(k.taken, wellKnown.Destination)
	delete(k.stuck, local.Destination)
	coverStep(t, r, k, target, coverStepWant{
		complete: true, added: 1, desired: 2, held: []Route{wellKnown, local},
	})
	if len(r.unanswered) != 0 {
		t.Errorf("clean retry still reports unanswered writes %v", r.unanswered)
	}
}
