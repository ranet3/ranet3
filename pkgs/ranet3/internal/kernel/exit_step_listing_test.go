// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

type listingStepCall struct {
	method string
	route  Route
}

type listingStepKernel struct {
	*fakeKernel
	hosts, duringList hostTable
	calls             []listingStepCall
}

func (*listingStepKernel) Changed() <-chan struct{}    { return nil }
func (*listingStepKernel) Refresh()                    {}
func (*listingStepKernel) holdOverlay([]schema.Prefix) {}

func (k *listingStepKernel) table() hostTable {
	k.calls = append(k.calls, listingStepCall{method: "table"})
	return k.hosts
}

func (k *listingStepKernel) Routes() ([]Route, error) {
	k.calls = append(k.calls, listingStepCall{method: "Routes"})
	k.hosts = k.duringList
	return k.fakeKernel.Routes()
}

func (k *listingStepKernel) AddRoute(route Route) error {
	k.calls = append(k.calls, listingStepCall{"AddRoute", route})
	return k.fakeKernel.AddRoute(route)
}

func (k *listingStepKernel) DelRoute(route Route) error {
	k.calls = append(k.calls, listingStepCall{"DelRoute", route})
	return k.fakeKernel.DelRoute(route)
}

func listingStepHarness(t *testing.T, selected bool) (*Reconciler, *listingStepKernel) {
	t.Helper()
	k := &listingStepKernel{}
	var rt Runtime
	if selected {
		rt.Selection = k
	}
	r, _, fake := harness(t, Table{}, rt)
	k.fakeKernel = fake
	r.use(k)
	return r, k
}

func (k *listingStepKernel) listingStepCalls(t *testing.T, want ...listingStepCall) {
	t.Helper()
	if !slices.Equal(k.calls, want) {
		t.Fatalf("route calls = %v, want %v", k.calls, want)
	}
	k.calls = nil
}

func listingStepInstalled(t *testing.T, r *Reconciler, k *listingStepKernel, route Route, added int) {
	t.Helper()
	if !k.has(route) || !r.installed[route] || len(r.unanswered) != 0 {
		t.Fatalf("want %v installed, held %v, installed %v, unanswered %v", route, k.routes, r.installed, r.unanswered)
	}
	if s := r.routePass; s.Installed != 1 || s.Added != added || s.Removed != 0 || s.Skipped != 0 {
		t.Fatalf("want one installed, %d added, none removed or skipped, got %+v", added, s)
	}
}

func TestExitStepListingSelection(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		r, k := listingStepHarness(t, false)
		done, err := r.applyRoutes(nil, nil, nil, nil)
		if !done || err != nil {
			t.Fatalf("empty diff without selection returned (%t, %v), want (true, nil)", done, err)
		}
		k.listingStepCalls(t, listingStepCall{method: "Routes"})
	})

	known, unknown := hostTable{}, hostTable{unknown: true}
	for _, tc := range []struct {
		name               string
		before, duringList hostTable
		want               bool
	}{
		{"known empty", known, known, true},
		{"unknown", unknown, unknown, false},
		{"becomes unknown", known, unknown, true},
		{"becomes known", unknown, known, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := listingStepHarness(t, true)
			k.hosts, k.duringList = tc.before, tc.duringList
			done, err := r.applyRoutes(nil, nil, nil, nil)
			if done != tc.want || err != nil {
				t.Fatalf("empty diff returned (%t, %v), want (%t, nil)", done, err, tc.want)
			}
			k.listingStepCalls(t, listingStepCall{method: "table"}, listingStepCall{method: "Routes"})
		})
	}
}

func TestExitStepListingFailure(t *testing.T) {
	r, k := listingStepHarness(t, true)
	route := Route{Destination: prefix("198.51.100.0/24")}
	desired := []Route{route}
	failure := errors.New("listing failed")
	k.failList = failure
	done, err := r.applyRoutes(desired, nil, nil, nil)
	if done || !errors.Is(err, failure) || err.Error() != "list routes: "+failure.Error() {
		t.Fatalf("failed listing returned (%t, %v), want false and the wrapped listing error", done, err)
	}
	sample, list := listingStepCall{method: "table"}, listingStepCall{method: "Routes"}
	k.listingStepCalls(t, sample, list)
	if r.routesListed || !slices.Equal(r.wanted, desired) {
		t.Fatalf("listed = %t, wanted = %v, want false and %v", r.routesListed, r.wanted, desired)
	}

	k.failList = nil
	done, err = r.applyRoutes(desired, nil, nil, nil)
	if !done || err != nil {
		t.Fatalf("listing retry returned (%t, %v), want (true, nil)", done, err)
	}
	k.listingStepCalls(t, sample, list, listingStepCall{"AddRoute", route})
	listingStepInstalled(t, r, k, route, 1)
}

func TestExitStepListingAddError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hosts hostTable
		want  bool
	}{
		{"known", hostTable{}, true},
		{"unknown", hostTable{unknown: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, k := listingStepHarness(t, true)
			k.hosts, k.duringList = tc.hosts, tc.hosts
			route := Route{Destination: prefix("198.51.100.0/24")}
			desired := []Route{route}
			calls := []listingStepCall{{method: "table"}, {method: "Routes"}, {"AddRoute", route}}
			failure := errors.New("add failed")
			k.failAdd[route] = failure
			done, err := r.applyRoutes(desired, nil, nil, nil)
			if done != tc.want || !errors.Is(err, failure) {
				t.Fatalf("failed add returned (%t, %v), want (%t, %v)", done, err, tc.want, failure)
			}
			k.listingStepCalls(t, calls...)
			if k.has(route) || r.installed[route] || !slices.Equal(r.unanswered, desired) || r.routePass.Skipped != 0 {
				t.Fatalf("failed add left held %v, installed %v, unanswered %v, skipped %d", k.routes, r.installed, r.unanswered, r.routePass.Skipped)
			}

			delete(k.failAdd, route)
			done, err = r.applyRoutes(desired, nil, nil, nil)
			if done != tc.want || err != nil {
				t.Fatalf("add retry returned (%t, %v), want (%t, nil)", done, err, tc.want)
			}
			k.listingStepCalls(t, calls...)
			listingStepInstalled(t, r, k, route, 1)
		})
	}
}

func TestExitStepListingForeign(t *testing.T) {
	r, k := listingStepHarness(t, false)
	route := Route{Destination: prefix("203.0.113.0/24")}
	desired := []Route{route}
	list, add := listingStepCall{method: "Routes"}, listingStepCall{"AddRoute", route}
	k.foreign[route] = true
	for pass, skip := range []error{errRouteSkipped, fmt.Errorf("foreign route: %w", errRouteSkipped)} {
		k.failAdd[route] = skip
		done, err := r.applyRoutes(desired, nil, nil, nil)
		if !done || err != nil {
			t.Fatalf("foreign route pass %d returned (%t, %v), want (true, nil)", pass, done, err)
		}
		k.listingStepCalls(t, list, add)
		if s := r.routePass; s.Skipped != 1 || s.Added != 0 || s.Removed != 0 || s.Installed != 0 {
			t.Fatalf("foreign route pass %d wanted one skip and no changes, got %+v", pass, s)
		}
		if k.has(route) || !k.foreign[route] || len(r.installed) != 0 || len(r.unanswered) != 0 {
			t.Fatalf("foreign route pass %d left held %v, foreign %v, installed %v, unanswered %v", pass, k.routes, k.foreign, r.installed, r.unanswered)
		}
	}

	delete(k.foreign, route)
	delete(k.failAdd, route)
	done, err := r.applyRoutes(desired, nil, nil, nil)
	if !done || err != nil {
		t.Fatalf("retry returned (%t, %v), want (true, nil)", done, err)
	}
	k.listingStepCalls(t, list, add)
	listingStepInstalled(t, r, k, route, 1)

	done, err = r.applyRoutes(desired, nil, nil, nil)
	if !done || err != nil {
		t.Fatalf("empty diff returned (%t, %v), want (true, nil)", done, err)
	}
	k.listingStepCalls(t, list)
	listingStepInstalled(t, r, k, route, 0)
}
