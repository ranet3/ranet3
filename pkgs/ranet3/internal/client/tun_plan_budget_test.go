// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func devicePlanBudgetConfig(mtu int) *config.Config {
	automatic := "auto"
	cfg := prepareExitMatrixConfig(&exitchoice.File{Default: &automatic})
	cfg.Link.MTU = uint16(mtu)
	cfg.Cap.Segment = &srv6.Segments{
		Local: []srv6.Segment{{SID: schema.Addr{Addr: prepareExitMatrixAddr(6)}, Behavior: srv6.BehaviorEnd}},
	}
	return cfg
}

func devicePlanBudgetDefault(t *testing.T, name string, steering *srv6.SteerTable, source netip.Addr, path []netip.Addr) {
	t.Helper()
	p := steering.Default()
	if path == nil {
		if p != nil || !steering.RefusesDefault() {
			t.Errorf("%s default = %v, want refusal", name, p)
		}
		return
	}
	if p == nil || steering.RefusesDefault() {
		t.Errorf("%s missing default via %v", name, path)
	} else if p.Source != source || !slices.Equal(p.Path, path) {
		t.Errorf("%s default = %v via %v, want %v via %v", name, p.Source, p.Path, source, path)
	}
}

func TestDevicePlanBudgetReplacement(t *testing.T) {
	source := prepareExitMatrixAddr(1)
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	link := srv6.MinimumIPv6MTU + srv6.Overhead(3)
	one := link - srv6.Overhead(1)
	two := link - srv6.Overhead(2)
	three := link - srv6.Overhead(3)

	for _, tc := range []struct {
		name                   string
		installed, replacement []netip.Addr
		mtu, from, to, final   int
		losePath               bool
		checks                 int
	}{
		{
			name:        "longer replacement lowers the prior limit",
			installed:   []netip.Addr{a},
			replacement: []netip.Addr{c, b, a},
			mtu:         link, from: two, to: three, final: three, checks: 1,
		},
		{
			name:        "shorter replacement keeps the prior limit until publication",
			installed:   []netip.Addr{c, b},
			replacement: []netip.Addr{a},
			mtu:         link, from: three, to: three, final: one, checks: 1,
		},
		{
			name:        "replacement already fits the prior limit exactly",
			installed:   []netip.Addr{a},
			replacement: []netip.Addr{b, a},
			mtu:         link, from: two, to: two, final: two, checks: 0,
		},
		{
			name:        "prior refusal holds until publication",
			installed:   nil,
			replacement: []netip.Addr{b, a},
			mtu:         link, from: three, to: three, final: two, checks: 1,
		},
		{
			name:        "smaller link lowers for the installed path before raising",
			installed:   []netip.Addr{b, a},
			replacement: []netip.Addr{c},
			mtu:         link - 1, from: two, to: two - 1, final: one - 1, checks: 1,
		},
		{
			name:        "installed path exceeds the smaller link by one byte",
			installed:   []netip.Addr{c, b, a},
			replacement: []netip.Addr{a},
			mtu:         link - 1, from: three, to: three, final: one - 1, losePath: true, checks: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := devicePlanBudgetConfig(link), devicePlanBudgetConfig(tc.mtu)
			saved := &exitchoice.Choice{Kind: "list", SIDs: tc.replacement}
			selected, err := prepareExit(next, saved, nil, 1)
			if err != nil {
				t.Fatal(err)
			}
			var current *srv6.SteerTable
			if tc.installed == nil {
				current = current.WithRefusal()
			} else {
				current, err = current.WithDefault(source, tc.installed)
				if err != nil {
					t.Fatal(err)
				}
			}

			run := func(checkErr error) (tunPlan, error) {
				t.Helper()
				calls := 0
				got, err := planTUN(old, next, selected, current, tc.from, true, func() error {
					calls++
					return checkErr
				})
				if calls != tc.checks {
					t.Errorf("MTU checks = %d, want %d", calls, tc.checks)
				}
				if !reflect.DeepEqual(old, devicePlanBudgetConfig(link)) {
					t.Error("old configuration changed")
				}
				if !reflect.DeepEqual(next, devicePlanBudgetConfig(tc.mtu)) {
					t.Error("next configuration changed")
				}
				devicePlanBudgetDefault(t, "installed", current, source, tc.installed)
				devicePlanBudgetDefault(t, "selected", selected.steering, prepareExitMatrixAddr(9), tc.replacement)
				return got, err
			}

			got, err := run(nil)
			if err != nil {
				t.Fatal(err)
			}
			if got.from != tc.from || got.to != tc.to || got.final != tc.final {
				t.Errorf("MTUs = %d, %d, %d, want %d, %d, %d", got.from, got.to, got.final, tc.from, tc.to, tc.final)
			}
			path := tc.installed
			var segments *srv6.LocalTable
			if tc.losePath {
				path = nil
				segments = selected.local
			}
			devicePlanBudgetDefault(t, "waiting", got.steering, source, path)
			if got.tables != tc.losePath || got.segments != segments {
				t.Errorf("tables = %t, segments = %p, want %t, %p", got.tables, got.segments, tc.losePath, segments)
			}

			if tc.checks == 0 {
				return
			}
			denied := errors.New("cannot change mtu")
			got, err = run(denied)
			if got != (tunPlan{}) {
				t.Errorf("failed MTU check returned %+v", got)
			}
			first := tc.to
			if first == tc.from {
				first = tc.final
			}
			if !errors.Is(err, denied) {
				t.Fatalf("MTU error = %v, want wrapped %v", err, denied)
			}
			if !strings.Contains(err.Error(), strconv.Itoa(tc.from)) || !strings.Contains(err.Error(), strconv.Itoa(first)) {
				t.Errorf("MTU error %q should name %d and %d", err, tc.from, first)
			}
		})
	}
}
