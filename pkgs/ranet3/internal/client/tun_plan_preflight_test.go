// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/srv6"
)

func devicePlanPreflightPath(t *testing.T, cfg *config.Config, path ...netip.Addr) exitSelection {
	t.Helper()
	saved := &exitchoice.Choice{Kind: "list", SIDs: path}
	selected, err := prepareExit(cfg, saved, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if selected.steering.Default() == nil {
		t.Fatal("missing prepared exit path")
	}
	return selected
}

func TestDevicePlanPreflight(t *testing.T) {
	next := prepareExitMatrixConfig(&exitchoice.File{})
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	short := devicePlanPreflightPath(t, next, a)
	other := devicePlanPreflightPath(t, next, b)
	long := devicePlanPreflightPath(t, next, c, b, a)

	link := next.Link.SessionMTU()
	high := link - srv6.Overhead(1)
	middle := link - srv6.Overhead(2)
	low := link - srv6.Overhead(3)
	wider := prepareExitMatrixConfig(&exitchoice.File{})
	wider.Link.MTU = uint16(high + srv6.Overhead(3))

	refused := errors.New("mtu change refused")
	type sizes struct{ from, to, final int }
	for _, tc := range []struct {
		name     string
		old      *config.Config
		current  *srv6.SteerTable
		selected exitSelection
		wait     bool
		want     sizes
		checks   int
		target   int
	}{
		{
			name: "direct change at equal size", old: next, current: other.steering, selected: short,
			want: sizes{high, high, high},
		},
		{
			name: "pending change at equal size", old: next, current: other.steering, selected: short, wait: true,
			want: sizes{high, high, high},
		},
		{
			name: "direct decrease", old: next, current: short.steering, selected: long,
			want: sizes{high, low, low}, checks: 1, target: low,
		},
		{
			name: "direct raise from earlier clamp", old: next, current: short.steering, selected: short,
			want: sizes{low, high, high}, checks: 1, target: high,
		},
		{
			name: "lower before waiting", old: next, current: short.steering, selected: long, wait: true,
			want: sizes{high, low, low}, checks: 1, target: low,
		},
		{
			name: "raise only after waiting", old: next, current: long.steering, selected: short, wait: true,
			want: sizes{low, low, high}, checks: 1, target: high,
		},
		{
			name: "lower then raise", old: wider, current: long.steering, selected: short, wait: true,
			want: sizes{middle, low, high}, checks: 1, target: low,
		},
		{
			name: "lower then restore", old: wider, current: long.steering, selected: short, wait: true,
			want: sizes{high, low, high}, checks: 1, target: low,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, checkErr := range []error{nil, refused} {
				calls := 0
				got, err := planTUN(tc.old, next, tc.selected, tc.current, tc.want.from, tc.wait, func() error {
					calls++
					return checkErr
				})
				if calls != tc.checks {
					t.Errorf("check returning %v called %d times, want %d", checkErr, calls, tc.checks)
				}
				if checkErr == nil || tc.checks == 0 {
					if err != nil {
						t.Fatal(err)
					}
					mtu := sizes{got.from, got.to, got.final}
					if mtu != tc.want {
						t.Errorf("device sizes = %+v, want %+v", mtu, tc.want)
					}
					continue
				}
				if got != (tunPlan{}) {
					t.Errorf("planTUN returned work after refusal: %+v", got)
				}
				if !errors.Is(err, refused) {
					t.Fatalf("planTUN error = %v, want wrapped refusal", err)
				}
				numbers := strings.FieldsFunc(err.Error(), func(r rune) bool { return r < '0' || r > '9' })
				i := slices.Index(numbers, strconv.Itoa(tc.want.from))
				if i < 0 || i+1 == len(numbers) || numbers[i+1] != strconv.Itoa(tc.target) {
					t.Errorf("error %q does not name the move from %d to %d", err, tc.want.from, tc.target)
				}
			}
		})
	}
}

func TestDevicePlanPreflightSteeringError(t *testing.T) {
	old := prepareExitMatrixConfig(&exitchoice.File{})
	selected := devicePlanPreflightPath(t, old, prepareExitMatrixAddr(2))
	next := prepareExitMatrixConfig(&exitchoice.File{})
	next.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(1) - 1)

	for _, wait := range []bool{false, true} {
		calls := 0
		got, err := planTUN(old, next, selected, nil, old.Link.SessionMTU(), wait, func() error {
			calls++
			return nil
		})
		if calls != 0 {
			t.Errorf("wait = %t, check called %d times on steering error", wait, calls)
		}
		if err == nil || got != (tunPlan{}) {
			t.Errorf("wait = %t, planTUN returned %+v, %v, want zero result and steering error", wait, got, err)
		}
	}
}
