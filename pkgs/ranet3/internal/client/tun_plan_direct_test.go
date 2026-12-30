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

func devicePlanDirectConfig(change func(*config.Config)) *config.Config {
	name := "east"
	cfg := prepareExitMatrixConfig(&exitchoice.File{
		Paths:   map[string][]schema.Addr{name: {{Addr: prepareExitMatrixAddr(2)}}},
		Default: &name,
	})
	cfg.Cap.Segment = &srv6.Segments{
		Local: []srv6.Segment{{SID: schema.Addr{Addr: prepareExitMatrixAddr(6)}, Behavior: srv6.BehaviorEnd}},
	}
	if change != nil {
		change(cfg)
	}
	return cfg
}

func devicePlanDirectSelect(t *testing.T, cfg *config.Config, saved *exitchoice.Choice) exitSelection {
	t.Helper()
	selected, err := prepareExit(cfg, saved, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if selected.local == nil {
		t.Fatal("missing local segments")
	}
	return selected
}

func TestDevicePlanDirect(t *testing.T) {
	type route struct {
		source netip.Addr
		path   []netip.Addr
		refuse bool
	}
	defaultOf := func(s *srv6.SteerTable) route {
		r := route{refuse: s.RefusesDefault()}
		if p := s.Default(); p != nil {
			r.source, r.path = p.Source, p.Path
		}
		return r
	}
	source := prepareExitMatrixAddr(9)
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	one := route{source: source, path: []netip.Addr{a}}
	two := route{source: source, path: []netip.Addr{b, a}}
	three := route{source: source, path: []netip.Addr{c, b, a}}
	reordered := route{source: source, path: []netip.Addr{b, c, a}}
	otherSource := route{source: prepareExitMatrixAddr(1), path: two.path}
	absent, refusal := route{}, route{refuse: true}
	saveTwo := &exitchoice.Choice{Kind: "list", SIDs: slices.Clone(two.path)}
	saveThree := &exitchoice.Choice{Kind: "list", SIDs: slices.Clone(three.path)}
	auto := &exitchoice.Choice{Kind: "auto"}
	cleared := &exitchoice.Choice{Kind: "clear"}
	lost := &exitchoice.Choice{Kind: "path", Name: "removed"}

	link := devicePlanDirectConfig(nil).Link.SessionMTU()
	mtu1 := link - srv6.Overhead(1)
	mtu2 := link - srv6.Overhead(2)
	mtu3 := link - srv6.Overhead(3)
	small := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	const large = 1500
	shrink := func(cfg *config.Config) { cfg.Link.MTU = uint16(small) }
	grow := func(cfg *config.Config) { cfg.Link.MTU = large }
	remove := func(cfg *config.Config) { cfg.Cap.Exit = nil }
	addUnused := func(cfg *config.Config) {
		cfg.Cap.Exit.Paths["west"] = []schema.Addr{{Addr: c}}
	}

	for _, tc := range []struct {
		name     string
		current  route
		change   func(*config.Config)
		saved    *exitchoice.Choice
		want     route
		from, to int
		tables   bool
	}{
		{"saved list replaces absence", absent, nil, saveTwo, two, link, mtu2, true},
		{"saved list overrides file default", one, nil, saveTwo, two, mtu1, mtu2, true},
		{"stopped node takes shorter saved path", three, nil, saveTwo, two, mtu3, mtu2, true},
		{"installed path cannot fit smaller link", three, shrink, nil, one, mtu3, small - srv6.Overhead(1), true},
		{"saved path no longer fits", three, shrink, saveThree, refusal, mtu3, small, true},
		{"exit removed", two, remove, nil, absent, mtu2, link, true},
		{"SID order alone", reordered, nil, saveThree, three, mtu3, mtu3, true},
		{"source alone", otherSource, nil, saveTwo, two, mtu2, mtu2, true},
		{"refusal replaces absence", absent, nil, lost, refusal, link, link, true},
		{"absence replaces refusal", refusal, nil, auto, absent, link, link, true},
		{"unchanged refusal", refusal, nil, lost, refusal, link, link, false},
		{"no exit chosen replaces refusal", refusal, nil, cleared, absent, link, link, true},
		{"no exit chosen replaces path", two, nil, cleared, absent, mtu2, link, true},
		{"no exit chosen over absence", absent, nil, cleared, absent, link, link, false},
		{"unchanged absence", absent, nil, auto, absent, link, link, false},
		{"unchanged path", two, nil, saveTwo, two, mtu2, mtu2, false},
		{"unused exit added", two, addUnused, saveTwo, two, mtu2, mtu2, false},
		{"release earlier clamp with equal files", two, nil, saveTwo, two, mtu3, mtu2, false},
		{"larger link alone", two, grow, saveTwo, two, mtu2, large - srv6.Overhead(2), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := devicePlanDirectConfig(nil), devicePlanDirectConfig(tc.change)
			selected := devicePlanDirectSelect(t, next, tc.saved)
			var current *srv6.SteerTable
			if tc.current.refuse {
				current = current.WithRefusal()
			} else if tc.current.path != nil {
				var err error
				current, err = current.WithDefault(tc.current.source, tc.current.path)
				if err != nil {
					t.Fatal(err)
				}
			}
			wantCalls := 0
			if tc.from != tc.to {
				wantCalls = 1
			}
			run := func(checkErr error) (tunPlan, error) {
				t.Helper()
				calls := 0
				got, err := planTUN(old, next, selected, current, tc.from, false, func() error {
					calls++
					return checkErr
				})
				if calls != wantCalls {
					t.Errorf("CheckMTU called %d times, want %d", calls, wantCalls)
				}
				if !reflect.DeepEqual(old, devicePlanDirectConfig(nil)) {
					t.Error("old configuration changed")
				}
				if !reflect.DeepEqual(next, devicePlanDirectConfig(tc.change)) {
					t.Error("next configuration changed")
				}
				if got := defaultOf(current); !reflect.DeepEqual(got, tc.current) {
					t.Errorf("installed default = %+v, want %+v", got, tc.current)
				}
				if got := defaultOf(selected.steering); !reflect.DeepEqual(got, tc.want) {
					t.Errorf("selected default = %+v, want %+v", got, tc.want)
				}
				return got, err
			}

			want := tunPlan{tables: tc.tables, steering: selected.steering, from: tc.from, to: tc.to, final: tc.to}
			if tc.tables {
				want.segments = selected.local
			}
			got, err := run(nil)
			if err != nil || got != want {
				t.Fatalf("planTUN = %+v, %v, want %+v, nil", got, err, want)
			}
			if wantCalls == 0 {
				return
			}

			denied := errors.New("fixed device MTU")
			got, err = run(denied)
			if got != (tunPlan{}) || !errors.Is(err, denied) {
				t.Fatalf("planTUN = %+v, %v, want empty result and error wrapping %v", got, err, denied)
			}
			sizes := strings.FieldsFunc(err.Error(), func(r rune) bool { return r < '0' || r > '9' })
			if !slices.Contains(sizes, strconv.Itoa(tc.from)) || !slices.Contains(sizes, strconv.Itoa(tc.to)) {
				t.Errorf("error %q must name both %d and %d", err, tc.from, tc.to)
			}
		})
	}

	t.Run("selected path too large", func(t *testing.T) {
		old, next := devicePlanDirectConfig(nil), devicePlanDirectConfig(nil)
		selected := devicePlanDirectSelect(t, next, saveThree)
		shrink(next)
		got, err := planTUN(old, next, selected, nil, link, false, func() error {
			t.Fatal("CheckMTU called before sizing succeeded")
			return nil
		})
		if err == nil || got != (tunPlan{}) {
			t.Errorf("planTUN = %+v, %v, want empty result and error", got, err)
		}
	})
}
