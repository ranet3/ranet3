// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestWaitingTUNEmptyDefault(t *testing.T) {
	source := prepareExitMatrixAddr(9)
	dst, other := prepareExitMatrixAddr(6), prepareExitMatrixAddr(7)
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	name := "west"
	paths := map[string][]schema.Addr{name: {{Addr: a}, {Addr: b}}}
	segments := &srv6.Segments{
		Source: schema.Addr{Addr: source},
		Steer: []srv6.Steer{{
			To:  schema.Prefix{Prefix: netip.PrefixFrom(dst, 128)},
			Via: []schema.Addr{{Addr: c}},
		}},
	}

	for _, from := range []struct {
		name     string
		segments *srv6.Segments
		refuse   bool
	}{
		{name: "nil"},
		{name: "explicit", segments: segments},
		{name: "refusal", refuse: true},
	} {
		var entry []netip.Addr
		entryOverhead := 0
		if from.segments != nil {
			entry = []netip.Addr{c}
			entryOverhead = srv6.Overhead(len(entry))
		}
		for _, next := range []struct {
			name   string
			file   *exitchoice.File
			saved  *exitchoice.Choice
			path   []netip.Addr
			refuse bool
		}{
			{name: "path", file: &exitchoice.File{Paths: paths, Default: &name}, path: []netip.Addr{a, b}},
			{name: "refusal", file: &exitchoice.File{Paths: paths}, saved: &exitchoice.Choice{Kind: "path", Name: "removed"}, refuse: true},
			{name: "none chosen", file: &exitchoice.File{Paths: paths}},
			{name: "absent"},
		} {
			t.Run(from.name+"/"+next.name, func(t *testing.T) {
				cfg := prepareExitMatrixConfig(next.file)
				cfg.Cap.Segment = from.segments
				_, current, err := cfg.Segments().Tables(cfg.Overlay)
				if err != nil {
					t.Fatal(err)
				}
				if from.refuse {
					current = current.WithRefusal()
				}
				s, err := prepareExit(cfg, next.saved, nil, 1)
				if err != nil {
					t.Fatal(err)
				}

				largest := cfg.Link.SessionMTU()
				waiting, waitingMTU, finalMTU, err := s.waitingTUN(current, largest)
				if err != nil {
					t.Fatal(err)
				}
				finalOverhead := entryOverhead
				if next.path != nil {
					finalOverhead = srv6.Overhead(len(next.path))
				}
				if want := largest - finalOverhead; waitingMTU != want || finalMTU != want {
					t.Errorf("waiting MTU = %d, final MTU = %d, want both %d", waitingMTU, finalMTU, want)
				}
				if s.local != nil {
					t.Error("unexpected local segments after waitingTUN")
				}

				check := func(label string, table *srv6.SteerTable, path []netip.Addr, refuse bool, overhead int) {
					t.Helper()
					waitingTUNEmptyPolicy(t, label+" default", table.Default(), source, path)
					waitingTUNEmptyPolicy(t, label+" entry", table.Lookup(source, dst), source, entry)
					if got := table.Lookup(source, other); got != nil {
						t.Errorf("%s steers an unmatched destination via %v", label, got.Path)
					}
					if got := table.RefusesDefault(); got != refuse {
						t.Errorf("%s RefusesDefault = %t, want %t", label, got, refuse)
					}
					if got := table.Overhead(); got != overhead {
						t.Errorf("%s overhead = %d, want %d", label, got, overhead)
					}
				}
				check("current", current, nil, from.refuse, entryOverhead)
				check("waiting", waiting, nil, from.refuse, entryOverhead)
				check("entries", s.entries, nil, false, entryOverhead)
				check("final", s.steering, next.path, next.refuse, finalOverhead)
			})
		}
	}
}

func waitingTUNEmptyPolicy(t *testing.T, label string, got *srv6.Policy, source netip.Addr, path []netip.Addr) {
	t.Helper()
	if path == nil {
		if got != nil {
			t.Errorf("%s = %v via %v, want no policy", label, got.Source, got.Path)
		}
	} else if got == nil {
		t.Errorf("%s missing, want %v via %v", label, source, path)
	} else if got.Source != source || !slices.Equal(got.Path, path) {
		t.Errorf("%s = %v via %v, want %v via %v", label, got.Source, got.Path, source, path)
	}
}
