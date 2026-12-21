// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestResolveMatrix(t *testing.T) {
	sid := func(n byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: n})
	}
	a, b, c := sid(1), sid(2), sid(3)
	paths := map[string][]schema.Addr{
		"main": {{Addr: b}, {Addr: a}},
		"Main": {{Addr: c}, {Addr: b}},
		"Auto": {{Addr: a}},
	}
	def, auto := "main", "auto"
	file := &File{Paths: paths, Default: &def}
	replaced := &File{Default: &def, Paths: map[string][]schema.Addr{
		"main": paths["main"],
		"Main": {{Addr: b}, {Addr: c}},
	}}
	removed := &File{Default: &def, Paths: map[string][]schema.Addr{
		"main": paths["main"],
	}}
	named := &Choice{Kind: "path", Name: "Main"}
	raw := []netip.Addr{c, a, b}
	list := &Choice{Kind: "list", SIDs: slices.Clone(raw)}
	readErr := errors.New("read failed")

	for _, tt := range []struct {
		name     string
		file     *File
		saved    *Choice
		readErr  error
		checkErr error
		checks   int
		want     Resolution
	}{
		{
			name: "absent block",
			want: Resolution{State: "off"},
		},
		{
			name:  "absent block ignores saved list",
			saved: list,
			want:  Resolution{State: "off"},
		},
		{
			name:  "absent block ignores invalid record",
			saved: &Choice{},
			want:  Resolution{State: "off"},
		},
		{
			name:    "absent block ignores read error",
			readErr: readErr,
			want:    Resolution{State: "off"},
		},
		{
			name: "empty block",
			file: &File{},
			want: Resolution{State: "none"},
		},
		{
			name: "no default",
			file: &File{Paths: paths},
			want: Resolution{State: "none"},
		},
		{
			name: "named default",
			file: file,
			want: Resolution{State: "path", Name: "main", SIDs: []netip.Addr{b, a}},
		},
		{
			name: "automatic default",
			file: &File{Paths: paths, Default: &auto},
			want: Resolution{State: "auto"},
		},
		{
			name:    "read error without record",
			file:    file,
			readErr: readErr,
			want:    Resolution{State: "held", Reason: "unreadable choice"},
		},
		{
			name:    "read error with valid record",
			file:    file,
			saved:   list,
			readErr: readErr,
			want:    Resolution{State: "held", Reason: "unreadable choice"},
		},
		{
			name:    "read error with invalid record",
			file:    file,
			saved:   &Choice{},
			readErr: readErr,
			want:    Resolution{State: "held", Reason: "unreadable choice"},
		},
		{
			name:  "empty record",
			file:  file,
			saved: &Choice{},
			want:  Resolution{State: "held", Reason: "invalid choice"},
		},
		{
			name:  "reserved path name",
			file:  file,
			saved: &Choice{Kind: "path", Name: "auto"},
			want:  Resolution{State: "held", Reason: "invalid choice"},
		},
		{
			name:  "saved clear",
			file:  file,
			saved: &Choice{Kind: "clear"},
			want:  Resolution{State: "none"},
		},
		{
			name:  "saved clear overrides automatic default",
			file:  &File{Default: &auto},
			saved: &Choice{Kind: "clear"},
			want:  Resolution{State: "none"},
		},
		{
			name:  "saved auto",
			file:  file,
			saved: &Choice{Kind: "auto"},
			want:  Resolution{State: "auto"},
		},
		{
			name:  "capitalized Auto names a path",
			file:  file,
			saved: &Choice{Kind: "path", Name: "Auto"},
			want:  Resolution{State: "path", Name: "Auto", SIDs: []netip.Addr{a}},
		},
		{
			name:  "saved name matches exact case",
			file:  file,
			saved: named,
			want:  Resolution{State: "path", Name: "Main", SIDs: []netip.Addr{c, b}},
		},
		{
			name:  "saved name without default",
			file:  &File{Paths: paths},
			saved: named,
			want:  Resolution{State: "path", Name: "Main", SIDs: []netip.Addr{c, b}},
		},
		{
			name:  "saved name selects replacement",
			file:  replaced,
			saved: named,
			want:  Resolution{State: "path", Name: "Main", SIDs: []netip.Addr{b, c}},
		},
		{
			name:  "removed path leaves only a case variant",
			file:  removed,
			saved: named,
			want:  Resolution{State: "held", Reason: "path no longer defined"},
		},
		{
			name:  "duplicate SID",
			file:  file,
			saved: &Choice{Kind: "list", SIDs: []netip.Addr{a, a}},
			want:  Resolution{State: "held", Reason: "invalid choice"},
		},
		{
			name:   "saved list",
			file:   file,
			saved:  list,
			checks: 1,
			want:   Resolution{State: "list", SIDs: raw},
		},
		{
			name:     "saved list exceeds current MTU",
			file:     file,
			saved:    list,
			checkErr: errors.New("path exceeds MTU"),
			checks:   1,
			want:     Resolution{State: "held", Reason: "path no longer valid"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checks := 0
			got, err := Resolve(tt.file, tt.saved, tt.readErr, func(sids []netip.Addr) error {
				checks++
				if !slices.Equal(sids, raw) {
					t.Errorf("check received %v, want %v", sids, raw)
				}
				return tt.checkErr
			})
			if err != nil {
				t.Fatalf("Resolve returned %v", err)
			}
			if checks != tt.checks {
				t.Errorf("check ran %d times, want %d", checks, tt.checks)
			}
			want := tt.want
			if got.State != want.State || got.Reason != want.Reason || got.Name != want.Name ||
				!slices.Equal(got.SIDs, want.SIDs) {
				t.Errorf("Resolve returned %+v, want %+v", got, want)
			}
		})
	}
}
