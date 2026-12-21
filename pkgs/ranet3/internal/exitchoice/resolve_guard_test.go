// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestResolveGuards(t *testing.T) {
	first := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	second := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2})
	raw := []netip.Addr{second, first}
	configured := []schema.Addr{{Addr: first}, {Addr: second}}
	readErr := errors.New("read detail")
	auto := "auto"

	for _, tt := range []struct {
		name     string
		checkErr error
		want     Resolution
	}{
		{"accepted list", nil, Resolution{State: "list", SIDs: raw}},
		{"refused list", errors.New("validation detail"), Resolution{State: "held", Reason: "path no longer valid"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			saved := &Choice{Kind: "list", SIDs: slices.Clone(raw)}
			var checked []netip.Addr
			calls := 0
			got, err := Resolve(&File{Default: &auto}, saved, nil, func(sids []netip.Addr) error {
				calls++
				if !slices.Equal(sids, raw) {
					t.Fatalf("check got %v, want %v", sids, raw)
				}
				checked = sids
				sids[0] = netip.Addr{}
				if !slices.Equal(saved.SIDs, raw) {
					t.Fatal("check changed the saved list")
				}
				return tt.checkErr
			})
			if err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("check ran %d times, want 1", calls)
			}
			checked[1] = netip.Addr{}
			if !slices.Equal(saved.SIDs, raw) {
				t.Fatal("saved list changed after the check")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			if tt.checkErr != nil {
				return
			}
			saved.SIDs[0] = netip.Addr{}
			if got.SIDs[0] != second {
				t.Error("changing the saved list changed the result")
			}
			got.SIDs[1] = netip.Addr{}
			if saved.SIDs[1] != first {
				t.Error("changing the result changed the saved list")
			}
		})
	}

	unexpectedCheck := func(t *testing.T) func([]netip.Addr) error {
		return func([]netip.Addr) error {
			t.Fatal("unexpected list check")
			return nil
		}
	}
	name := "example"
	path := Resolution{State: "path", Name: name, SIDs: []netip.Addr{first, second}}
	for _, tt := range []struct {
		name    string
		saved   *Choice
		readErr error
		want    Resolution
	}{
		{"file default", nil, nil, path},
		{"saved path", &Choice{Kind: "path", Name: name}, nil, path},
		{"saved auto", &Choice{Kind: "auto"}, nil, Resolution{State: "auto"}},
		{"saved clear", &Choice{Kind: "clear"}, nil, Resolution{State: "none"}},
		{"missing path", &Choice{Kind: "path", Name: "missing"}, nil, Resolution{State: "held", Reason: "path no longer defined"}},
		{"invalid list", &Choice{Kind: "list", SIDs: []netip.Addr{first, first}}, nil, Resolution{State: "held", Reason: "invalid choice"}},
		{"read failure", &Choice{Kind: "list", SIDs: slices.Clone(raw)}, readErr, Resolution{State: "held", Reason: "unreadable choice"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			file := &File{Paths: map[string][]schema.Addr{name: slices.Clone(configured)}, Default: &name}
			got, err := Resolve(file, tt.saved, tt.readErr, unexpectedCheck(t))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			if !slices.Equal(file.Paths[name], configured) {
				t.Fatal("configured path changed during resolution")
			}
			if got.State != "path" {
				return
			}
			file.Paths[name][0].Addr = netip.Addr{}
			if got.SIDs[0] != first {
				t.Error("changing the configured path changed the result")
			}
			got.SIDs[1] = netip.Addr{}
			if file.Paths[name][1].Addr != second {
				t.Error("changing the result changed the configured path")
			}
		})
	}

	list := &Choice{Kind: "list", SIDs: slices.Clone(raw)}
	t.Run("absent file with list", func(t *testing.T) {
		got, err := Resolve(nil, list, nil, unexpectedCheck(t))
		if err != nil || !reflect.DeepEqual(got, Resolution{State: "off"}) {
			t.Fatalf("got %+v and %v, want off without error", got, err)
		}
	})
	t.Run("absent file with nil check", func(t *testing.T) {
		got, err := Resolve(nil, list, readErr, nil)
		if err != nil || !reflect.DeepEqual(got, Resolution{State: "off"}) {
			t.Fatalf("got %+v and %v, want off without error", got, err)
		}
	})

	empty, invalid, reserved, missing := "", ".invalid", "none", "Example"
	named := &Choice{Kind: "path", Name: name}
	for _, tt := range []struct {
		name     string
		file     File
		saved    *Choice
		readErr  error
		nilCheck bool
	}{
		{name: "nil check", nilCheck: true},
		{name: "nil check with list", saved: list, nilCheck: true},
		{name: "nil check with read failure", saved: list, readErr: readErr, nilCheck: true},
		{name: "empty path name", file: File{Paths: map[string][]schema.Addr{empty: configured}}},
		{name: "invalid path name", file: File{Paths: map[string][]schema.Addr{invalid: configured}}, saved: list},
		{name: "reserved path name", file: File{Paths: map[string][]schema.Addr{auto: configured}}, readErr: readErr},
		{name: "empty default", file: File{Default: &empty}},
		{name: "invalid default", file: File{Default: &invalid}},
		{name: "reserved default", file: File{Default: &reserved}},
		{name: "undefined default", file: File{Paths: map[string][]schema.Addr{name: configured}, Default: &missing}, saved: list},
		{name: "nil default path", file: File{Paths: map[string][]schema.Addr{name: nil}, Default: &name}},
		{name: "empty default path", file: File{Paths: map[string][]schema.Addr{name: {}}, Default: &name}},
		{name: "nil saved path", file: File{Paths: map[string][]schema.Addr{name: nil}}, saved: named},
		{name: "empty saved path", file: File{Paths: map[string][]schema.Addr{name: {}}, Default: &auto}, saved: named},
	} {
		t.Run(tt.name, func(t *testing.T) {
			check := unexpectedCheck(t)
			if tt.nilCheck {
				check = nil
			}
			got, err := Resolve(&tt.file, tt.saved, tt.readErr, check)
			if err == nil || !reflect.DeepEqual(got, Resolution{}) {
				t.Fatalf("got %+v and %v, want zero resolution and an error", got, err)
			}
		})
	}
}
