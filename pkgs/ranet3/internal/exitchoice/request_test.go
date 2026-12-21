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
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestCheckRequest(t *testing.T) {
	sid := func(n byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: n})
	}
	newFile := func(def string) *File {
		f := &File{Paths: map[string][]schema.Addr{
			"Edge":    {{Addr: sid(1)}, {Addr: sid(2)}},
			"Auto":    {{Addr: sid(3)}},
			"Default": {{Addr: sid(4)}},
		}}
		if def != "" {
			f.Default = &def
		}
		return f
	}

	path := Choice{Kind: "path", Name: "Edge"}
	auto := Choice{Kind: "auto"}
	clearChoice := Choice{Kind: "clear"}
	raw := Choice{Kind: "list", SIDs: []netip.Addr{sid(6), sid(5)}}
	tooMany := make([]netip.Addr, srv6.MaxSegments+1)
	for i := range tooMany {
		tooMany[i] = sid(byte(i + 1))
	}
	mtuErr := errors.New("path exceeds MTU")

	for _, tc := range []struct {
		name       string
		choice     Choice
		def        string
		useDefault bool
		noBlock    bool
		noCheck    bool
		checkErr   error
		wantCalls  int
		wantOK     bool
		wantError  string
	}{
		{name: "exact path", choice: path, wantOK: true},
		{name: "capitalized Auto", choice: Choice{Kind: "path", Name: "Auto"}, wantOK: true},
		{name: "capitalized Default", choice: Choice{Kind: "path", Name: "Default"}, wantOK: true},
		{name: "lowercase miss", choice: Choice{Kind: "path", Name: "edge"}, def: "Edge"},
		{name: "uppercase miss", choice: Choice{Kind: "path", Name: "AUTO"}},
		{name: "reserved path", choice: Choice{Kind: "path", Name: "auto"}},
		{name: "missing path", choice: Choice{Kind: "path", Name: "Missing"}, def: "auto", wantError: `path "Missing": undefined path`},
		{name: "auto", choice: auto, wantOK: true},
		{name: "clear", choice: clearChoice, def: "Edge", wantOK: true},
		{name: "clear without default", choice: clearChoice, wantOK: true},
		{name: "unlisted SIDs", choice: raw, wantCalls: 1, wantOK: true},
		{name: "single SID", choice: Choice{Kind: "list", SIDs: tooMany[:1]}, wantCalls: 1, wantOK: true},
		{name: "maximum SIDs", choice: Choice{Kind: "list", SIDs: tooMany[:srv6.MaxSegments]}, wantCalls: 1, wantOK: true},
		{name: "failed MTU check", choice: raw, def: "Edge", checkErr: mtuErr, wantCalls: 1},

		{name: "named default", def: "Edge", useDefault: true, wantOK: true},
		{name: "auto default", def: "auto", useDefault: true, wantOK: true},
		{name: "omitted default", useDefault: true},
		{name: "zero choice", def: "Edge"},
		{name: "default kind", choice: Choice{Kind: "default"}, def: "Edge"},
		{name: "default with path", choice: path, def: "Edge", useDefault: true},
		{name: "default with auto", choice: auto, def: "auto", useDefault: true},
		{name: "default with clear", choice: clearChoice, def: "Edge", useDefault: true},
		{name: "default with list", choice: raw, def: "Edge", useDefault: true},
		{name: "default with name", choice: Choice{Name: "Edge"}, def: "Edge", useDefault: true},
		{name: "default with SIDs", choice: Choice{SIDs: raw.SIDs}, def: "Edge", useDefault: true},
		{name: "default with empty SIDs", choice: Choice{SIDs: []netip.Addr{}}, def: "Edge", useDefault: true},

		{name: "unknown kind", choice: Choice{Kind: "exit", Name: "Edge"}},
		{name: "unnamed path", choice: Choice{Kind: "path"}},
		{name: "path with SIDs", choice: Choice{Kind: "path", Name: "Edge", SIDs: raw.SIDs}},
		{name: "auto with name", choice: Choice{Kind: "auto", Name: "Edge"}},
		{name: "auto with empty SIDs", choice: Choice{Kind: "auto", SIDs: []netip.Addr{}}},
		{name: "clear with name", choice: Choice{Kind: "clear", Name: "Edge"}},
		{name: "clear with SIDs", choice: Choice{Kind: "clear", SIDs: raw.SIDs}},
		{name: "named list", choice: Choice{Kind: "list", Name: "Edge", SIDs: raw.SIDs}},
		{name: "nil list", choice: Choice{Kind: "list"}},
		{name: "empty list", choice: Choice{Kind: "list", SIDs: []netip.Addr{}}},
		{name: "long list", choice: Choice{Kind: "list", SIDs: tooMany}},
		{name: "duplicate SID", choice: Choice{Kind: "list", SIDs: []netip.Addr{sid(5), sid(5)}}},
		{name: "unspecified SID", choice: Choice{Kind: "list", SIDs: []netip.Addr{netip.AddrFrom16([16]byte{})}}},

		{name: "path without block", choice: path, noBlock: true},
		{name: "auto without block", choice: auto, noBlock: true},
		{name: "clear without block", choice: clearChoice, noBlock: true},
		{name: "list without block", choice: raw, noBlock: true},
		{name: "default without block", useDefault: true, noBlock: true},

		{name: "path without check", choice: path, noCheck: true},
		{name: "auto without check", choice: auto, noCheck: true},
		{name: "clear without check", choice: clearChoice, noCheck: true},
		{name: "list without check", choice: raw, noCheck: true},
		{name: "default without check", def: "Edge", useDefault: true, noCheck: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var file, wantFile *File
			if !tc.noBlock {
				file, wantFile = newFile(tc.def), newFile(tc.def)
			}
			c := tc.choice
			c.SIDs = slices.Clone(c.SIDs)
			calls := 0
			check := func(sids []netip.Addr) error {
				calls++
				if !slices.Equal(sids, tc.choice.SIDs) {
					t.Errorf("check got %v, want %v", sids, tc.choice.SIDs)
				}
				clear(sids)
				if !slices.Equal(c.SIDs, tc.choice.SIDs) {
					t.Error("check changed the caller's SIDs")
				}
				return tc.checkErr
			}
			if tc.noCheck {
				check = nil
			}

			err := CheckRequest(file, c, tc.useDefault, check)
			if (err == nil) != tc.wantOK {
				t.Errorf("CheckRequest returned %v, want success %t", err, tc.wantOK)
			}
			if tc.wantError != "" && (err == nil || err.Error() != tc.wantError) {
				t.Errorf("CheckRequest returned %v, want %q", err, tc.wantError)
			}
			if tc.checkErr != nil && !errors.Is(err, tc.checkErr) {
				t.Errorf("CheckRequest returned %v, want cause %v", err, tc.checkErr)
			}
			if calls != tc.wantCalls {
				t.Errorf("check called %d times, want %d", calls, tc.wantCalls)
			}
			if !reflect.DeepEqual(c, tc.choice) {
				t.Errorf("choice changed from %+v to %+v", tc.choice, c)
			}
			if !reflect.DeepEqual(file, wantFile) {
				t.Errorf("file changed from %+v to %+v", wantFile, file)
			}
		})
	}
}
