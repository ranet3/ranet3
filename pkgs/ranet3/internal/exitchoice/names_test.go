// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestCheckName(t *testing.T) {
	limit := strings.Repeat("a", 64)
	for _, name := range []string{
		"a", "z", "A", "Z", "0", "9", "0Az9._-", "x.", "x_", "x..y", limit,
		"Auto", "AUTO", "Default", "DEFAULT", "Direct", "DIRECT", "None", "NONE",
		"auto.1", "default0", "direct-1", "none_2", "west",
	} {
		if err := CheckName(name); err != nil {
			t.Errorf("CheckName(%q) failed with %v", name, err)
		}
	}
	for _, name := range []string{
		"", limit + "a", ".x", "_x", "-x", " x", "x ", "x y",
		"x/y", "x\\y", "x:y", "x,y", "x+y", "x@y", "x=y",
		"x\x00y", "x\ty", "x\ry", "x\n", "x\x7f",
		"\u00e9", "x\u00e9", "e\u0301", "\xff", "x\xff", "x\xc3",
		"auto", "default", "direct", "none",
	} {
		if err := CheckName(name); err == nil {
			t.Errorf("CheckName(%q) succeeded", name)
		} else if strings.TrimSpace(err.Error()) == "" {
			t.Errorf("CheckName(%q) gave no reason", name)
		}
	}
}

func TestCheckNamesDefault(t *testing.T) {
	paths := map[string][]schema.Addr{
		"Pick": {
			{Addr: netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 15: 2})},
			{Addr: netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 15: 1})},
		},
		"PICK":    nil,
		"Auto":    nil,
		"Default": {},
		"Direct":  nil,
		"None":    nil,
	}
	for _, set := range []map[string][]schema.Addr{nil, paths} {
		if err := checkNamesUnchanged(t, set, nil); err != nil {
			t.Errorf("absent default with %d paths failed with %v", len(set), err)
		}
		auto := "auto"
		if err := checkNamesUnchanged(t, set, &auto); err != nil {
			t.Errorf("automatic default with %d paths failed with %v", len(set), err)
		}
		for _, name := range []string{"pick", "AUTO", "Direct.", "west", "missing"} {
			err := checkNamesUnchanged(t, set, &name)
			want := "default " + strconv.Quote(name)
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "undefined") {
				t.Errorf("got %v, want undefined %s with %d paths", err, want, len(set))
			}
		}
	}
	for _, name := range []string{"Pick", "PICK", "Auto", "Default", "Direct", "None"} {
		if err := checkNamesUnchanged(t, paths, &name); err != nil {
			t.Errorf("defined default %q failed with %v", name, err)
		}
	}
}

func TestCheckNamesInvalid(t *testing.T) {
	for _, name := range []string{
		"", "auto", "default", "direct", "none", "-x", "x/y", " auto ",
		"x\n\t\x00\"\\\xff", strings.Repeat("x", 65),
	} {
		paths := map[string][]schema.Addr{name: nil}
		requireInvalidName(t, checkNamesUnchanged(t, paths, nil), "path", name)
		if name != "auto" {
			requireInvalidName(t, checkNamesUnchanged(t, nil, &name), "default", name)
		}
	}
}

func TestCheckNamesOrder(t *testing.T) {
	paths := map[string][]schema.Addr{
		"0": nil, "a/": nil, "Z:": nil, "Z/": nil, "none": nil,
	}
	for range 32 {
		for _, def := range []string{"0", "auto", "", "missing"} {
			requireInvalidName(t, checkNamesUnchanged(t, paths, &def), "path", "Z/")
		}
	}
}

func requireInvalidName(t *testing.T, err error, field, name string) {
	t.Helper()
	want := field + " " + strconv.Quote(name)
	if err == nil {
		t.Fatalf("accepted invalid %s", want)
	}
	msg := err.Error()
	if !strings.Contains(msg, want) || strings.Contains(msg, "undefined") ||
		!utf8.ValidString(msg) || strings.IndexFunc(msg, unicode.IsControl) >= 0 {
		t.Fatalf("got %q, want an escaped diagnostic for invalid %s", msg, want)
	}
	cause, reason := errors.Unwrap(err), CheckName(name)
	if cause == nil || reason == nil || cause.Error() != reason.Error() {
		t.Fatalf("error %q for %s must wrap the CheckName error %v", msg, want, reason)
	}
}

func checkNamesUnchanged(t *testing.T, paths map[string][]schema.Addr, def *string) error {
	t.Helper()
	before := maps.Clone(paths)
	for name, sids := range before {
		before[name] = slices.Clone(sids)
	}
	var value string
	if def != nil {
		value = *def
	}
	err := CheckNames(paths, def)
	if !reflect.DeepEqual(paths, before) {
		t.Fatalf("CheckNames changed paths from %v to %v", before, paths)
	}
	if def != nil && *def != value {
		t.Fatalf("CheckNames changed default from %q to %q", value, *def)
	}
	return err
}
