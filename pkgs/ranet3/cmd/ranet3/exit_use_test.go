// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
)

func exitUseSegments() ([]netip.Addr, []string) {
	sids := make([]netip.Addr, 17)
	parts := make([]string, len(sids))
	for i := range sids {
		sids[i] = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(len(sids) - i)})
		parts[i] = sids[i].String()
	}
	return sids, parts
}

func checkExitUseInputs(t *testing.T, args, raw []string) (exitchoice.Choice, bool, error) {
	t.Helper()
	beforeArgs, beforeRaw := slices.Clone(args), slices.Clone(raw)
	got, useDefault, err := parseExitUse(args, raw)
	if !slices.Equal(args, beforeArgs) || !slices.Equal(raw, beforeRaw) {
		t.Errorf("parseExitUse changed (%q, %q) to (%q, %q)", beforeArgs, beforeRaw, args, raw)
	}
	return got, useDefault, err
}

func TestParseExitUse(t *testing.T) {
	check := func(args, raw []string, want exitchoice.Choice, wantDefault bool) exitchoice.Choice {
		t.Helper()
		got, useDefault, err := checkExitUseInputs(t, args, raw)
		if err != nil {
			t.Fatalf("parseExitUse(%q, %q) failed with %v", args, raw, err)
		}
		if !reflect.DeepEqual(got, want) || useDefault != wantDefault {
			t.Fatalf("parseExitUse(%q, %q) = (%#v, %t), want (%#v, %t)", args, raw, got, useDefault, want, wantDefault)
		}
		return got
	}

	check([]string{"default"}, nil, exitchoice.Choice{}, true)
	check([]string{"auto"}, nil, exitchoice.Choice{Kind: "auto"}, false)
	check([]string{"east"}, nil, exitchoice.Choice{Kind: "path", Name: "east"}, false)
	for _, name := range []string{
		"7", "Path_1.a-b", strings.Repeat("x", 64),
		"Auto", "DeFault", "Direct", "None", "clear", "list",
	} {
		check([]string{name}, []string{}, exitchoice.Choice{Kind: "path", Name: name}, false)
	}

	sids, parts := exitUseSegments()
	unsorted := parts[1] + "," + parts[2] + "," + parts[0]
	check(nil, []string{unsorted}, exitchoice.Choice{
		Kind: "list",
		SIDs: []netip.Addr{sids[1], sids[2], sids[0]},
	}, false)
	for _, n := range []int{1, 2, 16} {
		raw := []string{strings.Join(parts[:n], ",")}
		want := exitchoice.Choice{Kind: "list", SIDs: sids[:n]}
		first := check(nil, raw, want, false)
		second := check(nil, raw, want, false)
		first.SIDs[0] = netip.Addr{}
		if second.SIDs[0] != sids[0] {
			t.Errorf("parseExitUse shared SID storage across calls for %d segments", n)
		}
	}
}

func TestParseExitUseErrors(t *testing.T) {
	sids, parts := exitUseSegments()
	x, y := parts[0], parts[1]
	upper := strings.ToUpper(y)
	mapped := netip.AddrFrom16([16]byte{10: 0xff, 0xff, 192, 0, 2, 1})
	for _, tt := range []struct {
		name       string
		args, raw  []string
		diagnostic string
	}{
		{"missing operand", nil, nil, "requires one operand"},
		{"empty operand", []string{""}, nil, "name must be"},
		{"extra operand", []string{"path", "other"}, nil, "requires one operand"},
		{"extra after auto", []string{"auto", "path"}, nil, "requires one operand"},
		{"extra after default", []string{"default", "path"}, nil, "requires one operand"},
		{"reserved direct", []string{"direct"}, nil, "reserved name"},
		{"reserved none", []string{"none"}, nil, "reserved name"},
		{"long name", []string{strings.Repeat("x", 65)}, nil, "name must be"},
		{"leading punctuation", []string{"_path"}, nil, "invalid character"},
		{"invalid character", []string{"path/other"}, nil, "invalid character"},
		{"non-ASCII name", []string{"path\u00e9"}, nil, "invalid character"},
		{"leading space", []string{" auto"}, nil, "invalid character"},
		{"trailing space", []string{"default "}, nil, "invalid character"},
		{"joined names", []string{"path,other"}, nil, "invalid character"},
		{"positional SID", []string{x}, nil, "invalid character"},
		{"positional list", []string{x + "," + y}, nil, "invalid character"},
		{"empty flag", nil, []string{""}, "empty"},
		{"repeated flag", nil, []string{x, y}, "once"},
		{"empty then valid flag", nil, []string{"", x}, "only once"},
		{"valid then empty flag", nil, []string{x, ""}, "only once"},
		{"empty flag with operand", []string{"path"}, []string{""}, "no positional operand"},
		{"path conflict", []string{"path"}, []string{x}, "operand"},
		{"auto conflict", []string{"auto"}, []string{x}, "operand"},
		{"default conflict", []string{"default"}, []string{x}, "operand"},
		{"17 segments", nil, []string{strings.Join(parts, ",")}, "at most 16"},
		{"overlong and malformed", nil, []string{"bad," + strings.Join(parts[:16], ",")}, "at most 16"},
		{"empty first", nil, []string{"," + x}, "segment 1 is empty"},
		{"empty middle", nil, []string{x + ",," + y}, "segment 2 is empty"},
		{"empty last", nil, []string{x + ","}, "segment 2 is empty"},
		{"space after comma", nil, []string{x + ", " + y}, "--sids segment 2"},
		{"malformed segment", nil, []string{x + ",bad"}, "--sids segment 2"},
		{"duplicate", nil, []string{x + "," + y + "," + x}, "sids[3] duplicates sids[1]"},
		{"IPv4", nil, []string{mapped.Unmap().String()}, "sids[1] is not a usable IPv6 segment address"},
		{"mapped", nil, []string{mapped.String()}, "sids[1] is not a usable IPv6 segment address"},
		{"unspecified", nil, []string{netip.AddrFrom16([16]byte{}).String()}, "sids[1] is not a usable IPv6 segment address"},
		{"loopback", nil, []string{netip.AddrFrom16([16]byte{15: 1}).String()}, "sids[1] is not a usable IPv6 segment address"},
		{"multicast", nil, []string{netip.AddrFrom16([16]byte{0xff, 2, 15: 1}).String()}, "sids[1] is not a usable IPv6 segment address"},
		{"link-local", nil, []string{netip.AddrFrom16([16]byte{0xfe, 0x80, 15: 1}).String()}, "sids[1] is not a usable IPv6 segment address"},
		{"zone", nil, []string{sids[0].WithZone("test").String()}, "carries a zone"},
		{"expanded", nil, []string{sids[0].StringExpanded()}, fmt.Sprintf("not canonical, write %q", x)},
		{"uppercase", nil, []string{x + "," + upper}, fmt.Sprintf("address %q is not canonical, write %q", upper, y)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, useDefault, err := checkExitUseInputs(t, tt.args, tt.raw)
			if !reflect.DeepEqual(got, exitchoice.Choice{}) || useDefault {
				t.Errorf("parseExitUse returned (%#v, %t), want zero choice and false", got, useDefault)
			}
			if err == nil {
				t.Fatal("parseExitUse accepted invalid input")
			}
			if !strings.Contains(err.Error(), tt.diagnostic) {
				t.Errorf("parseExitUse error %q does not contain %q", err, tt.diagnostic)
			}
		})
	}
}
