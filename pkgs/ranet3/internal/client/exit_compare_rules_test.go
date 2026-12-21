// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestCompareExitRules(t *testing.T) {
	a := schema.Prefix{Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	b := schema.Prefix{Prefix: netip.MustParsePrefix("198.51.100.0/24")}
	for _, tc := range []struct {
		name      string
		old, next exitchoice.File
		same      bool
	}{
		{
			name: "default fallback",
			old:  exitchoice.File{Default: new("auto")},
			next: exitchoice.File{Default: new("auto"), Fallback: new("none")},
			same: true,
		},
		{
			name: "active fallback",
			old:  exitchoice.File{Default: new("auto")},
			next: exitchoice.File{Default: new("auto"), Fallback: new("uplink")},
		},
		{
			name: "equivalent inactive rules",
			old: exitchoice.File{
				Forward: []string{"lan*", "br-*", "lan*"},
				Inbound: []string{"81/tcp", "80/tcp", "53/udp"},
				LAN:     []schema.Prefix{b, a},
			},
			next: exitchoice.File{
				Forward: []string{"br-*", "lan*"},
				Inbound: []string{"53/udp", "80-81/tcp"},
				LAN:     []schema.Prefix{a, b},
			},
			same: true,
		},
		{
			name: "inactive fallback",
			old:  exitchoice.File{Fallback: new("none")},
			next: exitchoice.File{Fallback: new("uplink")},
		},
		{
			name: "inactive forward",
			old:  exitchoice.File{Forward: []string{"br-*"}},
			next: exitchoice.File{Forward: []string{"lan*"}},
		},
		{
			name: "inactive inbound",
			old:  exitchoice.File{Inbound: []string{"80-81/tcp"}},
			next: exitchoice.File{Inbound: []string{"80-82/tcp"}},
		},
		{
			name: "inactive LAN",
			old:  exitchoice.File{LAN: []schema.Prefix{a}},
			next: exitchoice.File{LAN: []schema.Prefix{b}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := prepareExitMatrixConfig(compareExitRulesCopy(tc.old))
			next := prepareExitMatrixConfig(compareExitRulesCopy(tc.next))
			if got := sameExitFile(old, next); got != tc.same {
				t.Errorf("sameExitFile = %v, want %v", got, tc.same)
			}
			var want []string
			if !tc.same {
				want = []string{"cap.exit"}
			}
			if got := changedCapabilities(old, next); !slices.Equal(got, want) {
				t.Errorf("changedCapabilities = %q, want %q", got, want)
			}
			if !reflect.DeepEqual(old.Cap.Exit, &tc.old) || !reflect.DeepEqual(next.Cap.Exit, &tc.next) {
				t.Error("comparison changed the written rules")
			}
		})
	}
}

func compareExitRulesCopy(f exitchoice.File) *exitchoice.File {
	if f.Default != nil {
		f.Default = new(*f.Default)
	}
	if f.Fallback != nil {
		f.Fallback = new(*f.Fallback)
	}
	f.Forward = slices.Clone(f.Forward)
	f.Inbound = slices.Clone(f.Inbound)
	f.LAN = slices.Clone(f.LAN)
	return &f
}

func TestCompareExitRulesInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		file exitchoice.File
	}{
		{"empty fallback", exitchoice.File{Fallback: new("")}},
		{"malformed service", exitchoice.File{Inbound: []string{"80"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := prepareExitMatrixConfig(compareExitRulesCopy(tc.file))
			next := prepareExitMatrixConfig(compareExitRulesCopy(tc.file))
			valid := prepareExitMatrixConfig(&exitchoice.File{})
			if sameExitFile(old, next) {
				t.Error("identical invalid policies compared equal")
			}
			if sameExitFile(old, valid) || sameExitFile(valid, next) {
				t.Error("invalid policy compared equal to the default policy")
			}
			if !reflect.DeepEqual(old.Cap.Exit, &tc.file) || !reflect.DeepEqual(next.Cap.Exit, &tc.file) {
				t.Error("comparison changed the invalid rules")
			}
		})
	}
}
