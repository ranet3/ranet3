// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestCompareExitPolicy(t *testing.T) {
	type input struct {
		cfg     *config.Config
		saved   *exitchoice.Choice
		readErr error
		change  uint64
	}
	prepare := func(t *testing.T, in input) exitSelection {
		t.Helper()
		s, err := prepareExit(in.cfg, in.saved, in.readErr, in.change)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	absent := input{cfg: prepareExitMatrixConfig(nil)}
	absent.cfg.Cap.Table = nil
	empty := input{cfg: prepareExitMatrixConfig(&exitchoice.File{})}
	empty.cfg.Cap.Table = nil
	declined := input{cfg: empty.cfg, readErr: errors.New("unreadable")}
	off := input{cfg: prepareExitMatrixConfig(nil)}

	cfg := prepareExitMatrixConfig(&exitchoice.File{Default: new("auto")})
	uplink := prepareExitMatrixConfig(&exitchoice.File{Default: new("auto"), Fallback: new("uplink")})
	cleared := &exitchoice.Choice{Kind: "clear"}
	auto := input{cfg: cfg}
	none := input{cfg: cfg, saved: cleared}
	held := input{cfg: cfg, readErr: errors.New("unreadable")}
	gone := input{cfg: cfg, saved: &exitchoice.Choice{Kind: "path", Name: "missing"}}

	first := schema.Prefix{Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	second := schema.Prefix{Prefix: netip.MustParsePrefix("198.51.100.0/24")}
	rules := input{cfg: prepareExitMatrixConfig(&exitchoice.File{
		Default: new("auto"),
		Forward: []string{"lan*", "br*"},
		Inbound: []string{"81/tcp", "80/tcp"},
		LAN:     []schema.Prefix{second, first},
	})}
	merged := exitchoice.File{
		Default:  new("auto"),
		Fallback: new("none"),
		Forward:  []string{"br*", "lan*"},
		Inbound:  []string{"80-81/tcp"},
		LAN:      []schema.Prefix{first, second},
	}
	active := input{cfg: prepareExitMatrixConfig(&merged)}
	withoutForward, withoutInbound, withoutLAN := merged, merged, merged
	withoutForward.Forward = nil
	withoutInbound.Inbound = nil
	withoutLAN.LAN = nil

	for _, tc := range []struct {
		name string
		a, b input
		want bool
	}{
		{"no tables", absent, absent, true},
		{"no tables and an empty block", absent, empty, true},
		{"one table", absent, off, false},
		{"refusal without tables", absent, declined, false},
		{"off to none", off, none, true},
		{"off to held", off, held, false},
		{"auto to held", auto, held, false},
		{"held to none", held, none, false},
		{"missing to clear", auto, none, false},
		{"held reason", held, gone, true},
		{"active fallback", auto, input{cfg: uplink}, false},
		{"cleared fallback", none, input{cfg: uplink, saved: cleared}, true},
		{"cleared rules", none, input{cfg: rules.cfg, saved: cleared}, true},
		{"normalized rules", rules, active, true},
		{"forward", active, input{cfg: prepareExitMatrixConfig(&withoutForward)}, false},
		{"inbound", active, input{cfg: prepareExitMatrixConfig(&withoutInbound)}, false},
		{"lan", active, input{cfg: prepareExitMatrixConfig(&withoutLAN)}, false},
		{"stamp", input{cfg: cfg, change: 1}, input{cfg: cfg, change: 2}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := prepare(t, tc.a), prepare(t, tc.b)
			forward, reverse := sameExitPolicy(a, b), sameExitPolicy(b, a)
			if forward != tc.want || reverse != tc.want {
				t.Errorf("got %t forward and %t in reverse, want %t", forward, reverse, tc.want)
			}
			checkUnchanged := func(got exitSelection, in input) {
				t.Helper()
				want := prepare(t, in)
				if !reflect.DeepEqual(got.table, want.table) || got.steering.RefusesDefault() != want.steering.RefusesDefault() {
					t.Error("comparison changed a prepared table or refusal")
				}
			}
			checkUnchanged(a, tc.a)
			checkUnchanged(b, tc.b)
		})
	}
}
