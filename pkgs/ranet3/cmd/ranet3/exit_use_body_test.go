// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
)

func TestExitUseBody(t *testing.T) {
	check := func(args, raw []string, body string, want exitchoice.Choice, wantDefault bool) {
		t.Helper()
		cli, cliDefault, err := parseExitUse(args, raw)
		if err != nil || cliDefault != wantDefault || !reflect.DeepEqual(cli, want) {
			t.Fatalf("parseExitUse(%q, %q) = (%#v, %t, %v), want (%#v, %t, nil)",
				args, raw, cli, cliDefault, err, want, wantDefault)
		}
		got, useDefault, err := exitchoice.DecodeUse([]byte(body))
		if err != nil || useDefault != cliDefault || !reflect.DeepEqual(got, cli) {
			t.Fatalf("DecodeUse(%s) = (%#v, %t, %v), CLI returned (%#v, %t, nil)",
				body, got, useDefault, err, cli, cliDefault)
		}
	}

	for _, name := range []string{"gateway", "Gateway_1.a-b", "clear", "Clear", "Auto", "Default", "Direct", "None"} {
		check([]string{name}, nil, `{"exit":"`+name+`"}`, exitchoice.Choice{Kind: "path", Name: name}, false)
	}
	check([]string{"auto"}, nil, `{"exit":"auto"}`, exitchoice.Choice{Kind: "auto"}, false)
	check([]string{"default"}, nil, `{"exit":"default"}`, exitchoice.Choice{}, true)

	first := netip.MustParseAddr("2001:db8::2")
	second := netip.MustParseAddr("2001:db8::1")
	check(nil, []string{"2001:db8::2"}, `{"sids":["2001:db8::2"]}`,
		exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{first}}, false)

	const pair = "2001:db8::2,2001:db8::1"
	check(nil, []string{pair}, `{"sids":["2001:db8::2","2001:db8::1"]}`,
		exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{first, second}}, false)
	got, useDefault, err := exitchoice.DecodeUse([]byte(`{"sids":["` + pair + `"]}`))
	if err == nil || useDefault || !reflect.DeepEqual(got, exitchoice.Choice{}) {
		t.Fatalf("DecodeUse with a comma in one SID returned (%#v, %t, %v), want zero choice, false and an error", got, useDefault, err)
	}
}

func TestExitUseBodyRejectsInvalidOperands(t *testing.T) {
	for _, tc := range []struct {
		args, raw []string
		body      string
	}{
		{[]string{"direct"}, nil, `{"exit":"direct"}`},
		{[]string{"none"}, nil, `{"exit":"none"}`},
		{[]string{"-gateway"}, nil, `{"exit":"-gateway"}`},
		{nil, []string{"2001:db8::1,"}, `{"sids":["2001:db8::1",""]}`},
		{nil, []string{"2001:0db8::1"}, `{"sids":["2001:0db8::1"]}`},
		{nil, []string{"2001:db8::1%link"}, `{"sids":["2001:db8::1%link"]}`},
		{nil, []string{"192.0.2.1"}, `{"sids":["192.0.2.1"]}`},
		{nil, []string{"2001:db8::1,2001:db8::1"}, `{"sids":["2001:db8::1","2001:db8::1"]}`},
	} {
		cli, cliDefault, cliErr := parseExitUse(tc.args, tc.raw)
		got, useDefault, err := exitchoice.DecodeUse([]byte(tc.body))
		if cliErr == nil || cliDefault || !reflect.DeepEqual(cli, exitchoice.Choice{}) ||
			err == nil || useDefault || !reflect.DeepEqual(got, cli) {
			t.Errorf("for %s, CLI returned (%#v, %t, %v) and DecodeUse returned (%#v, %t, %v), want zero choice, false and an error from both",
				tc.body, cli, cliDefault, cliErr, got, useDefault, err)
		}
	}
}
