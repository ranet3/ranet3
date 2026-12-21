// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestDecodeUse(t *testing.T) {
	one := netip.MustParseAddr("2001:db8::1")
	two := netip.MustParseAddr("2001:db8::2")
	longest := strings.Repeat("x", maxNameBytes)
	for _, tc := range []struct {
		body       string
		want       Choice
		useDefault bool
	}{
		{`{"exit":"gateway"}`, Choice{Kind: "path", Name: "gateway"}, false},
		{`{"exit":"` + longest + `"}`, Choice{Kind: "path", Name: longest}, false},
		{` { "ex\u0069t" : "West\u002d1.b_c" } `, Choice{Kind: "path", Name: "West-1.b_c"}, false},
		{`{"exit":"clear"}`, Choice{Kind: "path", Name: "clear"}, false},
		{`{"exit":"auto"}`, Choice{Kind: "auto"}, false},
		{`{"exit":"default"}`, Choice{}, true},
		{`{"exit":"de\u0066ault"}`, Choice{}, true},
		{`{"exit":"Auto"}`, Choice{Kind: "path", Name: "Auto"}, false},
		{`{"exit":"Clear"}`, Choice{Kind: "path", Name: "Clear"}, false},
		{`{"exit":"Default"}`, Choice{Kind: "path", Name: "Default"}, false},
		{`{"exit":"Direct"}`, Choice{Kind: "path", Name: "Direct"}, false},
		{`{"exit":"None"}`, Choice{Kind: "path", Name: "None"}, false},
		{`{"sids":["2001:db8::1"]}`, Choice{Kind: "list", SIDs: []netip.Addr{one}}, false},
		{` { "sid\u0073" : [ "2001:db8::\u0032" , "2001:db8::1" ] } `, Choice{Kind: "list", SIDs: []netip.Addr{two, one}}, false},
	} {
		got, useDefault, err := DecodeUse([]byte(tc.body))
		if err != nil || useDefault != tc.useDefault || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("DecodeUse(%q) = %#v, %t, %v, want %#v, %t, nil", tc.body, got, useDefault, err, tc.want, tc.useDefault)
		}
	}
}

func TestDecodeUseInvalid(t *testing.T) {
	for _, body := range []string{
		``, " \t\r\n", `null`, `true`, `1`, `"auto"`, `[]`, `{}`, `[{"exit":"auto"}]`,
		`{`, `{"exit":}`, `{"exit":"auto"`, `{"exit":"auto",}`, `{"sids":["2001:db8::1"}`,
		`{"Exit":"auto"}`, `{"SIDs":["2001:db8::1"]}`, `{"exit ":"auto"}`, `{"kind":"auto"}`,
		`{"peer":"gateway","exit":"auto"}`, `{"exit":"default","all":false}`, `{"exit":"auto","subsystem":null}`,
		`{"exit":"auto","sids":["2001:db8::1"]}`, `{"sids":["2001:db8::1"],"exit":"default"}`,
		`{"exit":"default","sids":null}`, `{"sids":["2001:db8::1"],"exit":null}`,
		`{"exit":"auto","exit":"auto"}`, `{"exit":"default","ex\u0069t":"auto"}`,
		`{"sids":["2001:db8::1"],"sids":["2001:db8::2"]}`, `{"sid\u0073":["2001:db8::1"],"sids":["2001:db8::2"]}`,
		`{"exit":null}`, `{"exit":false}`, `{"exit":1}`, `{"exit":{}}`, `{"exit":["auto"]}`,
		`{"exit":""}`, `{"exit":"direct"}`, `{"exit":"none"}`, `{"exit":"-west"}`, `{"exit":"a/b"}`,
		`{"exit":" auto"}`, `{"exit":"default "}`, `{"exit":"` + strings.Repeat("x", maxNameBytes+1) + `"}`,
		`{"sids":null}`, `{"sids":{}}`, `{"sids":"2001:db8::1"}`, `{"sids":[]}`, `{"sids":[""]}`,
		`{"sids":[null]}`, `{"sids":[false]}`, `{"sids":[1]}`, `{"sids":[{}]}`, `{"sids":[["2001:db8::1"]]}`,
		`{"sids":["2001:db8::1",null]}`, `{"sids":["2001:db8::1","2001:db8::1"]}`,
		`{"sids":["2001:db8::1,2001:db8::2"]}`, `{"sids":["2001:db8::1 "]}`, `{"sids":["bad"]}`,
		`{"sids":["2001:DB8::1"]}`, `{"sids":["2001:db8::01"]}`, `{"sids":["2001:db8::1%zone"]}`,
		`{"sids":["192.0.2.1"]}`, `{"sids":["::ffff:192.0.2.1"]}`, `{"sids":["::"]}`, `{"sids":["ff02::1"]}`,
		`{"ex` + "\xff" + `it":"auto"}`, `{"exit":"a` + "\xff" + `"}`, `{"sids":["2001:db8::1` + "\xff" + `"]}`,
		`{"exit":"a\ud800"}`, `{"sids":["2001:db8::1\udfff"]}`,
		`{"exit":"default"} {}`, `{"exit":"auto"}null`, `{"sids":["2001:db8::1"]}x`,
	} {
		rejectUse(t, body)
	}
}

func TestDecodeUseSIDCount(t *testing.T) {
	sids := make([]netip.Addr, srv6.MaxSegments)
	entries := make([]string, len(sids))
	next := netip.MustParseAddr("2001:db8::1")
	for i := range sids {
		sids[i] = next
		entries[i] = fmt.Sprintf("%q", next.String())
		next = next.Next()
	}
	full := `{"sids":[` + strings.Join(entries, ",")
	got, useDefault, err := DecodeUse([]byte(full + `]}`))
	if err != nil || useDefault || !reflect.DeepEqual(got, Choice{Kind: "list", SIDs: sids}) {
		t.Fatalf("DecodeUse with %d addresses = %#v, %t, %v, want list %v, false, nil", len(sids), got, useDefault, err, sids)
	}

	count := fmt.Sprintf("sids must contain 1 to %d addresses", srv6.MaxSegments)
	for _, extra := range []string{fmt.Sprintf("%q", next.String()), `"bad"`, `null`, `false`, `1`, `{}`, `[]`, `!`, `"unterminated`} {
		if msg := rejectUse(t, full+","+extra+`]}`); !strings.Contains(msg, count) {
			t.Errorf("excess %s gave %q, want %q", extra, msg, count)
		}
	}
	prefix := `{"sids":[` + strings.Join(entries[:len(entries)-1], ",")
	for _, bad := range []string{`null`, `"bad"`, `"2001:DB8::abcd"`, `"192.0.2.1"`, entries[0]} {
		body := prefix + "," + bad + "," + entries[len(entries)-1] + `]}`
		if msg := rejectUse(t, body); strings.Contains(msg, count) {
			t.Errorf("count error %q masked invalid element %s", msg, bad)
		}
	}
}

func rejectUse(t *testing.T, body string) string {
	t.Helper()
	got, useDefault, err := DecodeUse([]byte(body))
	if err == nil || useDefault || !reflect.DeepEqual(got, Choice{}) {
		t.Fatalf("DecodeUse(%q) = %#v, %t, %v, want zero choice, false and an error", body, got, useDefault, err)
	}
	return err.Error()
}
