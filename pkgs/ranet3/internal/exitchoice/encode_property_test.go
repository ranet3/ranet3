// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package exitchoice

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestEncodeUseCanonicalRoundTrip(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		checkEncodeUseRoundTrip(ht, Choice{Kind: "auto"}, false, `{"exit":"auto"}`)
		checkEncodeUseRoundTrip(ht, Choice{}, true, `{"exit":"default"}`)
		checkEncodeUseRoundTrip(ht, Choice{Kind: "path", Name: "clear"}, false, `{"exit":"clear"}`)

		first := "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		rest := first + "abcdefghijklmnopqrstuvwxyz._-"
		name := make([]byte, maxNameBytes)
		name[0] = first[hegel.Draw(ht, hegel.Integers(0, len(first)-1))]
		for i := 1; i < len(name); i++ {
			name[i] = rest[hegel.Draw(ht, hegel.Integers(0, len(rest)-1))]
		}
		length := hegel.Draw(ht, hegel.Integers(2, maxNameBytes-1))
		for _, path := range []string{"a.B_9-z", "Auto", "Default", string(name[:1]), string(name[:length]), string(name)} {
			checkEncodeUseRoundTrip(ht, Choice{Kind: "path", Name: path}, false, `{"exit":"`+path+`"}`)
		}

		checkEncodeUseRoundTrip(ht, Choice{Kind: "list", SIDs: []netip.Addr{
			netip.MustParseAddr("2001:db8::2"),
			netip.MustParseAddr("2001:db8::1"),
			netip.MustParseAddr("2001:db8::a"),
		}}, false, `{"sids":["2001:db8::2","2001:db8::1","2001:db8::a"]}`)

		count := hegel.Draw(ht, hegel.Integers(2, srv6.MaxSegments-1))
		shift := hegel.Draw(ht, hegel.Integers(1, srv6.MaxSegments-1))
		for _, n := range []int{1, count, srv6.MaxSegments} {
			addr := [16]byte{0x20, 0x01, 0x0d, 0xb8}
			if n == srv6.MaxSegments {
				// keep each group after the documentation prefix four digits wide
				for i := 4; i < len(addr); i += 2 {
					addr[i] = 0xff
				}
			}
			sids := make([]netip.Addr, n)
			text := make([]string, n)
			for i := range sids {
				addr[5] = byte((i + shift) % n)
				addr[15] = byte(hegel.Draw(ht, hegel.Integers(0, 255)))
				sids[i] = netip.AddrFrom16(addr)
				text[i] = sids[i].String()
			}
			checkEncodeUseRoundTrip(ht, Choice{Kind: "list", SIDs: sids}, false, `{"sids":["`+strings.Join(text, `","`)+`"]}`)
		}
	})
}

func checkEncodeUseRoundTrip(ht *hegel.T, want Choice, useDefault bool, canonical string) {
	for _, sid := range want.SIDs {
		text, err := sid.MarshalText()
		if err != nil {
			ht.Fatalf("marshal %s: %v", sid, err)
		}
		if string(text) != sid.String() {
			ht.Fatalf("marshaled %s as %q, want %q", sid, text, sid.String())
		}
	}

	encode := func(c Choice, def bool) []byte {
		body, err := EncodeUse(c, def)
		if err != nil {
			ht.Fatalf("encode %s: %v", canonical, err)
		}
		if !reflect.DeepEqual(c, want) {
			ht.Fatalf("encoding %s changed the choice from %+v to %+v", canonical, want, c)
		}
		if string(body) != canonical {
			ht.Fatalf("encoded %q, want %q", body, canonical)
		}
		return body
	}
	input := want
	input.SIDs = slices.Clone(want.SIDs)
	body := encode(input, useDefault)
	got, gotDefault, err := DecodeUse(body)
	if err != nil {
		ht.Fatalf("decode %s: %v", canonical, err)
	}
	if !reflect.DeepEqual(got, want) || gotDefault != useDefault {
		ht.Fatalf("decoded %s as %+v, default %t, want %+v, default %t", canonical, got, gotDefault, want, useDefault)
	}
	encode(got, gotDefault)
}
