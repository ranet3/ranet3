// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package exitchoice

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestDecodeUseChoices(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var previous, previousWant Choice
		check := func(raw string, want Choice, wantDefault bool) {
			// each result owns its SIDs even for identical requests
			for range 2 {
				body := []byte(raw)
				got, useDefault, err := DecodeUse(body)
				if string(body) != raw {
					ht.Fatalf("DecodeUse changed its input %q", raw)
				}
				if err != nil || useDefault != wantDefault || !reflect.DeepEqual(got, want) {
					ht.Fatalf("DecodeUse(%q) = (%+v, %t, %v), want (%+v, %t, nil)", raw, got, useDefault, err, want, wantDefault)
				}
				if !reflect.DeepEqual(previous, previousWant) {
					ht.Fatalf("DecodeUse(%q) changed the previous choice", raw)
				}
				clear(body)
				if !reflect.DeepEqual(got, want) {
					ht.Fatalf("choice for %q retained the input", raw)
				}
				clear(previous.SIDs)
				if !reflect.DeepEqual(got, want) {
					ht.Fatalf("choice for %q shares SIDs with the previous choice", raw)
				}
				previous, previousWant = got, want
			}
		}

		check(`{"exit":"auto"}`, Choice{Kind: "auto"}, false)
		check(`{"exit":"default"}`, Choice{}, true)
		check(`{"exit":"clear"}`, Choice{Kind: "path", Name: "clear"}, false)
		check(`{"exit":"Clear"}`, Choice{Kind: "path", Name: "Clear"}, false)
		check(`{"ex\u0069t":"\u0041uto"}`, Choice{Kind: "path", Name: "Auto"}, false)
		check(`{"exit":"Default"}`, Choice{Kind: "path", Name: "Default"}, false)

		const first = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		const rest = first + "abcdefghijklmnopqrstuvwxyz._-"
		name := make([]byte, maxNameBytes)
		name[0] = first[hegel.Draw(ht, hegel.Integers(0, len(first)-1))]
		for i := 1; i < len(name); i++ {
			name[i] = rest[hegel.Draw(ht, hegel.Integers(0, len(rest)-1))]
		}
		length := hegel.Draw(ht, hegel.Integers(2, maxNameBytes-1))
		for _, n := range []int{1, length, maxNameBytes} {
			path := string(name[:n])
			check(`{"exit":"`+path+`"}`, Choice{Kind: "path", Name: path}, false)
		}

		a := netip.MustParseAddr("2001:db8::1")
		b := netip.MustParseAddr("2001:db8::2")
		check(`{"sids":["2001:db8::2","2001:db8::1"]}`, Choice{Kind: "list", SIDs: []netip.Addr{b, a}}, false)
		check(`{"s\u0069ds":["2001:db8::1","2001:db8::\u0032"]}`, Choice{Kind: "list", SIDs: []netip.Addr{a, b}}, false)

		count := hegel.Draw(ht, hegel.Integers(2, srv6.MaxSegments-1))
		for _, n := range []int{1, count, srv6.MaxSegments} {
			sids := make([]netip.Addr, n)
			text := make([]string, n)
			for i := range sids {
				addr := [16]byte{0x20, 0x01, 0x0d, 0xb8}
				addr[5] = byte(n - i)
				addr[15] = byte(hegel.Draw(ht, hegel.Integers(0, 255)))
				sids[i] = netip.AddrFrom16(addr)
				text[i] = sids[i].String()
			}
			check(`{"sids":["`+strings.Join(text, `","`)+`"]}`, Choice{Kind: "list", SIDs: sids}, false)
		}
	})
}
