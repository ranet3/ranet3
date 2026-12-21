// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package exitchoice

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestRecordCanonicalRoundTrip(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		seconds := int64(hegel.Draw(ht, hegel.Integers(-1_000_000_000, 2_000_000_000)))
		fraction := int64(hegel.Draw(ht, hegel.Integers(0, 999_999_999)))
		zone := time.FixedZone("", 90*60)
		check := func(c Choice, fields string) {
			for _, ns := range []int64{0, fraction, 999_999_999} {
				at := time.Unix(seconds, ns).In(zone)
				checkRecordRoundTrip(ht, c, at, fields)
			}
		}
		check(Choice{Kind: "auto"}, "")
		check(Choice{Kind: "clear"}, "")

		first := "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		rest := first + "abcdefghijklmnopqrstuvwxyz._-"
		name := make([]byte, maxNameBytes)
		name[0] = first[hegel.Draw(ht, hegel.Integers(0, len(first)-1))]
		for i := 1; i < len(name); i++ {
			name[i] = rest[hegel.Draw(ht, hegel.Integers(0, len(rest)-1))]
		}
		length := hegel.Draw(ht, hegel.Integers(2, maxNameBytes-1))
		for _, n := range []int{1, length, maxNameBytes} {
			path := string(name[:n])
			check(Choice{Kind: "path", Name: path}, `,"name":"`+path+`"`)
		}

		count := hegel.Draw(ht, hegel.Integers(2, srv6.MaxSegments-1))
		shift := hegel.Draw(ht, hegel.Integers(1, srv6.MaxSegments-1))
		for _, n := range []int{1, count, srv6.MaxSegments} {
			addr := [16]byte{0x20, 0x01, 0x0d, 0xb8}
			if n == srv6.MaxSegments {
				// Keep every group after the documentation prefix four digits wide.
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
			check(Choice{Kind: "list", SIDs: sids}, `,"sids":["`+strings.Join(text, `","`)+`"]`)
		}
	})
}

func checkRecordRoundTrip(ht *hegel.T, want Choice, at time.Time, fields string) {
	canonical := fmt.Sprintf(`{"version":1,"kind":%q%s,"at":%q}`, want.Kind, fields, at.UTC().Format(time.RFC3339Nano))
	input := want
	input.SIDs = slices.Clone(want.SIDs)
	raw, err := encodeRecord(input, at)
	if err != nil {
		ht.Fatalf("encode %s record: %v", want.Kind, err)
	}
	if !reflect.DeepEqual(input, want) {
		ht.Fatalf("encoding %s changed the choice", want.Kind)
	}
	if len(raw) >= recordWriteLimit || len(raw) > maxRecordRead {
		ht.Fatalf("%s record has %d bytes, want fewer than %d and at most %d", want.Kind, len(raw), recordWriteLimit, maxRecordRead)
	}
	if string(raw) != canonical {
		ht.Fatalf("encoded %s record %q, want %q", want.Kind, raw, canonical)
	}

	got, when, err := decodeRecord(raw)
	if err != nil {
		ht.Fatalf("decode %s record: %v", want.Kind, err)
	}
	if !reflect.DeepEqual(got, want) {
		ht.Fatalf("decoded choice %+v, want %+v", got, want)
	}
	if !when.Equal(at) || when.Location() != time.UTC {
		ht.Fatalf("decoded %s time %v, want %v", want.Kind, when, at.UTC())
	}
	again, err := encodeRecord(got, when)
	if err != nil {
		ht.Fatalf("re-encode %s record: %v", want.Kind, err)
	}
	if string(again) != canonical {
		ht.Fatalf("re-encoded %s record %q, want %q", want.Kind, again, canonical)
	}
}
