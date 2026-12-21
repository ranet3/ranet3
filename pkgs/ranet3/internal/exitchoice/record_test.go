// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestRecord(t *testing.T) {
	checkRecord(t, Choice{Kind: "path", Name: "Auto"},
		time.Date(2024, time.March, 1, 0, 30, 0, 100000000, time.FixedZone("", 3600)),
		`{"version":1,"kind":"path","name":"Auto","at":"2024-02-29T23:30:00.1Z"}`)

	sids := recordTestSIDs(2)
	checkRecord(t, Choice{Kind: "list", SIDs: sids},
		time.Date(2024, time.January, 2, 3, 4, 5, 123456789, time.UTC),
		`{"version":1,"kind":"list","sids":["`+sids[0].String()+`","`+sids[1].String()+`"],"at":"2024-01-02T03:04:05.123456789Z"}`)

	checkRecord(t, Choice{Kind: "auto"},
		time.Date(-1, time.December, 31, 23, 0, 0, 0, time.FixedZone("", -3600)),
		`{"version":1,"kind":"auto","at":"0000-01-01T00:00:00Z"}`)
	checkRecord(t, Choice{Kind: "clear"},
		time.Date(10000, time.January, 1, 0, 59, 59, 999999999, time.FixedZone("", 3600)),
		`{"version":1,"kind":"clear","at":"9999-12-31T23:59:59.999999999Z"}`)
}

func TestRecordLimits(t *testing.T) {
	at := time.Time{}.Add(time.Nanosecond)
	name := strings.Repeat("Z", maxNameBytes)
	checkRecord(t, Choice{Kind: "path", Name: name}, at,
		`{"version":1,"kind":"path","name":"`+name+`","at":"0001-01-01T00:00:00.000000001Z"}`)

	sids := recordTestSIDs(srv6.MaxSegments)
	for _, list := range [][]netip.Addr{sids[:1], sids} {
		text := make([]string, len(list))
		for i, sid := range list {
			text[i] = sid.String()
		}
		checkRecord(t, Choice{Kind: "list", SIDs: list}, at,
			`{"version":1,"kind":"list","sids":["`+strings.Join(text, `","`)+`"],"at":"0001-01-01T00:00:00.000000001Z"}`)
	}
}

func checkRecord(t *testing.T, want Choice, at time.Time, wire string) {
	t.Helper()
	input := want
	input.SIDs = slices.Clone(want.SIDs)
	raw, err := encodeRecord(input, at)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(input.SIDs, want.SIDs) {
		t.Fatal("encodeRecord changed the input SIDs")
	}
	clear(input.SIDs)
	if string(raw) != wire {
		t.Fatalf("encodeRecord returned %q, want %q", raw, wire)
	}
	size := len(raw)
	for _, sid := range want.SIDs {
		// The record must fit even when every IPv6 group occupies four digits.
		size += 8*4 + 7 - len(sid.String())
	}
	if size >= recordWriteLimit {
		t.Fatalf("record can reach %d bytes, want fewer than %d", size, recordWriteLimit)
	}
	checkDecodedRecord(t, raw, want, at)
}

func TestDecodeRecordMemberOrder(t *testing.T) {
	at := time.Date(2024, time.January, 2, 3, 4, 5, 100000000, time.UTC)
	path := `{ "n\u0061me" : "A.1_-", "a\u0074":"2024-01-02T03:04:05.100000000Z",
		"\u006bind":"p\u0061th", "versio\u006e":1 }`
	checkDecodedRecord(t, []byte("\t"+path+"\r\n"), Choice{Kind: "path", Name: "A.1_-"}, at)

	sid := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	list := `{"at":"2024-01-02T03:04:05.1Z","s\u0069ds":["` + sid.String() + `"],"version":1,"kind":"list"}`
	raw := list + strings.Repeat(" ", maxRecordRead-len(list))
	checkDecodedRecord(t, []byte(raw), Choice{Kind: "list", SIDs: []netip.Addr{sid}}, at)
}

func checkDecodedRecord(t *testing.T, raw []byte, want Choice, at time.Time) {
	t.Helper()
	before := string(raw)
	got, saved, err := decodeRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(want.SIDs) != 0 {
		other, _, err := decodeRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		clear(other.SIDs)
	}
	if string(raw) != before {
		t.Fatal("decodeRecord changed the input bytes")
	}
	clear(raw)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decodeRecord returned %#v, want %#v", got, want)
	}
	if !saved.Equal(at) || saved.Location() != time.UTC {
		t.Fatalf("decodeRecord returned %v, want %v", saved, at.UTC())
	}
}

func TestEncodeRecordRejectsInvalidInput(t *testing.T) {
	at := time.Date(2024, time.January, 2, 3, 4, 5, 0, time.UTC)
	auto := Choice{Kind: "auto"}
	sids := recordTestSIDs(srv6.MaxSegments + 1)
	for _, tt := range []struct {
		name   string
		choice Choice
		at     time.Time
	}{
		{"missing kind", Choice{}, at},
		{"unknown kind", Choice{Kind: "other-kind"}, at},
		{"missing name", Choice{Kind: "path"}, at},
		{"invalid name", Choice{Kind: "path", Name: "bad/name"}, at},
		{"reserved name", Choice{Kind: "path", Name: "direct"}, at},
		{"long name", Choice{Kind: "path", Name: strings.Repeat("Z", maxNameBytes+1)}, at},
		{"path with empty sids", Choice{Kind: "path", Name: "P", SIDs: []netip.Addr{}}, at},
		{"path with sids", Choice{Kind: "path", Name: "P", SIDs: sids[:1]}, at},
		{"auto with name", Choice{Kind: "auto", Name: "P"}, at},
		{"auto with empty sids", Choice{Kind: "auto", SIDs: []netip.Addr{}}, at},
		{"auto with sids", Choice{Kind: "auto", SIDs: sids[:1]}, at},
		{"clear with name", Choice{Kind: "clear", Name: "P"}, at},
		{"clear with empty sids", Choice{Kind: "clear", SIDs: []netip.Addr{}}, at},
		{"clear with sids", Choice{Kind: "clear", SIDs: sids[:1]}, at},
		{"list with name", Choice{Kind: "list", Name: "P", SIDs: sids[:1]}, at},
		{"nil list", Choice{Kind: "list"}, at},
		{"empty list", Choice{Kind: "list", SIDs: []netip.Addr{}}, at},
		{"long list", Choice{Kind: "list", SIDs: sids}, at},
		{"duplicate sid", Choice{Kind: "list", SIDs: []netip.Addr{sids[0], sids[1], sids[0]}}, at},
		{"unusable sid", Choice{Kind: "list", SIDs: []netip.Addr{netip.IPv6Loopback()}}, at},
		{"zoned sid", Choice{Kind: "list", SIDs: []netip.Addr{sids[0].WithZone("zone")}}, at},
		{"zero time", auto, time.Time{}},
		{"before year zero", auto, time.Date(0, time.January, 1, 0, 0, 0, 0, time.FixedZone("", 3600))},
		{"after year 9999", auto, time.Date(9999, time.December, 31, 23, 0, 0, 0, time.FixedZone("", -3600))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.choice
			input.SIDs = slices.Clone(tt.choice.SIDs)
			raw, err := encodeRecord(input, tt.at)
			if err == nil || raw != nil {
				t.Fatalf("encodeRecord returned %q, %v, want nil and an error", raw, err)
			}
			if !slices.Equal(input.SIDs, tt.choice.SIDs) {
				t.Fatal("encodeRecord changed the input SIDs")
			}
			values := []string{"other-kind", "bad/name", sids[0].String(), tt.at.UTC().Format(time.RFC3339Nano)}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				for _, value := range values {
					if strings.Contains(cause.Error(), value) {
						t.Fatal("encodeRecord error contains record data")
					}
				}
			}
		})
	}
}

func recordTestSIDs(n int) []netip.Addr {
	sids := make([]netip.Addr, n)
	for i := range sids {
		sids[i] = netip.AddrFrom16([16]byte{
			0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0xef, 0x01,
			0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, byte(n - i),
		})
	}
	return sids
}
