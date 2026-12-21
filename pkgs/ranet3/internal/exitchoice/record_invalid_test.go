// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"ranet3.com/pkgs/ranet3/srv6"
)

func rejectRecord(t *testing.T, name, raw string, hidden ...string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		c, at, err := decodeRecord([]byte(raw))
		if err == nil {
			t.Fatal("decodeRecord accepted an invalid record")
		}
		if c.Kind != "" || c.Name != "" || c.SIDs != nil {
			t.Error("decodeRecord returned a partial choice")
		}
		if at != (time.Time{}) {
			t.Error("decodeRecord returned a timestamp on error")
		}
		for ; err != nil; err = errors.Unwrap(err) {
			msg := err.Error()
			if msg == "" || !utf8.ValidString(msg) || strings.ContainsRune(msg, utf8.RuneError) {
				t.Fatal("decodeRecord returned an empty or malformed error")
			}
			for _, value := range hidden {
				if strings.Contains(msg, value) {
					t.Fatal("decodeRecord disclosed record data in an error")
				}
			}
		}
	})
}

func TestDecodeRecordRejectsInvalidJSON(t *testing.T) {
	path := `{"version":1,"kind":"path","name":"route7","at":"2037-02-03T04:05:06Z"}`
	rejectRecord(t, "empty", "")
	rejectRecord(t, "whitespace", " \t\r\n")
	rejectRecord(t, "null", `null`)
	rejectRecord(t, "array", `[`+path+`]`)
	rejectRecord(t, "truncated object", path[:len(path)-1])
	rejectRecord(t, "trailing object", path+"\n"+path, "route7", "2037-02-03")
	rejectRecord(t, "trailing null", path+` null`)
	rejectRecord(t, "trailing number", path+` 0`)
	rejectRecord(t, "trailing junk", path+` !`)
	rejectRecord(t, "one byte over limit", path+strings.Repeat(" ", maxRecordRead+1-len(path)))
}

func TestDecodeRecordRejectsInvalidMembers(t *testing.T) {
	at := `"at":"2037-02-03T04:05:06Z"`
	start := `{"version":1,`
	base := start + at + `,`
	auto := base + `"kind":"auto",`
	rejectRecord(t, "missing version", `{"kind":"auto",`+at+`}`)
	rejectRecord(t, "missing kind", start+at+`}`)
	rejectRecord(t, "missing at", start+`"kind":"auto"}`)
	rejectRecord(t, "null kind", base+`"kind":null}`)
	rejectRecord(t, "numeric kind", base+`"kind":1}`)
	rejectRecord(t, "empty kind", base+`"kind":""}`)
	rejectRecord(t, "unknown kind", base+`"kind":"mode7"}`, "mode7")
	rejectRecord(t, "kind value case", base+`"kind":"Auto"}`)
	rejectRecord(t, "unknown field", auto+`"extra7":"value7"}`, "extra7", "value7")
	rejectRecord(t, "escaped unknown field", auto+`"\u0065xtra7":null}`, "xtra7")
	rejectRecord(t, "duplicate version", auto+`"version":1}`)
	rejectRecord(t, "duplicate kind", base+`"kind":"clear","kind":"auto"}`)
	rejectRecord(t, "duplicate after null", base+`"kind":null,"kind":"auto"}`)
	rejectRecord(t, "escaped version", auto+`"\u0076ersion":1}`)
	rejectRecord(t, "escaped kind", base+`"k\u0069nd":"auto","kind":"auto"}`)
	rejectRecord(t, "escaped at", auto+`"a\u0074":"2037-02-03T04:05:06Z"}`)
	rejectRecord(t, "escaped name", base+`"name":"x","kind":"path","n\u0061me":"x"}`)
	rejectRecord(t, "version case", `{"Version":1,"kind":"auto",`+at+`}`)
	rejectRecord(t, "kind case", base+`"KIND":"auto"}`)
	rejectRecord(t, "at case", start+`"kind":"clear","At":"2037-02-03T04:05:06Z"}`)
	rejectRecord(t, "name case", base+`"kind":"path","Name":"x"}`)
	rejectRecord(t, "duplicate case variant", auto+`"kINd":"auto"}`, "kINd")
	rejectRecord(t, "escaped case variant", auto+`"\u004bind":"auto"}`)
	rejectRecord(t, "Unicode case variant", base+`"`+"\u212a"+`ind":"auto"}`)
	rejectRecord(t, "invalid UTF-8 key", auto+`"k`+"\xff"+`ind":"auto"}`)
	rejectRecord(t, "surrogate key", auto+`"k\ud800ind":1}`)
}

func TestDecodeRecordRejectsInvalidVersion(t *testing.T) {
	for _, tc := range []struct{ name, token string }{
		{"null", `null`},
		{"string", `"1"`},
		{"boolean", `true`},
		{"zero", `0`},
		{"negative", `-1`},
		{"future", `2`},
		{"leading zero", `01`},
		{"decimal", `1.0`},
		{"exponent", `1e0`},
		{"rounded", `1.00000000000000001`},
		{"integer overflow", `18446744073709551617`},
		{"exponent overflow", `1e999`},
	} {
		raw := `{"kind":"auto","at":"2037-02-03T04:05:06Z","version":` + tc.token + `}`
		rejectRecord(t, tc.name, raw, "18446744073709551617", "1e999")
	}
}

func TestDecodeRecordRejectsInvalidTime(t *testing.T) {
	start := `{"version":1,"kind":"path","name":"route7","at":`
	rejectRecord(t, "null", start+`null}`)
	rejectRecord(t, "number", start+`0}`)
	for _, tc := range []struct{ name, stamp string }{
		{"empty", ""},
		{"zero", "0001-01-01T00:00:00Z"},
		{"fractional zero", "0001-01-01T00:00:00.000000000Z"},
		{"long year", "10000-02-03T04:05:06Z"},
		{"invalid date", "2037-02-29T04:05:06Z"},
		{"lowercase separator", "2037-02-03t04:05:06Z"},
		{"short hour", "2037-02-03T4:05:06Z"},
		{"hour overflow", "2037-02-03T24:05:06Z"},
		{"minute overflow", "2037-02-03T04:60:06Z"},
		{"second overflow", "2037-02-03T04:05:60Z"},
		{"empty fraction", "2037-02-03T04:05:06.Z"},
		{"long fraction", "2037-02-03T04:05:06.1234567890Z"},
		{"comma", "2037-02-03T04:05:06,1Z"},
		{"missing zone", "2037-02-03T04:05:06"},
		{"lowercase zone", "2037-02-03T04:05:06z"},
		{"zero offset", "2037-02-03T04:05:06+00:00"},
		{"negative zero offset", "2037-02-03T04:05:06-00:00"},
		{"offset", "2037-02-03T04:05:06+01:00"},
		{"trailing data", "2037-02-03T04:05:06Zextra7"},
	} {
		rejectRecord(t, tc.name, start+`"`+tc.stamp+`"}`, "route7", "2037-", "0001-", "extra7")
	}
}

func TestDecodeRecordUnicodeError(t *testing.T) {
	for _, value := range []string{"\xff", `\ud800`, `\ufffd`} {
		for _, tc := range []struct{ field, input string }{
			{"name", `{"name":"` + value + `"}`},
			{"at", `{"at":"` + value + `"}`},
			{"kind", `{"kind":"` + value + `"}`},
			{"sids[2]", `{"sids":["` + netip.IPv6Loopback().String() + `","` + value + `"]}`},
			{"record key", `{"` + value + `":0}`},
		} {
			_, _, err := decodeRecord([]byte(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.field+": invalid Unicode") {
				t.Errorf("decodeRecord(%q) error = %v, want Unicode error at %s", tc.input, err, tc.field)
			}
		}
	}
}

func TestDecodeRecordRejectsInvalidName(t *testing.T) {
	path := `{"version":1,"kind":"path","at":"2037-02-03T04:05:06Z"`
	name := path + `,"name":`
	rejectRecord(t, "missing", path+`}`)
	rejectRecord(t, "null", name+`null}`)
	rejectRecord(t, "number", name+`1}`)
	rejectRecord(t, "empty", name+`""}`)
	rejectRecord(t, "reserved", name+`"default"}`)
	rejectRecord(t, "leading dot", name+`".route7"}`, "route7")
	rejectRecord(t, "bad character", name+`"route7/part"}`, "route7")
	rejectRecord(t, "too long", name+`"`+strings.Repeat("x", maxNameBytes+1)+`"}`)
	rejectRecord(t, "raw Unicode", name+`"x`+"\u00e9"+`"}`)
	rejectRecord(t, "invalid UTF-8", name+`"x`+"\xff"+`"}`)
	rejectRecord(t, "truncated UTF-8", name+`"x`+"\xe2\x82"+`"}`)
	rejectRecord(t, "UTF-8 surrogate", name+`"x`+"\xed\xa0\x80"+`"}`)
	rejectRecord(t, "high surrogate", name+`"x\ud800"}`)
	rejectRecord(t, "low surrogate", name+`"x\udfff"}`)
	rejectRecord(t, "reversed pair", name+`"x\udc00\ud800"}`)
}

func TestDecodeRecordRejectsInvalidSIDs(t *testing.T) {
	base := `{"at":"2037-02-03T04:05:06Z","version":1,`
	list := base + `"kind":"list"`
	sids := list + `,"sids":`
	items := make([]string, srv6.MaxSegments+1)
	for i := range items {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i + 1)})
		items[i] = addr.String()
	}
	first, second := items[0], items[1]
	v4 := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	rejectRecord(t, "missing", list+`}`)
	rejectRecord(t, "null", sids+`null}`)
	rejectRecord(t, "scalar", sids+`"`+first+`"}`)
	rejectRecord(t, "empty", sids+`[]}`)
	rejectRecord(t, "null item", sids+`["`+first+`",null]}`)
	rejectRecord(t, "numeric item", sids+`["`+first+`",1]}`)
	rejectRecord(t, "empty item", sids+`[""]}`)
	rejectRecord(t, "malformed item", sids+`["`+first+`","segment7"]}`, "segment7", "db8")
	rejectRecord(t, "noncanonical", sids+`["`+strings.ToUpper(first)+`"]}`, "DB8", "db8")
	rejectRecord(t, "zone", sids+`["`+first+`%zone7"]}`, "zone7", "db8")
	rejectRecord(t, "IPv4", sids+`["`+v4.String()+`"]}`, v4.String())
	rejectRecord(t, "mapped", sids+`["`+netip.AddrFrom16(v4.As16()).String()+`"]}`, v4.String())
	rejectRecord(t, "loopback", sids+`["`+netip.IPv6Loopback().String()+`"]}`)
	rejectRecord(t, "repeated SID", sids+`["`+second+`","`+first+`","`+second+`"]}`, "db8")
	rejectRecord(t, "too many", sids+`["`+strings.Join(items, `","`)+`"]}`, "db8")
	rejectRecord(t, "unknown list", list+`,"segments":["`+first+`"]}`)
	rejectRecord(t, "case variant", list+`,"SIDs":["`+first+`"]}`)
	rejectRecord(t, "escaped duplicate", sids+`["`+first+`"],"sid\u0073":["`+second+`"]}`)
	rejectRecord(t, "late error", sids+`["`+second+`","`+first+`"],"extra7":true}`, "extra7", "db8", "2037-")
}

func TestDecodeRecordRejectsForbiddenFields(t *testing.T) {
	base := `{"version":1,"at":"2037-02-03T04:05:06Z",`
	addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	sids := `"sids":["` + addr.String() + `"]`
	for _, kind := range []string{"auto", "clear"} {
		field := `"kind":"` + kind + `"`
		rejectRecord(t, kind+"/empty name", base+field+`,"name":""}`)
		rejectRecord(t, kind+"/null name", base+`"name":null,`+field+`}`)
		rejectRecord(t, kind+"/name", base+`"name":"route7",`+field+`}`, "route7")
		rejectRecord(t, kind+"/empty sids", base+field+`,"sids":[]}`)
		rejectRecord(t, kind+"/null sids", base+`"sids":null,`+field+`}`)
		rejectRecord(t, kind+"/sids", base+sids+`,`+field+`}`, "db8")
	}
	path := `"kind":"path","name":"route7"`
	list := `"kind":"list",` + sids
	rejectRecord(t, "path/empty sids", base+path+`,"sids":[]}`)
	rejectRecord(t, "path/null sids", base+`"sids":null,`+path+`}`)
	rejectRecord(t, "path/sids", base+sids+`,`+path+`}`, "route7", "db8")
	rejectRecord(t, "list/empty name", base+list+`,"name":""}`)
	rejectRecord(t, "list/null name", base+`"name":null,`+list+`}`)
	rejectRecord(t, "list/name", base+`"name":"route7",`+list+`}`, "route7", "db8")
}
