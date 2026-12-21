// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestSIDArrayLimit(t *testing.T) {
	sids := recordTestSIDs(srv6.MaxSegments)
	items := make([]string, len(sids))
	for i, sid := range sids {
		items[i] = fmt.Sprintf("%q", sid.String())
	}
	start := `[` + strings.Join(items[:len(items)-1], ",") + ","
	last := items[len(items)-1]
	extra := "," + last
	count := fmt.Sprintf("sids must contain 1 to %d addresses", srv6.MaxSegments)
	field := fmt.Sprintf("sids[%d]", srv6.MaxSegments)
	for _, tc := range []struct{ name, last, extra, want string }{
		{"maximum", last, "", ""},
		{"malformed excess", last, `,!`, count},
		{"invalid excess SID", last, `,"excess7"`, count},
		{"non-string", `null`, extra, field + ": expected a string"},
		{"invalid Unicode", `"segment7\ud800"`, extra, field + ": invalid Unicode or replacement character"},
		{"malformed SID", `"segment7"`, extra, field + " must be a canonical address without a zone"},
		{"unusable SID", `"192.0.2.1"`, extra, field + " is not a usable IPv6 segment address"},
		{"repeated SID", items[0], extra, field + " duplicates sids[1]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := start + tc.last
			array := prefix + tc.extra + "]"
			record := `{"version":1,"kind":"list","sids":` + array + `,"at":"2037-02-03T04:05:06Z"}`
			dec := json.NewDecoder(strings.NewReader(array))
			got, err := readSIDs(dec)
			use, useDefault, useErr := DecodeUse([]byte(`{"sids":` + array + `}`))
			if tc.want == "" {
				if err != nil || !slices.Equal(got, sids) || dec.InputOffset() != int64(len(array)) {
					t.Errorf("readSIDs returned %v, %v at offset %d, want %v, nil at %d", got, err, dec.InputOffset(), sids, len(array))
				}
				want := Choice{Kind: "list", SIDs: sids}
				if useErr != nil || useDefault || !reflect.DeepEqual(use, want) {
					t.Errorf("DecodeUse returned %#v, %t, %v, want %#v, false, nil", use, useDefault, useErr, want)
				}
				checkRecord(t, want, time.Date(2037, time.February, 3, 4, 5, 6, 0, time.UTC), record)
				return
			}

			if offset := dec.InputOffset(); offset != int64(len(prefix)) {
				t.Errorf("readSIDs stopped at offset %d, want %d before the excess SID", offset, len(prefix))
			}
			if got != nil {
				t.Error("readSIDs returned a partial list")
			}
			if useDefault || !reflect.DeepEqual(use, Choice{}) {
				t.Error("DecodeUse returned a choice on error")
			}
			saved, at, recordErr := decodeRecord([]byte(record))
			if at != (time.Time{}) || !reflect.DeepEqual(saved, Choice{}) {
				t.Error("decodeRecord returned a choice or timestamp on error")
			}
			checkSIDError(t, "readSIDs", err, tc.want)
			checkSIDError(t, "DecodeUse", useErr, tc.want)
			checkSIDError(t, "decodeRecord", recordErr, tc.want)
		})
	}
}

func checkSIDError(t *testing.T, source string, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Errorf("%s error = %v, want %q", source, err, want)
	}
	for ; err != nil; err = errors.Unwrap(err) {
		for _, value := range []string{"db8", "segment7", "192.0.2.1", "excess7", "2037-", "list", "null", "!"} {
			if strings.Contains(err.Error(), value) {
				t.Fatalf("%s disclosed input data in an error", source)
			}
		}
	}
}
