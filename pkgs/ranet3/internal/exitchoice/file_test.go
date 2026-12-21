// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestFileJSON(t *testing.T) {
	addr := func(suffix byte) schema.Addr {
		return schema.AddrFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix}))
	}
	first, last := addr(2), addr(1)
	paths := map[string][]schema.Addr{
		"Main":      {first, last},
		"main":      {last},
		"spare.one": {first},
	}
	wirePaths := map[string]any{
		"Main":      []any{first.Addr.String(), last.Addr.String()},
		"main":      []any{last.Addr.String()},
		"spare.one": []any{first.Addr.String()},
	}

	for _, tt := range []struct {
		name string
		file File
		want map[string]any
	}{
		{"zero", File{}, map[string]any{}},
		{"empty default", File{Default: new("")}, map[string]any{"default": ""}},
		{
			"named paths",
			File{Paths: paths, Default: new("Main")},
			map[string]any{"paths": wirePaths, "default": "Main"},
		},
		{"omitted fallback", File{Forward: []string{"z*"}}, map[string]any{"forward": []any{"z*"}}},
		{"empty fallback", File{Fallback: new("")}, map[string]any{"fallback": ""}},
		{"uplink", File{Fallback: new("uplink")}, map[string]any{"fallback": "uplink"}},
		{"verbatim fallback", File{Fallback: new(" None ")}, map[string]any{"fallback": " None "}},
		{
			"all fields",
			File{
				Paths:    paths,
				Default:  new("Main"),
				Forward:  []string{"z*", "a?"},
				Inbound:  []string{"8000-8009/udp", "443/tcp"},
				LAN:      []schema.Prefix{schema.MustPrefix("2001:db8:2::/64"), schema.MustPrefix("192.0.2.128/25")},
				Fallback: new("none"),
			},
			map[string]any{
				"paths":    wirePaths,
				"default":  "Main",
				"forward":  []any{"z*", "a?"},
				"inbound":  []any{"8000-8009/udp", "443/tcp"},
				"lan":      []any{"2001:db8:2::/64", "192.0.2.128/25"},
				"fallback": "none",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.file)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("encoded File as %s, want %v", data, tt.want)
			}
			var decoded File
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded, tt.file) {
				t.Errorf("decoded %s as %+v, want %+v", data, decoded, tt.file)
			}
		})
	}
}
