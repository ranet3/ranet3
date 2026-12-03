// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIPv6ScalarSpellingIsCanonical(t *testing.T) {
	for _, c := range []struct {
		name, written, canonical string
		parse                    func(string) error
		yaml, toml, json         string
	}{
		{
			name: "prefix case", written: "2001:DB8::7/64", canonical: "2001:db8::7/64",
			parse: func(s string) error { _, err := ParsePrefix(s); return err },
			yaml:  "prefix: 2001:DB8::7/64\n", toml: "prefix = \"2001:DB8::7/64\"\n", json: `{"prefix":"2001:DB8::7/64"}`,
		},
		{
			name: "prefix expanded", written: "2001:0db8:0:0:0:0:0:7/64", canonical: "2001:db8::7/64",
			parse: func(s string) error { _, err := ParsePrefix(s); return err },
			yaml:  "prefix: 2001:0db8:0:0:0:0:0:7/64\n", toml: "prefix = \"2001:0db8:0:0:0:0:0:7/64\"\n", json: `{"prefix":"2001:0db8:0:0:0:0:0:7/64"}`,
		},
		{
			name: "address case", written: "2001:DB8::1", canonical: "2001:db8::1",
			parse: func(s string) error { _, err := ParseAddr(s); return err },
			yaml:  "address: 2001:DB8::1\n", toml: "address = \"2001:DB8::1\"\n", json: `{"address":"2001:DB8::1"}`,
		},
		{
			name: "address expanded", written: "2001:0db8:0:0:0:0:0:1", canonical: "2001:db8::1",
			parse: func(s string) error { _, err := ParseAddr(s); return err },
			yaml:  "address: 2001:0db8:0:0:0:0:0:1\n", toml: "address = \"2001:0db8:0:0:0:0:0:1\"\n", json: `{"address":"2001:0db8:0:0:0:0:0:1"}`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.parse(c.written); err == nil || !strings.Contains(err.Error(), c.canonical) {
				t.Errorf("parse %q: %v, want refusal naming %q", c.written, err, c.canonical)
			}
			for name, decode := range map[string]func() error{
				"yaml": func() error { _, err := decodeYAML(t, c.yaml); return err },
				"toml": func() error { _, err := decodeTOML(t, c.toml); return err },
				"json": func() error { var h holder; return json.Unmarshal([]byte(c.json), &h) },
			} {
				if err := decode(); err == nil || !strings.Contains(err.Error(), c.canonical) {
					t.Errorf("%s loaded %q: %v, want refusal naming %q", name, c.written, err, c.canonical)
				}
			}
		})
	}
}

func TestCanonicalIPScalarsKeepTheirValue(t *testing.T) {
	for _, written := range []string{"2001:db8::7/64", "192.0.2.7/24"} {
		got, err := ParsePrefix(written)
		if err != nil || got.String() != written {
			t.Errorf("prefix %q: %v, %v", written, got, err)
		}
	}
	for _, written := range []string{"2001:db8::1", "192.0.2.7"} {
		got, err := ParseAddr(written)
		if err != nil || got.String() != written {
			t.Errorf("address %q: %v, %v", written, got, err)
		}
	}
}
