// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitPathNameSpellings(t *testing.T) {
	sid := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	pbt.Check(t, func(ht *hegel.T) {
		check := func(key, want string) {
			body := fmt.Sprintf("paths:\n  %s: [%q]\ndefault: auto\n", key, sid)
			var document yaml.Node
			if err := yaml.Unmarshal([]byte(body), &document); err != nil {
				ht.Fatalf("parse key %s: %v", key, err)
			}
			var file exitchoice.File
			if err := document.Decode(&file); err != nil {
				ht.Fatalf("decode key %s: %v", key, err)
			}
			err := fillBlocks(document.Content[0], reflect.ValueOf(&file).Elem(), "")
			if want == "" {
				if err == nil || !strings.Contains(err.Error(), "paths") || !strings.Contains(err.Error(), "null") {
					ht.Fatalf("fillBlocks for key %s returned %v, want a null path name error", key, err)
				}
				return
			}
			if err != nil {
				ht.Fatalf("fillBlocks for key %s: %v", key, err)
			}
			path := file.Paths[want]
			if len(file.Paths) != 1 || len(path) != 1 || path[0].Addr != sid {
				ht.Fatalf("key %s gave paths %v, want only %q with SID %s", key, file.Paths, want, sid)
			}
		}

		check("~", "")
		for _, name := range []string{"null", "Null", "NULL"} {
			check(name, "")
			check("!!str "+name, name)
			check("'"+name+"'", name)

			key := "\""
			for _, c := range name {
				spellings := []string{string(c), fmt.Sprintf("\\x%02x", c), fmt.Sprintf("\\u%04x", c)}
				key += spellings[hegel.Draw(ht, hegel.Integers(0, len(spellings)-1))]
			}
			key += "\""
			check(key, name)
			check("!!null "+key, "")
		}
	})
}

func TestExitMemberKeySpellings(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		gap := hegel.Draw(ht, hegel.Integers(0, 8))
		for _, tc := range []struct {
			key, value string
			want       exitchoice.File
		}{
			{"default", "auto", exitchoice.File{Default: new("auto")}},
			{"paths", "{A: []}", exitchoice.File{Paths: map[string][]schema.Addr{"A": {}}}},
			{"fallback", "none", exitchoice.File{Fallback: new("none")}},
			{"forward", "[A]", exitchoice.File{Forward: []string{"A"}}},
			{"inbound", "[443/tcp]", exitchoice.File{Inbound: []string{"443/tcp"}}},
			{"lan", "['192.0.2.128/25']", exitchoice.File{LAN: []schema.Prefix{schema.MustPrefix("192.0.2.128/25")}}},
		} {
			key := "\""
			for _, r := range tc.key {
				forms := []string{string(r), fmt.Sprintf("\\x%02x", r), fmt.Sprintf("\\u%04x", r)}
				key += forms[hegel.Draw(ht, hegel.Integers(0, len(forms)-1))]
			}
			key += "\""
			for _, tag := range []string{"", "!!merge "} {
				for _, member := range []string{tag + key, "*k "} {
					body := "anchor: &k " + tag + key + "\nexit:\n" + strings.Repeat("\n", gap) + "  " + member + ": " + tc.value
					var doc struct {
						Anchor string
						Exit   exitchoice.File
					}
					stage, err := exitYAMLStage(body, &doc)
					if tag == "" {
						if err != nil || doc.Anchor != tc.key || !reflect.DeepEqual(doc.Exit, tc.want) {
							ht.Fatalf("%q at %s gave %#v, %v, want %s and %#v", body, stage, doc, err, tc.key, tc.want)
						}
						continue
					}
					want := fmt.Sprintf("line %d: a merge key is refused, since toml and json have no spelling for one", 3+gap)
					if stage != "walk" || err == nil || err.Error() != want {
						ht.Fatalf("%q at %s returned %v, want walk error %q", body, stage, err, want)
					}
				}
			}
		}
	})
}
