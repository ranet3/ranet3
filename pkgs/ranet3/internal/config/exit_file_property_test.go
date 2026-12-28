// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitFileRoundTrip(t *testing.T) {
	encodeTOML := func(v any) ([]byte, error) {
		var buf bytes.Buffer
		err := toml.NewEncoder(&buf).Encode(v)
		return buf.Bytes(), err
	}
	parseTOML := func(body []byte, v any) error {
		_, err := toml.Decode(string(body), v)
		return err
	}
	readYAML := func(body string) (exitchoice.File, error) {
		var file exitchoice.File
		err := decodeExitYAML(body, &file)
		return file, err
	}
	readJSON := func(body string) (exitchoice.File, error) {
		var file exitchoice.File
		err := json.Unmarshal([]byte(body), &file)
		return file, err
	}
	codecs := []struct {
		name   string
		encode func(any) ([]byte, error)
		parse  func([]byte, any) error
		decode func(string) (exitchoice.File, error)
	}{
		{"YAML", yaml.Marshal, yaml.Unmarshal, readYAML},
		{"TOML", encodeTOML, parseTOML, decodeExitTOML},
		{"JSON", json.Marshal, json.Unmarshal, readJSON},
		{"JSON through YAML", json.Marshal, yaml.Unmarshal, readYAML},
	}

	// A string array can decode into either []any or []string.
	equalValue := func(got, want any) bool {
		if items, ok := got.([]any); ok {
			list, ok := want.([]string)
			return ok && slices.EqualFunc(items, list, func(item any, text string) bool { return item == text })
		}
		return reflect.DeepEqual(got, want)
	}

	pbt.Check(t, func(ht *hegel.T) {
		n := hegel.Draw(ht, pbt.Spanning(1, 9))
		link := fmt.Sprintf("z%d*", n)
		forward := []string{link, "a?"}
		inbound := []string{"8000-8009/udp", "443/tcp"}
		lan := []schema.Prefix{schema.MustPrefix("2001:db8:2::/64"), schema.MustPrefix("192.0.2.128/25")}

		for _, tt := range []struct {
			name    string
			file    exitchoice.File
			wire    map[string]any
			wantErr string
		}{
			{
				name: "empty lists and fallback",
				file: exitchoice.File{
					Forward:  []string{},
					Inbound:  []string{},
					LAN:      []schema.Prefix{},
					Fallback: new(""),
				},
				wire:    map[string]any{"fallback": ""},
				wantErr: "cap.exit: fallback is empty",
			},
			{
				name: "omitted fallback",
				file: exitchoice.File{Forward: forward, Inbound: inbound, LAN: lan},
				wire: map[string]any{
					"forward": []string{link, "a?"},
					"inbound": []string{"8000-8009/udp", "443/tcp"},
					"lan":     []string{"2001:db8:2::/64", "192.0.2.128/25"},
				},
			},
			{
				name:    "none",
				file:    exitchoice.File{LAN: lan, Fallback: new("none")},
				wire:    map[string]any{"lan": []string{"2001:db8:2::/64", "192.0.2.128/25"}, "fallback": "none"},
				wantErr: noneNeedsDefault,
			},
			{
				name: "uplink",
				file: exitchoice.File{Forward: forward, Fallback: new("uplink")},
				wire: map[string]any{"forward": []string{link, "a?"}, "fallback": "uplink"},
			},
			{
				name:    "invalid spelling",
				file:    exitchoice.File{Inbound: inbound, Fallback: new(" None ")},
				wire:    map[string]any{"inbound": []string{"8000-8009/udp", "443/tcp"}, "fallback": " None "},
				wantErr: "kernel: cap.exit fallback \" None \" is neither \"uplink\" nor \"none\"",
			},
		} {
			want := tt.file
			for _, codec := range codecs {
				label := codec.name + " " + tt.name
				input := exitchoice.File{
					Forward: slices.Clone(want.Forward),
					Inbound: slices.Clone(want.Inbound),
					LAN:     slices.Clone(want.LAN),
				}
				if want.Fallback != nil {
					input.Fallback = new(*want.Fallback)
				}
				body, err := codec.encode(input)
				if err != nil {
					ht.Fatalf("%s encode failed: %v", label, err)
				}
				var written map[string]any
				if err := codec.parse(body, &written); err != nil {
					ht.Fatalf("%s parse %q: %v", label, body, err)
				}
				if !maps.EqualFunc(written, tt.wire, equalValue) {
					ht.Fatalf("%s encoded %q as %#v, want %#v", label, body, written, tt.wire)
				}

				got, err := codec.decode(string(body))
				if err != nil {
					ht.Fatalf("%s decode %q: %v", label, body, err)
				}
				if got.Paths != nil || got.Default != nil {
					ht.Fatalf("%s decoded paths or a default from %q", label, body)
				}
				if (got.Fallback == nil) != (want.Fallback == nil) {
					ht.Fatalf("%s fallback is nil = %t, want %t", label, got.Fallback == nil, want.Fallback == nil)
				}
				if got.Fallback != nil && *got.Fallback != *want.Fallback {
					ht.Fatalf("%s fallback = %q, want %q", label, *got.Fallback, *want.Fallback)
				}
				if !slices.Equal(got.Forward, want.Forward) {
					ht.Fatalf("%s forward = %q, want %q", label, got.Forward, want.Forward)
				}
				if !slices.Equal(got.Inbound, want.Inbound) {
					ht.Fatalf("%s inbound = %q, want %q", label, got.Inbound, want.Inbound)
				}
				if !slices.Equal(got.LAN, want.LAN) {
					ht.Fatalf("%s lan = %v, want %v", label, got.LAN, want.LAN)
				}
				err = new(Config).checkExitFile(&got)
				if tt.wantErr == "" {
					if err != nil {
						ht.Fatalf("%s checkExitFile failed: %v", label, err)
					}
				} else if err == nil || err.Error() != tt.wantErr {
					ht.Fatalf("%s checkExitFile returned %v, want %q", label, err, tt.wantErr)
				}
			}
		}
	})
}
