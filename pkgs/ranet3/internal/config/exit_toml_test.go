// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func decodeExitTOML(body string) (exitchoice.File, error) {
	var file exitchoice.File
	metadata, err := toml.Decode(body, &file)
	if err != nil {
		return file, err
	}
	if keys := metadata.Undecoded(); len(keys) != 0 {
		return file, fmt.Errorf("undecoded keys %v", keys)
	}
	var written map[string]any
	if _, err := toml.Decode(body, &written); err != nil {
		return file, err
	}
	return file, exactKeys(written, reflect.TypeFor[exitchoice.File](), "")
}

func TestExitTOML(t *testing.T) {
	var empty strings.Builder
	if err := toml.NewEncoder(&empty).Encode(exitchoice.File{}); err != nil {
		t.Fatal(err)
	}
	if empty.Len() != 0 {
		t.Errorf("encoded zero file as %q, want no settings", empty.String())
	}

	addr := func(suffix byte) schema.Addr {
		return schema.AddrFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix}))
	}
	first, last := addr(2), addr(1)
	paths := fmt.Sprintf(`[paths]
"Main.v6" = [%q, %q]
"main.v6" = [%q]`, first.Addr, last.Addr, last.Addr)
	wantPaths := map[string][]schema.Addr{
		"Main.v6": {first, last},
		"main.v6": {last},
	}
	c := new(Config)
	c.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(len(wantPaths["Main.v6"])))
	c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0).Addr, 122)}}
	c.Cap.Segment = &srv6.Segments{
		Source: addr(4),
		Local:  []srv6.Segment{{SID: addr(3), Behavior: srv6.BehaviorEnd}},
	}
	check := func(t *testing.T, body string, want exitchoice.File) error {
		t.Helper()
		file, err := decodeExitTOML(body)
		if err != nil {
			t.Fatalf("decode %q: %v", body, err)
		}
		if !reflect.DeepEqual(file, want) {
			t.Fatalf("decoded %q as %+v, want %+v", body, file, want)
		}
		return c.checkExitFile(&file)
	}

	for _, tt := range []struct {
		name    string
		body    string
		def     *string
		nameErr string
	}{
		{"absent default", paths, nil, ""},
		{"named default", "default = \"Main.v6\"\n" + paths, new("Main.v6"), ""},
		{"empty default", "default = \"\"\n" + paths, new(""), `default ""`},
		{"undefined default", "default = \"MAIN.v6\"\n" + paths, new("MAIN.v6"), `default "MAIN.v6": undefined path`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := check(t, tt.body, exitchoice.File{Paths: wantPaths, Default: tt.def})
			if tt.nameErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.nameErr) {
				t.Errorf("checkExitFile returned %v, want error containing %q", err, tt.nameErr)
			}
		})
	}

	t.Run("all fields", func(t *testing.T) {
		body := `default = "Main.v6"
forward = ["z*", "a?"]
inbound = ["8000-8009/udp", "443/tcp"]
lan = ["2001:db8:2::/64", "192.0.2.128/25"]
fallback = "none"
` + paths
		all := exitchoice.File{
			Paths:    wantPaths,
			Default:  new("Main.v6"),
			Forward:  []string{"z*", "a?"},
			Inbound:  []string{"8000-8009/udp", "443/tcp"},
			LAN:      []schema.Prefix{schema.MustPrefix("2001:db8:2::/64"), schema.MustPrefix("192.0.2.128/25")},
			Fallback: new("none"),
		}
		var encoded strings.Builder
		if err := toml.NewEncoder(&encoded).Encode(all); err != nil {
			t.Fatal(err)
		}
		fields := func(body string) map[string]any {
			t.Helper()
			var written map[string]any
			if _, err := toml.Decode(body, &written); err != nil {
				t.Fatal(err)
			}
			return written
		}
		if !reflect.DeepEqual(fields(encoded.String()), fields(body)) {
			t.Errorf("encoded File as %q, want fields from %q", encoded.String(), body)
		}
		for _, input := range []string{body, encoded.String()} {
			if err := check(t, input, all); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("omitted fallback", func(t *testing.T) {
		if err := check(t, `inbound = ["443/tcp"]`, exitchoice.File{Inbound: []string{"443/tcp"}}); err != nil {
			t.Fatal(err)
		}
	})
	for _, fallback := range []string{"none", "uplink"} {
		t.Run("empty lists with "+fallback, func(t *testing.T) {
			body := fmt.Sprintf(`default = "auto"
forward = []
inbound = []
lan = []
fallback = %q`, fallback)
			if err := check(t, body, exitchoice.File{
				Default:  new("auto"),
				Forward:  []string{},
				Inbound:  []string{},
				LAN:      []schema.Prefix{},
				Fallback: new(fallback),
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, tt := range []struct {
		fallback string
		wantErr  string
	}{
		{"", "cap.exit: fallback is empty"},
		{" None ", `kernel: cap.exit fallback " None " is neither "uplink" nor "none"`},
	} {
		body := fmt.Sprintf("fallback = %q", tt.fallback)
		err := check(t, body, exitchoice.File{Fallback: new(tt.fallback)})
		if err == nil || err.Error() != tt.wantErr {
			t.Errorf("checkExitFile for %q returned %v, want %q", body, err, tt.wantErr)
		}
	}

	for _, body := range []string{
		`Fallback = "uplink"`,
		`Fallback = "uplink"
fallback = "none"`,
		`fallback = "none"
Fallback = "uplink"`,
	} {
		const want = `unknown field "Fallback"`
		if _, err := decodeExitTOML(body); err == nil || err.Error() != want {
			t.Errorf("decode %q returned %v, want %q", body, err, want)
		}
	}

	for _, body := range []string{
		`default =`,
		`default = 1`,
		`default = ["auto"]`,
		`paths = 1`,
		fmt.Sprintf(`paths.Main = %q`, first.Addr),
		`Default = "auto"`,
		fmt.Sprintf(`Paths.Main = [%q]`, first.Addr),
		fmt.Sprintf(`route = [%q]`, first.Addr),
		`Forward = ["z*"]`,
		`Inbound = ["443/tcp"]`,
		`LAN = ["2001:db8:2::/64"]`,
		`paths =`,
		`forward =`,
		`inbound =`,
		`lan =`,
		`fallback =`,
		`forward = "z*"`,
		`inbound = "443/tcp"`,
		`lan = "2001:db8:2::/64"`,
		`forward = [7]`,
		`inbound = [443]`,
		`lan = [7]`,
		`fallback = 1`,
		`fallback = ["none"]`,
		`default = "auto"
default = "auto"`,
		paths + "\n[paths]",
		`forward = ["z*"]
forward = ["a?"]`,
		`inbound = ["8000-8009/udp"]
inbound = ["443/tcp"]`,
		`lan = ["2001:db8:2::/64"]
lan = ["192.0.2.128/25"]`,
		`fallback = "none"
fallback = "uplink"`,
	} {
		if _, err := decodeExitTOML(body); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}
