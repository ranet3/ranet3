// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"
)

func TestTableDeclineOnReload(t *testing.T) {
	if (Table{}).decline {
		t.Fatal("the zero table declines learned defaults")
	}
	for _, tc := range []struct {
		name   string
		mode   *ExitMode
		writes bool
	}{
		{"off_to_none", nil, false},
		{"auto_to_held/none", &ExitMode{Fallback: FallbackNone}, true},
		{"auto_to_held/uplink", &ExitMode{Fallback: FallbackUplink}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			written := Table{Localize: true}
			before := written.WithMode(tc.mode)
			declined := before
			declined.decline = true
			after := declined
			after.decline = false

			declineStateCheck := func(table Table, want bool) {
				t.Helper()
				once := table.Normalized()
				for n, got := range []Table{table, once, once.Normalized()} {
					if got.decline != want {
						t.Errorf("after %d normalizations decline is %t, want %t", n, got.decline, want)
					}
					if mode := got.Mode(); !reflect.DeepEqual(mode, tc.mode) {
						t.Errorf("after %d normalizations mode is %+v, want %+v", n, mode, tc.mode)
					}
					if writes := got.writesFallback(); writes != tc.writes {
						t.Errorf("after %d normalizations writesFallback is %t, want %t", n, writes, tc.writes)
					}
				}
			}
			declineStateCheck(before, false)
			declineStateCheck(declined, true)
			declineStateCheck(after, false)

			if field := before.Unreloadable(declined); field != "" {
				t.Errorf("setting decline requires a restart for %q", field)
			}
			if field := declined.Unreloadable(after); field != "" {
				t.Errorf("clearing decline requires a restart for %q", field)
			}
			if !reflect.DeepEqual(written, Table{Localize: true}) {
				t.Errorf("the written table changed to %+v", written)
			}
		})
	}
}

func TestTableDeclineStaysPrivate(t *testing.T) {
	fields := []string{"mode", "path", "decline", "change"}
	for _, name := range fields {
		field, ok := reflect.TypeFor[Table]().FieldByName(name)
		if !ok || field.IsExported() || field.Tag != "" {
			t.Fatalf("%s must be private and have no configuration tags", name)
		}
	}
	decodeYAML := func(body string, dst *Table) error {
		decoder := yaml.NewDecoder(strings.NewReader(body))
		decoder.KnownFields(true)
		return decoder.Decode(dst)
	}
	written := Table{Localize: true}
	encode := func(table Table) (string, string, string) {
		t.Helper()
		j, err := json.Marshal(table)
		if err != nil {
			t.Fatal(err)
		}
		y, err := yaml.Marshal(table)
		if err != nil {
			t.Fatal(err)
		}
		var fromYAML Table
		if err := decodeYAML(string(y), &fromYAML); err != nil || !reflect.DeepEqual(fromYAML, written) {
			t.Errorf("YAML %q decoded as %+v with error %v, want the written table", y, fromYAML, err)
		}

		var buf strings.Builder
		if err := toml.NewEncoder(&buf).Encode(table); err != nil {
			t.Fatal(err)
		}
		var fromTOML Table
		metadata, err := toml.Decode(buf.String(), &fromTOML)
		if err != nil {
			t.Fatal(err)
		}
		if keys := metadata.Undecoded(); len(keys) != 0 || !reflect.DeepEqual(fromTOML, written) {
			t.Errorf("TOML %q decoded as %+v with unknown keys %v, want the written table", buf.String(), fromTOML, keys)
		}
		return string(j), string(y), buf.String()
	}
	plainJSON, plainYAML, plainTOML := encode(written)
	if plainJSON != `{"localize":true}` {
		t.Errorf("the written table encoded as %s, want only localize", plainJSON)
	}
	for _, name := range fields {
		if strings.Contains(plainYAML, name) || strings.Contains(plainTOML, name) {
			t.Errorf("%s appeared in YAML %q or TOML %q", name, plainYAML, plainTOML)
		}
	}

	mode := &ExitMode{
		Forward:  []string{"docker*"},
		Fallback: FallbackNone,
		Inbound:  []string{"443/tcp"},
	}
	if err := json.Unmarshal([]byte(`["198.51.100.0/24"]`), &mode.LAN); err != nil {
		t.Fatal(err)
	}
	if err := mode.Validate(); err != nil {
		t.Fatal(err)
	}
	source := netip.MustParseAddr("3fff::1")
	sids := []netip.Addr{netip.MustParseAddr("3fff:7::1"), netip.MustParseAddr("3fff:8::46")}
	for _, tc := range []struct {
		name  string
		table Table
	}{
		{"off", written.WithExit(nil, netip.Addr{}, nil, false, 1)},
		{"none", written.WithExit(nil, netip.Addr{}, nil, true, 2)},
		{"auto", written.WithExit(mode, netip.Addr{}, nil, false, 3)},
		{"held", written.WithExit(mode, netip.Addr{}, nil, true, 4)},
		{"path", written.WithExit(mode, source, sids, false, 5)},
		{"list", written.WithExit(mode, source, sids[1:], false, 6)},
	} {
		gotJSON, gotYAML, gotTOML := encode(tc.table)
		if gotJSON != plainJSON {
			t.Errorf("%s JSON was %s, want %s", tc.name, gotJSON, plainJSON)
		}
		if gotYAML != plainYAML {
			t.Errorf("%s YAML was %q, want %q", tc.name, gotYAML, plainYAML)
		}
		if gotTOML != plainTOML {
			t.Errorf("%s TOML was %q, want %q", tc.name, gotTOML, plainTOML)
		}
	}

	var fromJSON, fromYAML, fromTOML Table
	decoder := json.NewDecoder(strings.NewReader(`{"decline":true}`))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&fromJSON); err == nil || !strings.Contains(err.Error(), `unknown field "decline"`) || fromJSON.decline {
		t.Errorf("JSON gave %v and decline %t, want an unknown field and false", err, fromJSON.decline)
	}
	if err := decodeYAML("decline: true\n", &fromYAML); err == nil || !strings.Contains(err.Error(), "field decline not found") || fromYAML.decline {
		t.Errorf("YAML gave %v and decline %t, want an unknown field and false", err, fromYAML.decline)
	}
	metadata, err := toml.Decode("decline = true\n", &fromTOML)
	if err != nil {
		t.Fatal(err)
	}
	if keys := metadata.Undecoded(); len(keys) != 1 || keys[0].String() != "decline" || fromTOML.decline {
		t.Errorf("TOML left %v undecoded and decline %t, want only decline undecoded and false", keys, fromTOML.decline)
	}
}
