// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/schema"
)

// withReturn is a subnet router in the format of extension whose file writes
// cap.egress.return as line, and the number of that line
func withReturn(extension, line string) (string, int) {
	var before, after string
	switch extension {
	case ".toml":
		before, after = nodeTOML+"[cap.egress]\nadvertise = [\"198.51.100.0/24\", \"2001:db8:1::/48\"]\n", "\n"
	case ".yaml":
		before, after = nodeYAML+"cap:\n  egress:\n    advertise: [198.51.100.0/24, \"2001:db8:1::/48\"]\n    ", "\n    share: 512\n"
	case ".json":
		before, after = `{"node": "example/laptop", "auth": {"keys": ["key.pem"], "trust": "trust.json"},
"link": {"port": 13000, "endpoints": [{"serial": "0", "family": "ip4"}]}, "dial": {"all": true},
"cap": {"egress": {"advertise": ["198.51.100.0/24", "2001:db8:1::/48"]`, "\n}}}\n"
		if line != "" {
			before += ",\n"
		}
	}
	return before + line + after, strings.Count(before, "\n") + 1
}

// The table turns return on by being written, whatever it holds, and names the
// same addresses in each format
func TestReturnIsOnWhereItsTableIsWritten(t *testing.T) {
	on := &egress.Return{}
	both := &egress.Return{To: []schema.Addr{schema.MustAddr("203.0.113.7"), schema.MustAddr("3fff:a::7")}}
	for _, one := range []struct {
		extension, line string
		want            *egress.Return
	}{
		{".toml", "", nil},
		{".toml", "return = {}", on},
		{".toml", "[cap.egress.return]", on},
		{".toml", "return = { to = [\"203.0.113.7\", \"3fff:a::7\"] }", both},
		{".toml", "[cap.egress.return]\nto = [\"203.0.113.7\", \"3fff:a::7\"]", both},
		{".yaml", "", nil},
		{".yaml", "return:", on},
		{".yaml", "return: null", on},
		{".yaml", "return: {}", on},
		{".yaml", "return:\n      to:", on},
		{".yaml", "return: { to: [203.0.113.7, \"3fff:a::7\"] }", both},
		{".yaml", "return:\n      to:\n        - 203.0.113.7\n        - 3fff:a::7", both},
		{".json", "", nil},
		{".json", "\"return\": null", on},
		{".json", "\"return\": {}", on},
		{".json", "\"return\": {\"to\": [\"203.0.113.7\", \"3fff:a::7\"]}", both},
	} {
		t.Run(one.extension+" "+one.line, func(t *testing.T) {
			body, _ := withReturn(one.extension, one.line)
			cfg, err := load(t, one.extension, body)
			if err != nil {
				t.Fatalf("refused with %v\n%s", err, body)
			}
			if got := cfg.Cap.Egress.Return; !reflect.DeepEqual(got, one.want) {
				t.Errorf("read as %+v, want %+v", got, one.want)
			}
		})
	}
}

// A boolean, in every spelling a format has for one, is refused at its line by
// the form that takes its place, true and false alike
func TestReturnWrittenAsABooleanIsRefusedByItsTable(t *testing.T) {
	const want = "cap.egress.return is a table and no longer a boolean: write {} in place of true, and leave it out in place of false"
	for extension, lines := range map[string][]string{
		".toml": {"return = true", "return = false"},
		".yaml": {"return: true", "return: false", "return: yes"},
		".json": {"\"return\": true", "\"return\": false"},
	} {
		for _, line := range lines {
			t.Run(extension+" "+line, func(t *testing.T) {
				body, number := withReturn(extension, line)
				_, err := load(t, extension, body)
				if err == nil || !strings.HasSuffix(err.Error(), want) || !strings.Contains(err.Error(), fmt.Sprintf("line %d", number)) {
					t.Errorf("refused with %v, want line %d and %q", err, number, want)
				}
			})
		}
	}
}

// Any other value than a table is refused as the decoder refuses it anywhere,
// a boolean inside the table among them
func TestReturnWrittenAsAnotherValueIsRefusedAsAnywhere(t *testing.T) {
	for extension, lines := range map[string][]string{
		".toml": {"return = 1", "return = [true]", "return = { to = true }"},
		".yaml": {"return: 1", "return: [true]", "return: { to: true }"},
		".json": {"\"return\": 1", "\"return\": [true]", "\"return\": {\"to\": true}"},
	} {
		for _, line := range lines {
			t.Run(extension+" "+line, func(t *testing.T) {
				body, _ := withReturn(extension, line)
				if _, err := load(t, extension, body); err == nil || strings.Contains(err.Error(), "no longer a boolean") {
					t.Errorf("answered with %v, want a refusal that names no boolean", err)
				}
			})
		}
	}
}
