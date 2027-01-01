// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"strings"
	"testing"
)

// captureYAML is a node that holds 192.0.2.2 and 3fff::2, with table and steer in its file
func captureYAML(table string, steer ...string) string {
	return nodeYAML + "overlay: [192.0.2.0/24, 3fff::/20]\ncap:\n  route: { announce: [192.0.2.2/32, 3fff::2/128] }\n" + table +
		"  segment:\n    source: 3fff::2\n    steer:\n      - " + strings.Join(steer, "\n      - ") + "\n"
}

const (
	captureTable = "  table: { localize: true }\n"
	captureBoth  = "{ to: 198.51.100.0/24, via: [3fff:b:0:206::1], capture: true }"
)

// The three formats write capture alike, and an entry without it has none
func TestCaptureLoadsInEachFormat(t *testing.T) {
	for extension, body := range map[string]string{
		".yaml": captureYAML(captureTable, captureBoth, "{ to: 2001:db8:c::/48, via: [3fff:b:0:206::1] }"),
		".toml": "overlay = [\"192.0.2.0/24\", \"3fff::/20\"]\n" + nodeTOML + `[cap.route]
announce = ["192.0.2.2/32", "3fff::2/128"]
[cap.table]
localize = true
[cap.segment]
source = "3fff::2"
steer = [
  { to = "198.51.100.0/24", via = ["3fff:b:0:206::1"], capture = true },
  { to = "2001:db8:c::/48", via = ["3fff:b:0:206::1"] },
]
`,
		".json": `{
  "node": "example/laptop",
  "auth": {"keys": ["key.pem"], "trust": "trust.json"},
  "link": {"port": 13000, "endpoints": [{"serial": "0", "family": "ip4"}]},
  "dial": {"to": ["example/gateway"]},
  "overlay": ["192.0.2.0/24", "3fff::/20"],
  "cap": {
    "route": {"announce": ["192.0.2.2/32", "3fff::2/128"]},
    "table": {"localize": true},
    "segment": {"source": "3fff::2", "steer": [
      {"to": "198.51.100.0/24", "via": ["3fff:b:0:206::1"], "capture": true},
      {"to": "2001:db8:c::/48", "via": ["3fff:b:0:206::1"]}
    ]}
  }
}`,
	} {
		cfg, err := load(t, extension, body)
		if err != nil {
			t.Errorf("%s: %v", extension, err)
			continue
		}
		if steer := cfg.Segments().Steer; len(steer) != 2 || !steer[0].Capture || steer[1].Capture {
			t.Errorf("%s: the entries load as %+v, want the first captured alone", extension, steer)
		}
		_, table, err := cfg.Segments().Tables(cfg.Overlay)
		if err != nil {
			t.Fatal(err)
		}
		if policies := table.Policies(); len(policies) != 2 || !policies[0].Capture || policies[1].Capture {
			t.Errorf("%s: the table holds %+v, want the first captured alone", extension, policies)
		}
	}
}

// A file fails to load for an entry the reconciler could not lead into the mesh, and for one without capture inside one with it
func TestCaptureRefusals(t *testing.T) {
	const via = ", via: [3fff:b:0:206::1]"
	six := "{ to: 2001:db8:c::/48" + via + ", capture: true }"
	for name, c := range map[string]struct {
		table string
		steer []string
		want  string
	}{
		"no cap.table":       {"", []string{captureBoth}, "cap.table is absent"},
		"a reserved table":   {"  table: { localize: true, id: 251 }\n", []string{captureBoth}, "leaves no table for a steer entry with capture"},
		"the sourced table":  {"  table: { localize: true, sourced: { to: [2001:db8:ffff::/48], id: 202 } }\n", []string{captureBoth}, "is the table a steer entry with capture takes"},
		"no to":              {captureTable, []string{"{ from: 3fff::2/128" + via + ", capture: true }"}, "no to"},
		"to in the overlay":  {captureTable, []string{"{ to: 3fff:c::/32" + via + ", capture: true }"}, "goes into the mesh already"},
		"no IPv4 address":    {"  table: { addresses: [3fff::2/128] }\n", []string{captureBoth}, "no IPv4 address inside overlay"},
		"no IPv6 address":    {"  table: { addresses: [192.0.2.2/32, 2001:db8::2/128] }\n", []string{six}, "no IPv6 address inside overlay"},
		"a from of others":   {captureTable, []string{"{ from: 3fff::7/128, to: 2001:db8:c::/48" + via + ", capture: true }"}, "announces no prefix that holds"},
		"a from wider":       {captureTable, []string{"{ from: 3fff::/64, to: 2001:db8:c::/48" + via + ", capture: true }"}, "announces no prefix that holds"},
		"a longer to beside": {captureTable, []string{six, "{ to: 2001:db8:c:1::/64" + via + " }"}, "write capture on both"},
		"a longer from":      {captureTable, []string{six, "{ from: 3fff::2/128, to: 2001:db8:c::/48" + via + " }"}, "write capture on both"},
		"a longer to with a wider from": {captureTable, []string{
			"{ from: 3fff::2/128, to: 2001:db8:c::/48" + via + ", capture: true }", "{ to: 2001:db8:c:1::/64" + via + " }",
		}, "write capture on both"},
	} {
		_, err := loadYAML(t, captureYAML(c.table, c.steer...))
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "config: cap.segment steer ") {
			t.Errorf("%s: the file was refused with %v, want one of an entry with %q", name, err, c.want)
		}
	}
	exit := strings.Replace(captureYAML(captureTable, "{ from: 3fff::7/128, to: 2001:db8:c::/48"+via+", capture: true }"), "3fff::2/128]", `3fff::2/128, "::/0"]`, 1)
	if _, err := loadYAML(t, exit); err == nil || !strings.Contains(err.Error(), "announces no prefix that holds") {
		t.Errorf("beside an announced default a from of others was refused with %v", err)
	}
	for name, c := range map[string]struct {
		table string
		steer []string
	}{
		"both families":                       {captureTable, []string{captureBoth, six}},
		"addresses alone":                     {"  table: { addresses: [192.0.2.2/24, 3fff::2/20] }\n", []string{captureBoth, six}},
		"another table":                       {"  table: { localize: true, id: 250 }\n", []string{six}},
		"a from of its own":                   {captureTable, []string{"{ from: 3fff::2/128, to: 2001:db8:c::/48" + via + ", capture: true }"}},
		"a longer to with capture":            {captureTable, []string{six, "{ to: 2001:db8:c:1::/64" + via + ", capture: true }"}},
		"a shorter to without":                {captureTable, []string{six, "{ to: 2001:db8::/32" + via + " }"}},
		"a longer to elsewhere":               {captureTable, []string{six, "{ to: 2001:db8:d:1::/64" + via + " }"}},
		"the same to with no from beside one": {captureTable, []string{"{ from: 3fff::2/128, to: 2001:db8:c::/48" + via + ", capture: true }", "{ to: 2001:db8:c::/48" + via + " }"}},
		"a longer to from another source":     {captureTable, []string{"{ from: 3fff::2/128, to: 2001:db8:c::/48" + via + ", capture: true }", "{ from: 3fff::7/128, to: 2001:db8:c:1::/64" + via + " }"}},
		"no capture beside no cap.table":      {"", []string{"{ to: 198.51.100.0/24" + via + ", capture: false }"}},
	} {
		if _, err := loadYAML(t, captureYAML(c.table, c.steer...)); err != nil {
			t.Errorf("%s: the file was refused: %v", name, err)
		}
	}
}
