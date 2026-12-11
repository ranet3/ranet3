// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/lan"
)

func TestDiscoverLoadsAndReservesPort(t *testing.T) {
	jsonText := `{"node":"example/laptop","auth":{"keys":["key.pem"],"trust":"trust.json"},"link":{"port":13000,"endpoints":[{"serial":"0","family":"ip4"}]},"dial":{"to":["example/gateway"]}}`
	for _, tc := range []struct{ extension, off, on string }{
		{".yaml", nodeYAML, strings.Replace(nodeYAML, "  port: 13000", "  port: 13000\n  discover: true", 1)},
		{".toml", nodeTOML, strings.Replace(nodeTOML, "port = 13000", "port = 13000\ndiscover = true", 1)},
		{".json", jsonText, strings.Replace(jsonText, `"port":13000`, `"port":13000,"discover":true`, 1)},
	} {
		t.Run(tc.extension, func(t *testing.T) {
			for _, variant := range []struct {
				body    string
				enabled bool
			}{{tc.off, false}, {tc.on, true}} {
				cfg, err := load(t, tc.extension, variant.body)
				if err != nil {
					t.Fatal(err)
				}
				if cfg.Link.Discover != variant.enabled {
					t.Fatalf("discover = %t, want %t", cfg.Link.Discover, variant.enabled)
				}
				cfg.Link.Port = lan.DiscoveryPort
				if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "reserved for link.discover") {
					t.Fatalf("port collision: %v", err)
				}
			}
		})
	}
}
