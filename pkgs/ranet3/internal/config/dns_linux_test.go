// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/dns"
)

func TestCapDNSLoadsAZoneAndRefusesNone(t *testing.T) {
	for _, test := range []struct {
		zone, refusal string
	}{
		{"mesh.example.org", ""},
		{"", "cap.dns needs zone"},
		{"Mesh.example.org", "lowercase IDNA ASCII"},
	} {
		cfg := leafConfig()
		cfg.Cap.DNS = &dns.Config{Zone: test.zone}
		for _, encoder := range encoders {
			body, err := encoder.render(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := load(t, encoder.extension, string(body))
			if test.refusal == "" && (err != nil || got.Cap.DNS == nil || got.Cap.DNS.Zone != test.zone) {
				t.Fatalf("%s zone %q: %+v, %v", encoder.extension, test.zone, got, err)
			}
			if test.refusal != "" && (err == nil || !strings.Contains(err.Error(), test.refusal)) {
				t.Fatalf("%s zone %q answered %v", encoder.extension, test.zone, err)
			}
		}
	}
}
