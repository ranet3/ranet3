// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/trust"
)

func TestTrustSigningEntryLimits(t *testing.T) {
	keyPath, input, _ := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", parent, input); err != nil {
		t.Fatal(err)
	}
	for field, limit := range map[string]int{"nodes": trust.MaxEntries, "endpoints": trust.MaxEntries, "addresses": trust.MaxHostAddresses} {
		var body strings.Builder
		switch field {
		case "nodes":
			body.WriteString(`{"nodes":[`)
			for i := range trust.MaxEntries + 1 {
				if i > 0 {
					body.WriteByte(',')
				}
				fmt.Fprintf(&body, `{"endpoints":[],"name":"example/n%d"}`, i)
			}
			body.WriteString(`]}`)
		case "addresses":
			body.WriteString(`{"nodes":[{"addresses":[`)
			for i := range trust.MaxHostAddresses + 1 {
				if i > 0 {
					body.WriteByte(',')
				}
				fmt.Fprintf(&body, `{"address":"2001:db8::%x:%x"}`, i>>16+1, i&0xffff+1)
			}
			body.WriteString(`],"endpoints":[],"name":"example/gateway"}],"overlay":["2001:db8::/48"]}`)
		case "endpoints":
			body.WriteString(`{"nodes":[{"endpoints":[`)
			for i := range trust.MaxEntries + 1 {
				if i > 0 {
					body.WriteByte(',')
				}
				body.WriteString(`{"family":"ip4","port":1}`)
			}
			body.WriteString(`],"name":"example/gateway"}]}`)
		}
		if err := os.WriteFile(input, []byte(body.String()), 0600); err != nil {
			t.Fatal(err)
		}
		for _, verb := range []string{"init", "sign"} {
			output := filepath.Join(t.TempDir(), "output.cose")
			args := []string{"trust", verb, "--key", keyPath, "--out", output}
			if verb == "sign" {
				args = append(args, "--previous", parent)
			}
			out, stderr, err := runTrustAtPublisher(paths, append(args, input)...)
			if err == nil || out != "" || !strings.Contains(stderr, fmt.Sprint(limit)) {
				t.Fatalf("%s accepted %d %s: stdout %q, stderr %q, error %v", verb, limit+1, field, out, stderr, err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatalf("%s published over-limit %s: %v", verb, field, err)
			}
		}
	}
}
