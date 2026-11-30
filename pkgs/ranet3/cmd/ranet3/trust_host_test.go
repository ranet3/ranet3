// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustCommandsCarryOverlayAndAddresses(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	directory := t.TempDir()
	const document = `{"nodes":[{"addresses":[{"address":"192.0.2.1"},{"address":"2001:db8::1"}],"endpoints":[],"name":"example/gateway"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	if err := os.WriteFile(input, []byte(document), 0600); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(directory, "trust-1.cose")
	if out, stderr, err := runTrustCommand("trust", "init", "--key", keyPath, "--out", parent, input); err != nil || out != "" {
		t.Fatalf("init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if shown, stderr, err := runTrustCommand("trust", "show", "--authority", public, parent); err != nil || shown != document {
		t.Fatalf("show: %q, %q, %v", shown, stderr, err)
	}
	if out, stderr, err := runTrustCommand("trust", "verify", "--authority", public, parent); err != nil || out != "" {
		t.Fatalf("verify: %q, %q, %v", out, stderr, err)
	}
	const successor = `{"nodes":[{"addresses":[{"address":"192.0.2.1"},{"address":"2001:db8::1"}],"endpoints":[],"name":"example/gateway"},{"addresses":[{"address":"2001:db8::2"}],"endpoints":[],"name":"example/relay"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	for name, test := range map[string]struct{ document, refusal string }{
		"duplicate":    {strings.Replace(successor, "2001:db8::2", "2001:db8::1", 1), "allocated to both"},
		"noncanonical": {strings.Replace(successor, "2001:db8::2", "2001:DB8::2", 1), "2001:DB8::2"},
		"outside":      {strings.Replace(successor, "2001:db8::2", "2001:db9::2", 1), "2001:db9::2"},
		"accepted":     {successor, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(input, []byte(test.document), 0600); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(t.TempDir(), "trust-2.cose")
			out, stderr, err := runTrustCommand("trust", "sign", "--key", keyPath, "--previous", parent, "--authority", public, "--out", output, input)
			if test.refusal != "" {
				if err == nil || !strings.Contains(stderr, test.refusal) {
					t.Fatalf("sign: stdout %q, stderr %q, error %v", out, stderr, err)
				}
				if _, err := os.Lstat(output); err == nil {
					t.Fatal("a refused document was written")
				}
				return
			}
			if err != nil {
				t.Fatalf("sign: %q, %v", stderr, err)
			}
			if shown, _, err := runTrustCommand("trust", "show", "--authority", public, output); err != nil || shown != test.document {
				t.Fatalf("show successor: %q, %v", shown, err)
			}
		})
	}
}
