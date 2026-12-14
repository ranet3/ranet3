// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustSigningKeepsAddressesAndTheirOrder(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	dir := t.TempDir()
	const head, tail = `{"nodes":[{"addresses":[`, `],"endpoints":[],"name":"example/gateway"},{"addresses":[{"address":"192.0.2.1","shared":true}],"endpoints":[],"name":"example/relay"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	first := head + `{"address":"192.0.2.9"},{"address":"2001:db8::/64"},{"address":"192.0.2.1","shared":true},{"address":"192.0.2.0/26"},{"address":"2001:db8::1"},{"address":"192.0.2.2"}` + tail
	second := head + `{"address":"192.0.2.2"},{"address":"2001:db8::1"},{"address":"192.0.2.0/26"},{"address":"192.0.2.1","shared":true},{"address":"2001:db8::/64"},{"address":"192.0.2.9"}` + tail
	parent := ""
	for i, document := range []string{first, second} {
		if err := os.WriteFile(input, []byte(document), 0600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(dir, []string{"first.cose", "second.cose"}[i])
		args := []string{"trust", "init", "--key", keyPath, "--out", output, input}
		if parent != "" {
			args = []string{"trust", "sign", "--key", keyPath, "--previous", parent, "--out", output, input}
		}
		if _, stderr, err := runTrustAtPublisher(paths, args...); err != nil {
			t.Fatalf("%s: %s: %v", args[1], stderr, err)
		}
		if shown, stderr, err := runTrustCommand("trust", "show", "--authority", public, output); err != nil || shown != document {
			t.Fatalf("show after %s = %s, want %s: %s: %v", args[1], shown, document, stderr, err)
		}
		parent = output
	}

	written := strings.Replace(first, `{"address":"192.0.2.9"}`, `{"address":"192.0.2.9","shared":false}`, 1)
	if err := os.WriteFile(input, []byte(written), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "third.cose")
	_, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", parent, "--out", output, input)
	if want := input + ": reviewed bytes differ from the canonical render\n"; err == nil || stderr != want {
		t.Fatalf("a written false was signed: stderr %q, want %q, error %v", stderr, want, err)
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatalf("a refused document left signed output: %v", err)
	}
}
