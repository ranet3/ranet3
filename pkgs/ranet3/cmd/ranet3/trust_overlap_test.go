// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustSigningRejectsAuthorityDeviceKey(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	otherPath := filepath.Join(t.TempDir(), "other.pem")
	_, other := writeTrustTestKey(t, otherPath, 0x43)
	mesh := func(signer string, authorities ...string) ([]string, string) {
		paths := publisherTestArgs(t)
		parent := filepath.Join(t.TempDir(), "parent.cose")
		args := []string{"trust", "init", "--key", signer, "--out", parent}
		for _, authority := range authorities {
			args = append(args, "--authority", authority)
		}
		if _, stderr, err := runTrustAtPublisher(paths, append(args, input)...); err != nil {
			t.Fatalf("init parent: %s: %v", stderr, err)
		}
		return paths, parent
	}
	signerPaths, parent := mesh(keyPath)
	lastPaths, lastParent := mesh(keyPath, other)
	otherPaths, otherParent := mesh(otherPath, public)

	for _, tc := range []struct {
		name, verb, nodeKey, previous string
		paths                         []string
	}{
		{"init", "init", public, "", publisherTestArgs(t)},
		{"sign signer", "sign", public, parent, signerPaths},
		{"sign second key first", "sign", other, otherParent, otherPaths},
		{"sign second key last", "sign", other, lastParent, lastPaths},
		{"sign signer outside parent keys", "sign", public, otherParent, otherPaths},
	} {
		t.Run(tc.name, func(t *testing.T) {
			document := `{"nodes":[{"endpoints":[],"key":"` + tc.nodeKey + `","name":"example/gateway"}]}`
			if err := os.WriteFile(input, []byte(document), 0600); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(t.TempDir(), "signed.cose")
			args := []string{"trust", tc.verb, "--key", keyPath, "--out", output}
			if tc.verb == "sign" {
				args = append(args, "--previous", tc.previous)
			}
			out, stderr, err := runTrustAtPublisher(tc.paths, append(args, input)...)
			want := input + ": trust: authority key also belongs to node \"example/gateway\"\n"
			if err == nil || out != "" || stderr != want {
				t.Fatalf("accepted overlap: stdout %q, stderr %q, error %v", out, stderr, err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatalf("overlap left signed output: %v", err)
			}
		})
	}
}
