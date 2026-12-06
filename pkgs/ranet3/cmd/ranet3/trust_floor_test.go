// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// floorConfig writes a configuration listing authority and setting auth.floor where floor is not empty.
func floorConfig(t *testing.T, floor string, authority ...string) string {
	t.Helper()
	quoted := make([]string, len(authority))
	for i, key := range authority {
		quoted[i] = fmt.Sprintf("%q", key)
	}
	body := fmt.Sprintf("node = \"example/laptop\"\n[auth]\nkeys = [\"key.pem\"]\ntrust = \"trust.cose\"\nauthority = [%s]\n", strings.Join(quoted, ", "))
	if floor != "" {
		body += fmt.Sprintf("floor = %q\n", floor)
	}
	body += "[link]\nport = 13000\nendpoints = [{serial = \"0\", family = \"ip4\"}]\n[dial]\nall = true\n"
	path := filepath.Join(t.TempDir(), "trust.toml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeMLDSATrustKey(t *testing.T, path string, params mldsa.Parameters) string {
	t.Helper()
	private, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{0x77}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(spki)
}

// trust show names the signer's family and the floor only when the
// configuration it reads sets auth.floor. The pq floor lists an ML-DSA
// authority, so it is read where this build makes one.
func TestTrustShowNamesFamilyAndFloorOnlyWhenConfigured(t *testing.T) {
	path, facts := trustVector(t)
	type floorCase struct {
		floor     string
		authority []string
		want      string
	}
	tests := []floorCase{
		{"", []string{vectorAuthority}, facts},
		{"classical", []string{vectorAuthority}, facts + "family classical\nfloor classical\n"},
	}
	if mldsaGenerates() {
		pq := writeMLDSATrustKey(t, filepath.Join(t.TempDir(), "pq.pem"), mldsa.MLDSA87())
		tests = append(tests, floorCase{"pq", []string{vectorAuthority, pq}, facts + "family classical\nfloor pq\n"})
	}
	for _, test := range tests {
		out, stderr, err := runTrustCommand("trust", "show", "--config", floorConfig(t, test.floor, test.authority...), path)
		if err != nil || out != `{"nodes":[]}` || stderr != test.want {
			t.Fatalf("show under floor %q: stdout %q, stderr %q, error %v", test.floor, out, stderr, err)
		}
	}
}

// trust sign refuses to publish a successor whose key is below the floor of
// the configuration it reads, and signs under a key that meets it. A classical
// key signs where no floor is configured. The pq floor needs an ML-DSA key, so
// it is read where this build makes one.
func TestTrustSignRefusesKeyBelowConfiguredFloor(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	directory := t.TempDir()
	classicalPaths := publisherTestArgs(t)
	classicalParent := filepath.Join(directory, "classical-parent.cose")
	if _, _, err := runTrustAtPublisher(classicalPaths, "trust", "init", "--key", keyPath, "--out", classicalParent, input); err != nil {
		t.Fatal(err)
	}
	classical := filepath.Join(directory, "classical.cose")
	out, stderr, err := runTrustAtPublisher(classicalPaths, "trust", "sign", "--key", keyPath, "--previous", classicalParent, "--out", classical, input)
	if err != nil || out != "" || !strings.HasPrefix(stderr, "height 2\nprevious ") {
		t.Fatalf("classical key without a configured floor: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if !mldsaGenerates() {
		return
	}
	paths := publisherTestArgs(t)
	parent := filepath.Join(directory, "parent.cose")
	pqPath := filepath.Join(directory, "pq.pem")
	pq := writeMLDSATrustKey(t, pqPath, mldsa.MLDSA65())
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--authority", pq, "--out", parent, input); err != nil {
		t.Fatal(err)
	}
	configPath := floorConfig(t, "pq", public, pq)
	output := filepath.Join(directory, "successor.cose")
	out, stderr, err = runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", parent, "--config", configPath, "--out", output, input)
	if want := keyPath + ": a classical key signs below the signature floor pq of " + configPath + "\n"; err == nil || out != "" || stderr != want {
		t.Fatalf("classical key under a pq floor: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatalf("refused sign left output: %v", err)
	}
	out, stderr, err = runTrustAtPublisher(paths, "trust", "sign", "--key", pqPath, "--previous", parent, "--config", configPath, "--out", output, input)
	if err != nil || out != "" || !strings.HasPrefix(stderr, "height 2\nprevious ") || !strings.Contains(stderr, "\nalgorithm ML-DSA-65 (-49)\n") {
		t.Fatalf("pq key under a pq floor: stdout %q, stderr %q, error %v", out, stderr, err)
	}
}
