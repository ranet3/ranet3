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
// configuration it reads sets auth.floor.
func TestTrustShowNamesFamilyAndFloorOnlyWhenConfigured(t *testing.T) {
	path, facts := trustVector(t)
	pq := writeMLDSATrustKey(t, filepath.Join(t.TempDir(), "pq.pem"), mldsa.MLDSA87())
	for _, test := range []struct {
		floor     string
		authority []string
		want      string
	}{
		{"", []string{vectorAuthority}, facts},
		{"classical", []string{vectorAuthority}, facts + "family classical\nfloor classical\n"},
		{"pq", []string{vectorAuthority, pq}, facts + "family classical\nfloor pq\n"},
	} {
		out, stderr, err := runTrustCommand("trust", "show", "--config", floorConfig(t, test.floor, test.authority...), path)
		if err != nil || out != `{"nodes":[]}` || stderr != test.want {
			t.Fatalf("show under floor %q: stdout %q, stderr %q, error %v", test.floor, out, stderr, err)
		}
	}
}
