// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/trust"
)

// nodeTrustConfig writes and loads the configuration of example/local, which
// reads trustPath under the authorities listed and the floor, and returns it
// with its path
func nodeTrustConfig(t *testing.T, devicePath, trustPath, floor string, authority ...string) (*config.Config, string) {
	t.Helper()
	quoted := make([]string, len(authority))
	for i, key := range authority {
		quoted[i] = fmt.Sprintf("%q", key)
	}
	body := fmt.Sprintf("node = \"example/local\"\n[auth]\nkeys = [%q]\ntrust = %q\nauthority = [%s]\nfloor = %q\n", devicePath, trustPath, strings.Join(quoted, ", "), floor)
	body += "[link]\nport = 13000\nendpoints = [{serial = \"0\", family = \"ip4\"}]\n[dial]\nto = [\"example/gateway:1\"]\n"
	path := filepath.Join(t.TempDir(), "node.toml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, path
}

// deliver puts a signed file where a node reads its snapshot
func deliver(t *testing.T, from, to string) {
	t.Helper()
	body, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, body, 0600); err != nil {
		t.Fatal(err)
	}
}

// An ML-DSA-87 authority key that key generate makes signs a snapshot through
// trust init and its successor through trust sign under a configuration that
// lists it with auth.floor pq, and the daemon's trust load applies both, at the
// start and at a reload. The same load refuses a classical signer's snapshot
// under that floor, and the ML-DSA-87 snapshot where auth.authority does not
// list its key. A build without ML-DSA refuses the key at key generate.
func TestMLDSA87SnapshotsFromTheCLIApplyAtTheDaemon(t *testing.T) {
	dir := t.TempDir()
	if !mldsaGenerates() {
		out, stderr, err := runTrustCommand("key", "generate", "--type", "mldsa87", "--out", filepath.Join(dir, "authority.pem"))
		if err == nil || out != "" || !strings.Contains(stderr, "unavailable") {
			t.Fatalf("key generate mldsa87 without ML-DSA: stdout %q, stderr %q, error %v", out, stderr, err)
		}
		return
	}
	generate := func(keyType, path string) (string, trust.AuthorityKey) {
		t.Helper()
		out, stderr, err := runTrustCommand("key", "generate", "--type", keyType, "--out", path)
		if err != nil || stderr != "" {
			t.Fatalf("key generate %s: stdout %q, stderr %q, error %v", keyType, out, stderr, err)
		}
		public := strings.TrimSuffix(out, "\n")
		key, err := trust.ParseAuthorityKey(public)
		if err != nil {
			t.Fatal(err)
		}
		return public, key
	}
	authorityPath := filepath.Join(dir, "authority.pem")
	authority, key := generate("mldsa87", authorityPath)
	if key.Algorithm != -50 || key.Family() != trust.PostQuantum {
		t.Fatalf("key generate mldsa87 made algorithm %d, family %s", key.Algorithm, key.Family())
	}
	devicePath := filepath.Join(dir, "device.pem")
	_, device := writeTrustTestKey(t, devicePath, 0x61)
	_, gateway := writeTrustTestKey(t, filepath.Join(dir, "gateway.pem"), 0x62)
	local, peer := "0", "1"
	body, err := trust.RenderJSON(trust.Document{Nodes: []trust.Node{
		{Name: "example/gateway", Key: &gateway, Endpoints: []trust.Endpoint{{ID: &peer, Family: "ip4", Port: 13000}}},
		{Name: "example/local", Key: &device, Endpoints: []trust.Endpoint{{ID: &local, Family: "ip4", Port: 13000}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(dir, "document.json")
	if err := os.WriteFile(input, body, 0600); err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(dir, "trust.cose")
	cfg, configPath := nodeTrustConfig(t, devicePath, trustPath, "pq", authority)

	paths := publisherTestArgs(t)
	first := filepath.Join(dir, "first.cose")
	out, stderr, err := runTrustAtPublisher(paths, "trust", "init", "--key", authorityPath, "--out", first, input)
	if err != nil || out != authority+"\n" || !strings.Contains(stderr, "\nalgorithm ML-DSA-87 (-50)\n") {
		t.Fatalf("trust init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	deliver(t, first, trustPath)
	state := t.TempDir()
	start, err := client.LoadTrust(cfg, state, nil, nil, nil)
	t.Logf("start: row %s, applies %t, failure %q", start.Row, start.Applies, start.Failure)
	if err != nil || start.Row != trust.D2 || !start.Applies || start.Prepared == nil || !bytes.Equal(start.Prepared.Verified.Key.DER, key.DER) {
		t.Fatalf("start under the ML-DSA-87 authority: %+v, %v", start, err)
	}

	second := filepath.Join(dir, "second.cose")
	out, stderr, err = runTrustAtPublisher(paths, "trust", "sign", "--key", authorityPath, "--previous", first, "--config", configPath, "--out", second, input)
	if err != nil || out != "" || !strings.HasPrefix(stderr, "height 2\n") || !strings.Contains(stderr, "\nalgorithm ML-DSA-87 (-50)\n") {
		t.Fatalf("trust sign: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	deliver(t, second, trustPath)
	reload, err := client.LoadTrust(cfg, state, start.Record, start.Prepared, nil)
	t.Logf("reload: row %s, applies %t, failure %q", reload.Row, reload.Applies, reload.Failure)
	if err != nil || reload.Row != trust.D7 || !reload.Applies || reload.Prepared == nil || reload.Prepared.Verified.Payload.Height != 2 || !bytes.Equal(reload.Prepared.Verified.Key.DER, key.DER) {
		t.Fatalf("reload under the ML-DSA-87 authority: %+v, %v", reload, err)
	}

	classicalPath := filepath.Join(dir, "classical.pem")
	classical, _ := generate("ed25519", classicalPath)
	classicalFile := filepath.Join(dir, "classical.cose")
	if out, stderr, err := runTrustAtPublisher(publisherTestArgs(t), "trust", "init", "--key", classicalPath, "--out", classicalFile, input); err != nil {
		t.Fatalf("trust init under a classical key: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	floorTrust := filepath.Join(t.TempDir(), "trust.cose")
	deliver(t, classicalFile, floorTrust)
	floorCfg, _ := nodeTrustConfig(t, devicePath, floorTrust, "pq", authority, classical)
	below, err := client.LoadTrust(floorCfg, t.TempDir(), nil, nil, nil)
	t.Logf("classical signer under pq: row %s, applies %t, failure %q", below.Row, below.Applies, below.Failure)
	if err != nil || below.Row != trust.D26 || below.Applies || below.Prepared != nil {
		t.Fatalf("classical signer under the pq floor: %+v, %v", below, err)
	}

	other, _ := generate("mldsa87", filepath.Join(dir, "other.pem"))
	unlistedTrust := filepath.Join(t.TempDir(), "trust.cose")
	deliver(t, first, unlistedTrust)
	unlistedCfg, _ := nodeTrustConfig(t, devicePath, unlistedTrust, "pq", other)
	unlisted, err := client.LoadTrust(unlistedCfg, t.TempDir(), nil, nil, nil)
	t.Logf("signer outside auth.authority: row %s, applies %t, failure %q", unlisted.Row, unlisted.Applies, unlisted.Failure)
	if err != nil || unlisted.Row != trust.D1 || unlisted.Applies || unlisted.Offered != nil || unlisted.Prepared != nil {
		t.Fatalf("ML-DSA-87 snapshot outside auth.authority: %+v, %v", unlisted, err)
	}
}
