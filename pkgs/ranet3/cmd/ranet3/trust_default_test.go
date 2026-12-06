// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/trust"
)

// trust init with neither --type nor --key gives a new mesh an ML-DSA-87
// signer kept in its admin state. The daemon's trust load applies its first
// snapshot under auth.floor pq at the start, and trust sign signs the
// successor with that signer, which the reload applies
func TestTrustInitWithoutTypeMakesAnMLDSA87Authority(t *testing.T) {
	dir := t.TempDir()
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
	admin := t.TempDir()
	first := filepath.Join(dir, "first.cose")
	out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "home", "--backup", t.TempDir(), "--out", first, input)
	if !mldsaGenerates() {
		// a build without ML-DSA refuses the default rather than signing with another key
		if err == nil || out != "" || !strings.HasPrefix(stderr, "--type is required where the default mldsa87 is unavailable") {
			t.Fatalf("init without --type and without ML-DSA: stdout %q, stderr %q, error %v", out, stderr, err)
		}
		if _, err := os.Lstat(filepath.Join(admin, "home")); !os.IsNotExist(err) {
			t.Fatalf("a refused init left an admin state: %v", err)
		}
		return
	}
	if err != nil || !strings.Contains(stderr, "\nalgorithm ML-DSA-87 (-50)\n") {
		t.Fatalf("init without --type: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	authority := strings.TrimSuffix(out, "\n")
	key, err := trust.ParseAuthorityKey(authority)
	if err != nil || key.Algorithm != -50 || key.Family() != trust.PostQuantum {
		t.Fatalf("init without --type printed the authority %q, algorithm %d: %v", authority, key.Algorithm, err)
	}
	if _, err := os.Lstat(filepath.Join(admin, "home", "authority.key")); err != nil {
		t.Fatalf("the generated signer: %v", err)
	}
	trustPath := filepath.Join(dir, "trust.cose")
	cfg, configPath := nodeTrustConfig(t, devicePath, trustPath, "pq", authority)
	deliver(t, first, trustPath)
	state := t.TempDir()
	start, err := client.LoadTrust(cfg, state, nil, nil, nil)
	t.Logf("start: row %s, applies %t, failure %q", start.Row, start.Applies, start.Failure)
	if err != nil || start.Row != trust.D2 || !start.Applies || start.Prepared == nil || !bytes.Equal(start.Prepared.Verified.Key.DER, key.DER) {
		t.Fatalf("start under the default authority: %+v, %v", start, err)
	}
	second := filepath.Join(dir, "second.cose")
	out, stderr, err = runTrustCommand("trust", "sign", "--admin-dir", admin, "--mesh", "home", "--previous", first, "--config", configPath, "--out", second, input)
	if err != nil || out != "" || !strings.HasPrefix(stderr, "height 2\n") || !strings.Contains(stderr, "\nalgorithm ML-DSA-87 (-50)\n") {
		t.Fatalf("trust sign: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	deliver(t, second, trustPath)
	reload, err := client.LoadTrust(cfg, state, start.Record, start.Prepared, nil)
	t.Logf("reload: row %s, applies %t, failure %q", reload.Row, reload.Applies, reload.Failure)
	if err != nil || reload.Row != trust.D7 || !reload.Applies || reload.Prepared == nil || reload.Prepared.Verified.Payload.Height != 2 || !bytes.Equal(reload.Prepared.Verified.Key.DER, key.DER) {
		t.Fatalf("reload under the default authority: %+v, %v", reload, err)
	}
}

// --type still picks each supported signer type in place of the default, the
// classical ones as well, and init prints an authority of that type. A build
// without ML-DSA refuses an ML-DSA set
func TestTrustInitTypeOverridesTheDefault(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	for keyType, algorithm := range map[string]trust.COSEAlgorithm{"ed25519": -19, "p256": -9, "p384": -51, "mldsa44": -48, "mldsa65": -49, "mldsa87": -50} {
		out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", t.TempDir(), "--mesh", "home", "--type", keyType, "--backup", t.TempDir(), input)
		if strings.HasPrefix(keyType, "mldsa") && !mldsaGenerates() {
			if err == nil || out != "" || !strings.Contains(stderr, "unavailable") {
				t.Errorf("init --type %s without ML-DSA: stdout %q, stderr %q, error %v", keyType, out, stderr, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("init --type %s: stdout %q, stderr %q, error %v", keyType, out, stderr, err)
			continue
		}
		if key, err := trust.ParseAuthorityKey(strings.TrimSuffix(out, "\n")); err != nil || key.Algorithm != algorithm {
			t.Errorf("init --type %s printed an authority of algorithm %d, want %d: %v", keyType, key.Algorithm, algorithm, err)
		}
	}
}

// init again on an existing mesh with no --type keeps the mesh's own signer, a
// classical one as well, rather than taking the default. --type naming the
// signer's own type is taken for an ML-DSA signer as for a classical one, and
// another type is refused. The default's mesh is made where ML-DSA is
func TestTrustInitAgainKeepsTheMeshSigner(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	for _, test := range []struct {
		keyType string
		create  []string
	}{
		{"ed25519", []string{"--type", "ed25519"}},
		{"p384", []string{"--type", "p384"}},
		{"mldsa87", nil},
	} {
		if test.create == nil && !mldsaGenerates() {
			continue
		}
		admin, backup := t.TempDir(), t.TempDir()
		args := func(extra ...string) []string {
			return append(append([]string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--backup", backup}, extra...), input)
		}
		first, stderr, err := runTrustCommand(args(test.create...)...)
		if err != nil {
			t.Errorf("init of the %s mesh: stdout %q, stderr %q, error %v", test.keyType, first, stderr, err)
			continue
		}
		for _, extra := range [][]string{nil, {"--type", test.keyType}} {
			if again, stderr, err := runTrustCommand(args(extra...)...); err != nil || again != first {
				t.Errorf("init %v again on the %s mesh: stdout %q, stderr %q, error %v, want the authority %q", extra, test.keyType, again, stderr, err, first)
			}
		}
		if _, stderr, err := runTrustCommand(args("--type", "p256")...); err == nil || !strings.HasSuffix(stderr, "admin state exists with signer type "+test.keyType+"\n") {
			t.Errorf("init --type p256 again on the %s mesh: stderr %q, error %v", test.keyType, stderr, err)
		}
	}
}

// mldsaGenerates reports whether this build makes an ML-DSA key, by the
// generation trust init's default asks for. A build against the FIPS 140-3
// module v1.0.0, a supported classical-only build, makes none
func mldsaGenerates() bool {
	_, err := newGeneratedKey(defaultAuthorityType)
	return err == nil
}

// where ML-DSA cannot be generated, as against the FIPS 140-3 module v1.0.0,
// a new mesh without --type is refused naming --type and the types that remain
// rather than given a classical signer, and --type still generates its own
// type. A build against that module runs init itself as well
func TestTrustInitWithoutTypeRefusedWithoutMLDSA(t *testing.T) {
	unavailable := func(keyType string) (crypto.Signer, error) {
		if strings.HasPrefix(keyType, "mldsa") {
			return nil, errors.New("mldsa: unavailable")
		}
		return newGeneratedKey(keyType)
	}
	const refusal = "--type is required where the default mldsa87 is unavailable, and ed25519, p256 or p384 remain"
	if signer, err := newMeshSigner("", unavailable); signer != nil || err == nil || err.Error() != refusal+": mldsa: unavailable" {
		t.Fatalf("a mesh without --type where ML-DSA is unavailable got the signer %T, error %v", signer, err)
	}
	if signer, err := newMeshSigner("p256", unavailable); err != nil {
		t.Fatalf("--type p256 where ML-DSA is unavailable: %v", err)
	} else if private, ok := signer.(*ecdsa.PrivateKey); !ok || private.Curve.Params().Name != "P-256" {
		t.Fatalf("--type p256 where ML-DSA is unavailable generated %T", signer)
	}
	if mldsaGenerates() {
		t.Log("this build generates ML-DSA, so init itself is run only against the FIPS 140-3 module v1.0.0")
		return
	}
	_, input, _ := trustSigningFixture(t)
	admin := t.TempDir()
	out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "home", "--backup", t.TempDir(), input)
	if err == nil || out != "" || !strings.HasPrefix(stderr, refusal+": ") {
		t.Fatalf("init without --type and without ML-DSA: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if _, err := os.Lstat(filepath.Join(admin, "home")); !os.IsNotExist(err) {
		t.Fatalf("a refused init left an admin state: %v", err)
	}
}
