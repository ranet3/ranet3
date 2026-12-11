// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func mldsaFixture(t *testing.T, algorithm DeviceAlgorithm, seed byte) (*mldsa.PrivateKey, []byte, string) {
	t.Helper()
	info, err := algorithm.Info()
	if err != nil {
		t.Fatal(err)
	}
	private, err := mldsa.NewPrivateKey(info.Parameters, bytes.Repeat([]byte{seed}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return private, der, base64.StdEncoding.EncodeToString(publicDER)
}

func devicePEM(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "device.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMLDSADeviceEnrollment(t *testing.T) {
	for _, algorithm := range []DeviceAlgorithm{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(mustDeviceName(algorithm), func(t *testing.T) {
			private, der, public := mldsaFixture(t, algorithm, byte(algorithm))
			keys, err := LoadPrivateKeys([]string{devicePEM(t, der)})
			if err != nil || len(keys) != 1 || keys[0].Algorithm != algorithm {
				t.Fatalf("device keys: count %d, error %v", len(keys), err)
			}
			document := Document{Nodes: []Node{{Name: "example/member", Keys: []string{public}, Endpoints: []Endpoint{}}}}
			index, err := NewIndex(document)
			if err != nil {
				t.Fatal(err)
			}
			id := identity.MustParse("example/member")
			verifier, err := index.Verifier(id, algorithm)
			if err != nil || !keys[0].Public().Equal(verifier) || !verifier.Equal(DeviceVerifier{Algorithm: algorithm, Key: private.Public()}) || index.Keyless(id) {
				t.Fatalf("enrolled verifier: %v, %v", verifier.Algorithm, err)
			}
			if verifiers, err := index.Keys(id); err != nil || len(verifiers) != 1 || !verifiers[0].Equal(verifier) {
				t.Fatalf("an ML-DSA-only node's IKE keys: %d, %v", len(verifiers), err)
			}
			body, err := encodeDocumentCBOR(document)
			if err != nil {
				t.Fatal(err)
			}
			var wire cborDocument
			if err := unmarshalCBOR(body, &wire); err != nil || len(wire.Nodes[0].Keys) != 1 || !bytes.Equal(wire.Nodes[0].Keys[0], verifierDER(t, public)) {
				t.Fatalf("CBOR node key 5: %v", err)
			}
			decoded, err := decodeDocumentCBOR(body)
			if err != nil || decoded.Nodes[0].Keys[0] != public {
				t.Fatalf("CBOR round trip: %v", err)
			}
		})
	}
}

func TestMLDSADistinctSetsCanBeEnrolledTogether(t *testing.T) {
	first, firstDER, firstPublic := mldsaFixture(t, MLDSA44, 1)
	second, secondDER, secondPublic := mldsaFixture(t, MLDSA65, 2)
	keys, err := LoadPrivateKeys([]string{devicePEM(t, secondDER), devicePEM(t, firstDER)})
	if err != nil || len(keys) != 2 || keys[0].Algorithm != MLDSA65 || keys[1].Algorithm != MLDSA44 {
		t.Fatalf("two sets: count %d, error %v", len(keys), err)
	}
	document := Document{Nodes: []Node{{Name: "example/member", Keys: []string{firstPublic, secondPublic}, Endpoints: []Endpoint{}}}}
	index, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	id := identity.MustParse("example/member")
	for _, test := range []struct {
		algorithm DeviceAlgorithm
		public    DeviceVerifier
	}{{MLDSA44, DeviceVerifier{Algorithm: MLDSA44, Key: first.Public()}}, {MLDSA65, DeviceVerifier{Algorithm: MLDSA65, Key: second.Public()}}} {
		got, err := index.Verifier(id, test.algorithm)
		if err != nil || !got.Equal(test.public) {
			t.Fatalf("enrolled set %s: %v", mustDeviceName(test.algorithm), err)
		}
	}
}

func verifierDER(t *testing.T, text string) []byte {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestMLDSADeviceKeyRejectsNoncanonicalAndDuplicate(t *testing.T) {
	_, der, _ := mldsaFixture(t, MLDSA44, 1)
	path := devicePEM(t, der)
	if _, err := LoadPrivateKeys([]string{path, path}); err == nil {
		t.Fatal("a duplicate algorithm was accepted")
	}
	multiple := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
	if err := os.WriteFile(path, multiple, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeys([]string{path}); err == nil {
		t.Fatal("two PEM blocks accepted in one key file")
	}
	for _, test := range []struct {
		name string
		der  []byte
	}{
		{"trailing DER", append(bytes.Clone(der), 0)},
		{"expanded", changedSeedTag(t, der, 0x04)},
		{"both", changedSeedTag(t, der, 0x30)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := LoadPrivateKeys([]string{devicePEM(t, test.der)}); err == nil {
				t.Fatal("noncanonical ML-DSA PKCS8 accepted")
			}
		})
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte{'a'}, maxDevicePEMBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeys([]string{path}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized key: %v", err)
	}
}

func changedSeedTag(t *testing.T, der []byte, tag byte) []byte {
	t.Helper()
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		t.Fatal(err)
	}
	info.PrivateKey[0] = tag
	changed, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

func TestNodeKeyEnrollmentRefusesDuplicateAndSharedKeys(t *testing.T) {
	_, _, public := mldsaFixture(t, MLDSA44, 2)
	_, _, second := mldsaFixture(t, MLDSA44, 3)
	for name, doc := range map[string]Document{
		"same algorithm": {Nodes: []Node{{Name: "example/member", Keys: []string{public, second}, Endpoints: []Endpoint{}}}},
		"cross organization": {Nodes: []Node{
			{Name: "example/member", Keys: []string{public}, Endpoints: []Endpoint{}},
			{Name: "other/member", Keys: []string{public}, Endpoints: []Endpoint{}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := doc.Validate(); err == nil {
				t.Fatal("invalid enrollment accepted")
			}
		})
	}
	if _, err := ParseNodeKey(base64.StdEncoding.EncodeToString(append(verifierDER(t, public), 0))); err == nil {
		t.Fatal("SPKI with trailing DER accepted")
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256DER, err := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNodeKey(base64.StdEncoding.EncodeToString(p256DER)); err == nil {
		t.Fatal("authority-only P-256 accepted as a node key")
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(ed.Public())
	if err != nil {
		t.Fatal(err)
	}
	edText := base64.StdEncoding.EncodeToString(edDER)
	if err := (Document{Nodes: []Node{{Name: "example/member", Key: &edText, Keys: []string{edText}, Endpoints: []Endpoint{}}}}).Validate(); err == nil {
		t.Fatal("Ed25519 duplicated between key and keys accepted")
	}
	if err := (Document{Nodes: []Node{{Name: "example/member", Key: &public, Endpoints: []Endpoint{}}}}).Validate(); err == nil {
		t.Fatal("ML-DSA in legacy key accepted")
	}
}

func TestNodeMemberOverlapsAuthority(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(ed.Public())
	if err != nil {
		t.Fatal(err)
	}
	text := base64.StdEncoding.EncodeToString(der)
	snapshot := Payload{Document: Document{Nodes: []Node{{Name: "example/member", Keys: []string{text}, Endpoints: []Endpoint{}}}}}
	if err := CheckOverlap([]AuthorityKey{{DER: der}}, snapshot); err == nil {
		t.Fatal("authority key enrolled in the node member passed overlap check")
	}
}
