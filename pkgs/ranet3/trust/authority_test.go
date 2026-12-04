// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func authorityText(t *testing.T, public any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestAuthorityKeyTypes(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	mldsa44, _, _ := mldsaFixture(t, MLDSA44, 1)
	mldsa65, _, _ := mldsaFixture(t, MLDSA65, 2)
	mldsa87, _, _ := mldsaFixture(t, MLDSA87, 3)
	for _, test := range []struct {
		name      string
		private   any
		algorithm COSEAlgorithm
	}{
		{"ed25519", honestKey("authority", 0), algorithmEd25519},
		{"p256", p256, algorithmESP256},
		{"p384", p384, algorithmESP384},
		{"mldsa44", mldsa44, algorithmMLDSA44},
		{"mldsa65", mldsa65, algorithmMLDSA65},
		{"mldsa87", mldsa87, algorithmMLDSA87},
		{"p521", p521, 0},
		{"rsa", rsaKey, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			der, err := x509.MarshalPKCS8PrivateKey(test.private)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "authority.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			signer, parsed, err := LoadAuthorityPrivateKey(path)
			if test.algorithm == 0 {
				if err == nil {
					t.Fatalf("unsupported key accepted as %+v", parsed)
				}
				return
			}
			if err != nil || signer == nil || parsed.Algorithm != test.algorithm {
				t.Fatalf("key %s: algorithm %d, signer %T, error %v", test.name, parsed.Algorithm, signer, err)
			}
			if fromText, err := ParseAuthorityKey(base64.StdEncoding.EncodeToString(parsed.DER)); err != nil || fromText.Algorithm != test.algorithm {
				t.Fatalf("public key: %+v, %v", fromText, err)
			}
		})
	}
}

func TestAuthorityCanonicalBase64AndSmallOrder(t *testing.T) {
	text := authorityText(t, honestKey("authority", 1).Public().(ed25519.PublicKey))
	if _, err := ParseAuthorityKey(text); err != nil {
		t.Fatal(err)
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := len(text) - 2
	mutated := []byte(text)
	for i := range alphabet {
		if alphabet[i] == mutated[last] {
			mutated[last] = alphabet[i+1]
			break
		}
	}
	for _, malformed := range []string{string(mutated), text[:len(text)-1], text + "\n", "!!!"} {
		if _, err := ParseAuthorityKey(malformed); err == nil {
			t.Fatalf("accepted noncanonical base64 %q", malformed)
		}
	}
	encodings := smallOrderEncodings(t)
	if len(encodings) != 14 {
		t.Fatalf("%d small-order encodings, want 14", len(encodings))
	}
	for _, encoded := range encodings {
		if _, err := ParseAuthorityKey(authorityText(t, ed25519.PublicKey(encoded[:]))); err == nil {
			t.Errorf("accepted small-order key %x", encoded)
		}
	}
}

func TestAuthorityPrivateKeyPEMBound(t *testing.T) {
	const expectedLimit = 65536
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsa44, _, _ := mldsaFixture(t, MLDSA44, 4)
	mldsa65, _, _ := mldsaFixture(t, MLDSA65, 5)
	mldsa87, _, _ := mldsaFixture(t, MLDSA87, 6)
	for _, test := range []struct {
		name      string
		private   crypto.Signer
		algorithm COSEAlgorithm
	}{
		{"ed25519", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519},
		{"p256", p256, algorithmESP256},
		{"p384", p384, algorithmESP384},
		{"mldsa44", mldsa44, algorithmMLDSA44},
		{"mldsa65", mldsa65, algorithmMLDSA65},
		{"mldsa87", mldsa87, algorithmMLDSA87},
	} {
		t.Run(test.name, func(t *testing.T) {
			der, err := x509.MarshalPKCS8PrivateKey(test.private)
			if err != nil {
				t.Fatal(err)
			}
			body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
			footer := []byte("-----END PRIVATE KEY-----\n")
			if !bytes.HasSuffix(body, footer) {
				t.Fatalf("unexpected PKCS8 PEM footer")
			}
			publicDER, err := x509.MarshalPKIXPublicKey(test.private.Public())
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "authority.pem")
			for _, size := range []int{4097, expectedLimit, expectedLimit + 1} {
				padded := make([]byte, size)
				start := len(body) - len(footer)
				copy(padded, body[:start])
				for i := start; i < size-len(footer); i++ {
					padded[i] = '\n'
				}
				copy(padded[size-len(footer):], footer)
				if err := os.WriteFile(path, padded, 0600); err != nil {
					t.Fatal(err)
				}
				_, key, err := LoadAuthorityPrivateKey(path)
				if size > expectedLimit {
					if err == nil || !strings.Contains(err.Error(), "exceeds 65536 bytes at stat") {
						t.Fatalf("%d-byte key was not refused at stat: %v", size, err)
					}
					continue
				}
				if err != nil || key.Algorithm != test.algorithm || !bytes.Equal(key.DER, publicDER) {
					t.Fatalf("%d-byte %s key: algorithm %d, error %v", size, test.name, key.Algorithm, err)
				}
			}
		})
	}
}

func TestMLDSAAuthorityKeySets(t *testing.T) {
	for _, test := range []struct {
		set       DeviceAlgorithm
		algorithm COSEAlgorithm
		arc       int
	}{
		{MLDSA44, algorithmMLDSA44, 17},
		{MLDSA65, algorithmMLDSA65, 18},
		{MLDSA87, algorithmMLDSA87, 19},
	} {
		t.Run(mustDeviceName(test.set), func(t *testing.T) {
			_, privateDER, public := mldsaFixture(t, test.set, 7)
			key, err := ParseAuthorityKey(public)
			if err != nil || key.Algorithm != test.algorithm {
				t.Fatalf("ML-DSA public key: algorithm %d, error %v", key.Algorithm, err)
			}
			var spki struct {
				Algorithm pkix.AlgorithmIdentifier
				PublicKey asn1.BitString
			}
			if rest, err := asn1.Unmarshal(key.DER, &spki); err != nil || len(rest) != 0 {
				t.Fatalf("decode ML-DSA SPKI: %v", err)
			}
			oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, test.arc}
			if !spki.Algorithm.Algorithm.Equal(oid) {
				t.Fatalf("SPKI OID %v, want %v", spki.Algorithm.Algorithm, oid)
			}
			changed := func(change func(*pkix.AlgorithmIdentifier, *asn1.BitString)) string {
				algorithm, bits := spki.Algorithm, spki.PublicKey
				change(&algorithm, &bits)
				der, err := asn1.Marshal(struct {
					Algorithm pkix.AlgorithmIdentifier
					PublicKey asn1.BitString
				}{algorithm, bits})
				if err != nil {
					t.Fatal(err)
				}
				return base64.StdEncoding.EncodeToString(der)
			}
			for name, text := range map[string]string{
				"null parameters": changed(func(a *pkix.AlgorithmIdentifier, _ *asn1.BitString) { a.Parameters = asn1.RawValue{Tag: asn1.TagNull} }),
				"another set's OID": changed(func(a *pkix.AlgorithmIdentifier, _ *asn1.BitString) {
					a.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17 + (test.arc-16)%3}
				}),
				"unknown OID": changed(func(a *pkix.AlgorithmIdentifier, _ *asn1.BitString) {
					a.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 99}
				}),
				"short public key": changed(func(_ *pkix.AlgorithmIdentifier, b *asn1.BitString) {
					b.Bytes = b.Bytes[:len(b.Bytes)-1]
					b.BitLength -= 8
				}),
				"long public key": changed(func(_ *pkix.AlgorithmIdentifier, b *asn1.BitString) {
					b.Bytes = append(bytes.Clone(b.Bytes), 0)
					b.BitLength += 8
				}),
			} {
				if key, err := ParseAuthorityKey(text); err == nil {
					t.Fatalf("%s: accepted as algorithm %d", name, key.Algorithm)
				}
			}
			for name, der := range map[string][]byte{
				"trailing DER": append(bytes.Clone(privateDER), 0),
				"expanded":     changedSeedTag(t, privateDER, 0x04),
				"both":         changedSeedTag(t, privateDER, 0x30),
			} {
				if _, key, err := LoadAuthorityPrivateKey(devicePEM(t, der)); err == nil {
					t.Fatalf("%s private key: accepted as algorithm %d", name, key.Algorithm)
				}
			}
		})
	}
}

func TestAuthorityKeyFamilies(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"ed25519": honestKey("authority", 4).Public(), "p256": p256.Public(), "p384": p384.Public()}
	for _, set := range []DeviceAlgorithm{MLDSA44, MLDSA65, MLDSA87} {
		private, _, _ := mldsaFixture(t, set, 11)
		keys[mustDeviceName(set)] = private.Public()
	}
	parsed := make(map[Family][]AuthorityKey)
	for name, public := range keys {
		key, err := ParseAuthorityKey(authorityText(t, public))
		if err != nil {
			t.Fatal(err)
		}
		want := Classical
		if strings.HasPrefix(name, "mldsa") {
			want = PostQuantum
		}
		if key.Family() != want || !key.Meets(Classical) || key.Meets(PostQuantum) != (want == PostQuantum) {
			t.Fatalf("%s: family %s, want %s", name, key.Family(), want)
		}
		parsed[want] = append(parsed[want], key)
	}
	if (AuthorityKey{}).Family() != 0 || (AuthorityKey{}).Meets(PostQuantum) {
		t.Fatal("a key of no known type meets the post-quantum floor")
	}
	for _, test := range []struct {
		text  string
		floor Family
	}{{"", Classical}, {"classical", Classical}, {"pq", PostQuantum}} {
		if floor, err := ParseFamily(test.text); err != nil || floor != test.floor || test.text != "" && floor.String() != test.text {
			t.Fatalf("floor %q: %s, %v", test.text, floor, err)
		}
	}
	for _, text := range []string{"PQ", "post-quantum", "mldsa87", " pq"} {
		if floor, err := ParseFamily(text); err == nil {
			t.Fatalf("floor %q accepted as %s", text, floor)
		}
	}
	if err := CheckSignatureFloor(PostQuantum, parsed[Classical]); err == nil {
		t.Fatal("post-quantum floor accepted with classical authorities alone")
	}
	for _, keys := range [][]AuthorityKey{parsed[PostQuantum][:1], append(parsed[Classical], parsed[PostQuantum][0])} {
		if err := CheckSignatureFloor(PostQuantum, keys); err != nil {
			t.Fatalf("post-quantum floor with a post-quantum authority: %v", err)
		}
	}
	if err := CheckSignatureFloor(Classical, parsed[Classical]); err != nil {
		t.Fatalf("classical floor: %v", err)
	}
}

func TestMLDSAAuthorityUnavailableUnderFIPSv1(t *testing.T) {
	if os.Getenv("GOFIPS140") != "v1.0.0" {
		t.Skip("requires the pinned FIPS module v1.0.0")
	}
	for _, set := range []DeviceAlgorithm{MLDSA44, MLDSA65, MLDSA87} {
		info, err := set.Info()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(info.Name, func(t *testing.T) {
			oid := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, int(set) + 15}}
			publicDER, err := asn1.Marshal(struct {
				Algorithm pkix.AlgorithmIdentifier
				PublicKey asn1.BitString
			}{oid, asn1.BitString{Bytes: make([]byte, info.PublicKeySize), BitLength: info.PublicKeySize * 8}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAuthorityKey(base64.StdEncoding.EncodeToString(publicDER)); err == nil || !strings.Contains(err.Error(), "unavailable") {
				t.Fatalf("authority public key: %v", err)
			}
			seed := append([]byte{0x80, mldsa.PrivateKeySize}, make([]byte, mldsa.PrivateKeySize)...)
			privateDER, err := asn1.Marshal(struct {
				Version    int
				Algorithm  pkix.AlgorithmIdentifier
				PrivateKey []byte
			}{Algorithm: oid, PrivateKey: seed})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadAuthorityPrivateKey(devicePEM(t, privateDER)); err == nil || !strings.Contains(err.Error(), "unavailable") {
				t.Fatalf("authority private key: %v", err)
			}
		})
	}
}
