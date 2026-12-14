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
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"testing"
)

// signTestFile signs arbitrary, including malformed, payloads independently of SignPayload.
func signTestFile(t *testing.T, body []byte, signer crypto.Signer, algorithm COSEAlgorithm) ([]byte, AuthorityKey) {
	t.Helper()
	var header []byte
	var width int
	switch algorithm {
	case algorithmEd25519:
		header, width = protectedEd, 32
	case algorithmESP256:
		header, width = protectedP256, 32
	case algorithmESP384:
		header, width = protectedP384, 48
	default:
		t.Fatalf("unsupported test algorithm %d", algorithm)
	}
	structure := signatureStructure(header, body)
	message := structure
	var opts crypto.SignerOpts = crypto.Hash(0)
	switch algorithm {
	case algorithmESP256:
		sum := sha256.Sum256(structure)
		message, opts = sum[:], crypto.SHA256
	case algorithmESP384:
		sum := sha512.Sum384(structure)
		message, opts = sum[:], crypto.SHA384
	}
	signature, err := signer.Sign(rand.Reader, message, opts)
	if err != nil {
		t.Fatal(err)
	}
	if algorithm != algorithmEd25519 {
		var pair struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(signature, &pair)
		if err != nil || len(rest) != 0 {
			t.Fatalf("test signer returned malformed ECDSA signature: %v", err)
		}
		signature = append(pair.R.FillBytes(make([]byte, width)), pair.S.FillBytes(make([]byte, width))...)
	}
	file := []byte{0xd2, 0x84}
	file = appendBstr(file, header)
	file = append(file, 0xa0)
	file = appendBstr(file, body)
	file = appendBstr(file, signature)
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseAuthorityKey(base64.StdEncoding.EncodeToString(der))
	if err != nil {
		t.Fatal(err)
	}
	return file, key
}

func TestSignPayload(t *testing.T) {
	payload, _ := payloadExample(t)
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []crypto.Signer{ed, p256, p384} {
		der, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil {
			t.Fatal(err)
		}
		key, err := ParseAuthorityKey(base64.StdEncoding.EncodeToString(der))
		if err != nil {
			t.Fatal(err)
		}
		file, err := SignPayload(payload, signer)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := VerifySignedFile(file, []AuthorityKey{key})
		if err != nil || verified.Payload.Height != payload.Height || verified.Payload.Mesh != payload.Mesh {
			t.Fatalf("signed payload with algorithm %d: %v", key.Algorithm, err)
		}
		if key.Algorithm == algorithmEd25519 {
			again, err := SignPayload(payload, signer)
			if err != nil || !bytes.Equal(file, again) {
				t.Fatalf("Ed25519 signed file changed: %v", err)
			}
		}
	}
}

func TestSignPayloadRejectsOversize(t *testing.T) {
	// the endpoint limit leaves host names of the greatest length to pass the file's
	endpoints, host := make([]Endpoint, MaxEntries), hostPadding(253)
	for i := range endpoints {
		endpoints[i] = Endpoint{Address: &host, Family: "ip4", Port: 1}
	}
	document := Document{Nodes: make([]Node, MaxEndpoints/MaxEntries)}
	for i := range document.Nodes {
		document.Nodes[i] = Node{Name: fmt.Sprintf("example/n%d", i), Endpoints: endpoints}
	}
	signer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	file, err := SignPayload(Payload{Height: 1, Mesh: MeshID{6: 0x70, 8: 0x80}, Document: document}, signer)
	if err == nil || err.Error() != "trust: signed file exceeds 64 MiB" || len(file) != 0 {
		t.Fatalf("oversize signing: file %d bytes, error %v", len(file), err)
	}
}

func TestVerifiedPayloadOrderAndTwinSignatures(t *testing.T) {
	payload, body := payloadExample(t)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	for _, malformed := range [][]byte{{0xff}, {0xf6}, append([]byte{0xa3, 0x01, 0x00}, body[3:]...)} {
		file, key := signTestFile(t, malformed, private, algorithmEd25519)
		if _, err := VerifySignedFile(file, []AuthorityKey{key}); err == nil || !bytes.Contains([]byte(err.Error()), []byte("signed payload")) {
			t.Fatalf("authenticated malformed payload: %v", err)
		}
		file[len(file)-1] ^= 0x01
		if _, err := VerifySignedFile(file, []AuthorityKey{key}); err == nil || !bytes.Contains([]byte(err.Error()), []byte("signature")) {
			t.Fatalf("decoded payload before rejecting signature: %v", err)
		}
	}
	for _, test := range []struct {
		name      string
		algorithm COSEAlgorithm
		curve     func() (*ecdsa.PrivateKey, error)
	}{
		{"p256", algorithmESP256, func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }},
		{"p384", algorithmESP384, func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			private, err := test.curve()
			if err != nil {
				t.Fatal(err)
			}
			file, key := signTestFile(t, body, private, test.algorithm)
			verified, err := VerifySignedFile(file, []AuthorityKey{key})
			if err != nil || verified.Payload.Mesh != payload.Mesh {
				t.Fatalf("signed snapshot %+v: %v", verified, err)
			}
			width := (private.Curve.Params().BitSize + 7) / 8
			twin := bytes.Clone(file)
			originalS := new(big.Int).SetBytes(twin[len(twin)-width:])
			twinS := new(big.Int).Sub(private.Curve.Params().N, originalS)
			twinS.FillBytes(twin[len(twin)-width:])
			if bytes.Equal(file, twin) {
				t.Fatal("identical ECDSA twin")
			}
			second, err := VerifySignedFile(twin, []AuthorityKey{key})
			if err != nil || second.Digest != verified.Digest {
				t.Fatalf("ECDSA twin not authenticated on same payload digest: %v", err)
			}
		})
	}
}

// deterministicSigner signs with ML-DSA's deterministic variant, so a signed
// file can be compared byte for byte.
type deterministicSigner struct{ *mldsa.PrivateKey }

func (s deterministicSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.PrivateKey.SignDeterministic(message, opts)
}

func TestMLDSASignedSnapshots(t *testing.T) {
	payload, body := payloadExample(t)
	_, _, public87 := mldsaFixture(t, MLDSA87, 9)
	only87, err := ParseAuthorityKey(public87)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ParseAuthorityKey(authorityText(t, honestKey("authority", 2).Public()))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		set       DeviceAlgorithm
		algorithm COSEAlgorithm
		header    []byte
	}{
		{MLDSA44, algorithmMLDSA44, protectedMLDSA44},
		{MLDSA65, algorithmMLDSA65, protectedMLDSA65},
		{MLDSA87, algorithmMLDSA87, protectedMLDSA87},
	} {
		t.Run(mustDeviceName(test.set), func(t *testing.T) {
			private, _, public := mldsaFixture(t, test.set, 8)
			key, err := ParseAuthorityKey(public)
			if err != nil {
				t.Fatal(err)
			}
			file, err := SignPayload(payload, private)
			if err != nil {
				t.Fatal(err)
			}
			verified, err := VerifySignedFile(file, []AuthorityKey{classical, key})
			if err != nil || verified.Key.Algorithm != test.algorithm || !bytes.Equal(verified.Key.DER, key.DER) || verified.Payload.Mesh != payload.Mesh || verified.Payload.Height != payload.Height {
				t.Fatalf("ML-DSA snapshot not verified: algorithm %d, %v", verified.Key.Algorithm, err)
			}
			again, err := SignPayload(payload, private)
			if err != nil || bytes.Equal(again, file) {
				t.Fatalf("hedged signature repeated: %v", err)
			}
			if _, err := VerifySignedFile(again, []AuthorityKey{key}); err != nil {
				t.Fatalf("second hedged signature: %v", err)
			}
			exact, err := SignPayload(payload, deterministicSigner{private})
			if err != nil {
				t.Fatal(err)
			}
			signature, err := private.SignDeterministic(signatureStructure(test.header, body), nil)
			if err != nil {
				t.Fatal(err)
			}
			info, err := test.set.Info()
			if err != nil || len(signature) != info.SignatureSize {
				t.Fatalf("signature has %d bytes, want %d: %v", len(signature), info.SignatureSize, err)
			}
			want := appendBstr([]byte{0xd2, 0x84}, test.header)
			want = append(want, 0xa0)
			want = appendBstr(want, body)
			want = appendBstr(want, signature)
			if !bytes.Equal(exact, want) {
				t.Fatalf("deterministic signed file differs from its assembly")
			}
			tampered := bytes.Clone(file)
			tampered[len(tampered)-1] ^= 0x01
			if _, err := VerifySignedFile(tampered, []AuthorityKey{key}); !errors.Is(err, ErrSignature) || errors.Is(err, ErrAlgorithm) {
				t.Fatalf("tampered signature: %v", err)
			}
			if _, err := VerifySignedFile(file, []AuthorityKey{classical}); !errors.Is(err, ErrAlgorithm) {
				t.Fatalf("classical authorities alone: %v", err)
			}
			if test.set != MLDSA87 {
				if _, err := VerifySignedFile(file, []AuthorityKey{only87}); !errors.Is(err, ErrAlgorithm) {
					t.Fatalf("ML-DSA-87 authorities alone: %v", err)
				}
			}
		})
	}
	file, _ := signTestFile(t, body, honestKey("authority", 2), algorithmEd25519)
	if _, err := VerifySignedFile(file, []AuthorityKey{only87}); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("Ed25519 snapshot under ML-DSA-87 authorities alone: %v", err)
	}
}
