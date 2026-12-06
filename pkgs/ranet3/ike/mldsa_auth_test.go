// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/trust"
)

// mldsaSets is each ML-DSA set with the DER AlgorithmIdentifier draft-ietf-ipsecme-ikev2-pqc-auth-12 appendix B prints for it
var mldsaSets = []struct {
	algorithm  trust.DeviceAlgorithm
	identifier string
}{
	{trust.MLDSA44, "300b0609608648016503040311"},
	{trust.MLDSA65, "300b0609608648016503040312"},
	{trust.MLDSA87, "300b0609608648016503040313"},
}

// mldsaAuthSigned is the octets the AUTH vectors sign
var mldsaAuthSigned = []byte("the InitiatorSignedOctets of an ML-DSA AUTH")

// deviceKey is the key of algorithm a seed of 32 octets makes
func deviceKey(t testing.TB, algorithm trust.DeviceAlgorithm, seed []byte) trust.DeviceSigner {
	t.Helper()
	if algorithm == trust.Ed25519 {
		return trust.DeviceSigner{Algorithm: algorithm, Key: ed25519.NewKeyFromSeed(seed)}
	}
	info, err := algorithm.Info()
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPrivateKey(info.Parameters, seed)
	if err != nil {
		t.Fatal(err)
	}
	return trust.DeviceSigner{Algorithm: algorithm, Key: key}
}

func fixedKey(t testing.TB, algorithm trust.DeviceAlgorithm, fill byte) trust.DeviceSigner {
	t.Helper()
	return deviceKey(t, algorithm, bytes.Repeat([]byte{fill}, mldsa.PrivateKeySize))
}

// an ML-DSA AUTH body is the Digital Signature method, the one-octet length 13, the set's AlgorithmIdentifier and a signature of the set's length
// which mldsa.Verify takes over the signed octets under the empty context, apart from VerifyAuth
func TestMLDSAAuthCarriesTheSetsIdentifierAndAPureSignature(t *testing.T) {
	for _, set := range mldsaSets {
		signer := fixedKey(t, set.algorithm, 0x5a)
		info, _ := set.algorithm.Info()
		body, err := BuildAuth(signer, mldsaAuthSigned)
		if err != nil {
			t.Fatalf("%s: %v", info.Name, err)
		}
		if got, want := hex.EncodeToString(body[:min(len(body), 18)]), "0e0000000d"+set.identifier; got != want {
			t.Errorf("%s: the AUTH body opens %s, want %s", info.Name, got, want)
		}
		if len(body) != 18+info.SignatureSize {
			t.Errorf("%s: the AUTH body is %d octets, want %d", info.Name, len(body), 18+info.SignatureSize)
		}
		public := signer.Public()
		if err := mldsa.Verify(public.Key.(*mldsa.PublicKey), mldsaAuthSigned, body[18:], nil); err != nil {
			t.Errorf("%s: mldsa.Verify refused the signature under the empty context: %v", info.Name, err)
		}
		if err := VerifyAuth(public, mldsaAuthSigned, body); err != nil {
			t.Errorf("%s: VerifyAuth refused the body BuildAuth made: %v", info.Name, err)
		}
		if err := VerifyAuth(public, []byte("other octets"), body); err == nil {
			t.Errorf("%s: VerifyAuth took the body over other octets", info.Name)
		}
	}
}

// the draft gives no test vectors, so a body of each set from SignDeterministic over a fixed seed is the one VerifyAuth is held to
func TestMLDSAAuthVectorsVerify(t *testing.T) {
	vectors := map[trust.DeviceAlgorithm]string{
		trust.MLDSA44: "82d4d6ac8f22f890ecbd74bd074a2c5cdb30472e891a812cb963e1585dd27e71",
		trust.MLDSA65: "cc101b37eae7598817aa5657509fc5f74954a02f04e1f8eddcac8e0be4ac29b2",
		trust.MLDSA87: "d837691e5ead3be58fa9614a077781ebca661fa952d643647a60336ece3579b6",
	}
	for _, set := range mldsaSets {
		signer := fixedKey(t, set.algorithm, 0x5a)
		info, _ := set.algorithm.Info()
		signature, err := signer.Key.(*mldsa.PrivateKey).SignDeterministic(mldsaAuthSigned, nil)
		if err != nil {
			t.Fatal(err)
		}
		prefix, _ := hex.DecodeString("0e0000000d" + set.identifier)
		body := slices.Concat(prefix, signature)
		sum := sha256.Sum256(body)
		if got := hex.EncodeToString(sum[:]); got != vectors[set.algorithm] {
			t.Errorf("%s: the vector's SHA-256 is %s, want %s", info.Name, got, vectors[set.algorithm])
		}
		if err := VerifyAuth(signer.Public(), mldsaAuthSigned, body); err != nil {
			t.Errorf("%s: VerifyAuth refused the vector: %v", info.Name, err)
		}
	}
}

// an ML-DSA AUTH whose signature is not its set's length is refused before it is verified
// as is one naming another set than the key or Ed25519, one whose identifier carries a NULL parameter, and a signer whose key is of another set than it names
func TestVerifyAuthRefusesAnMLDSAAuthNotOfTheKeysSet(t *testing.T) {
	for i, set := range mldsaSets {
		signer := fixedKey(t, set.algorithm, 0x5a)
		info, _ := set.algorithm.Info()
		body, err := BuildAuth(signer, mldsaAuthSigned)
		if err != nil {
			t.Fatal(err)
		}
		for name, cut := range map[string][]byte{"one octet short": body[:len(body)-1], "one octet long": append(slices.Clone(body), 0)} {
			if err := VerifyAuth(signer.Public(), mldsaAuthSigned, cut); err == nil || !strings.Contains(err.Error(), "AUTH signature of") {
				t.Errorf("%s: a signature %s drew %v, want it refused by its length", info.Name, name, err)
			}
		}
		other := fixedKey(t, mldsaSets[(i+1)%len(mldsaSets)].algorithm, 0x5a)
		if err := VerifyAuth(other.Public(), mldsaAuthSigned, body); err == nil || !strings.Contains(err.Error(), "which the key that must verify it is not") {
			t.Errorf("%s: the key of another set drew %v", info.Name, err)
		}
		if err := VerifyAuth(fixedKey(t, trust.Ed25519, 0x5a).Public(), mldsaAuthSigned, body); err == nil {
			t.Errorf("%s: an Ed25519 key verified the AUTH", info.Name)
		}
		withNull, _ := hex.DecodeString("0e0000000f300d06096086480165030403" + set.identifier[24:] + "0500")
		if err := VerifyAuth(signer.Public(), mldsaAuthSigned, slices.Concat(withNull, body[18:])); err == nil {
			t.Errorf("%s: an identifier with a NULL parameter was verified", info.Name)
		}
		mislabeled := signer
		mislabeled.Algorithm = other.Algorithm
		if _, err := BuildAuth(mislabeled, mldsaAuthSigned); err == nil {
			t.Errorf("%s: a key signed under the name of another set", info.Name)
		}
	}
	if _, err := BuildAuth(trust.DeviceSigner{Algorithm: trust.MLDSA44, Key: fixedKey(t, trust.Ed25519, 1).Key}, mldsaAuthSigned); err == nil {
		t.Error("an Ed25519 key signed under the name of ML-DSA-44")
	}
}
