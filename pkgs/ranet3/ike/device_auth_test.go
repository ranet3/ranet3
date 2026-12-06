// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"crypto/ed25519"

	"ranet3.com/pkgs/ranet3/trust"
)

func testSigner(key ed25519.PrivateKey) trust.DeviceSigner {
	return trust.DeviceSigner{Algorithm: trust.Ed25519, Key: key}
}

func testVerifier(key ed25519.PublicKey) trust.DeviceVerifier {
	return trust.DeviceVerifier{Algorithm: trust.Ed25519, Key: key}
}

func testSigners(key ed25519.PrivateKey) []trust.DeviceSigner {
	return []trust.DeviceSigner{testSigner(key)}
}

func testVerifiers(key ed25519.PublicKey) []trust.DeviceVerifier {
	return []trust.DeviceVerifier{testVerifier(key)}
}

// dialKeys and dialRecord let a dial that never reaches IKE_AUTH pick its signer, an Ed25519 key of the zero seed and the record of its public half
var (
	dialKeys   = testSigners(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	dialRecord = testVerifiers(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey))
)

func testBuildAuth(key ed25519.PrivateKey, signed []byte) []byte {
	body, err := BuildAuth(testSigner(key), signed)
	if err != nil {
		panic(err)
	}
	return body
}

func testVerifyAuth(key ed25519.PublicKey, signed, body []byte) error {
	return VerifyAuth(testVerifier(key), signed, body)
}
