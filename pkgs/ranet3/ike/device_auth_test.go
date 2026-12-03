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
