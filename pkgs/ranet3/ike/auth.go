// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-License-Identifier: MIT

package ike

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"ranet3.com/pkgs/ranet3/trust"
)

// BuildAuth constructs the RFC 7427 Digital Signature AUTH body with Ed25519.
func BuildAuth(priv trust.DeviceSigner, signedOctets []byte) ([]byte, error) {
	if priv.Algorithm != trust.Ed25519 {
		return nil, fmt.Errorf("ike: unsupported local signature algorithm %d", priv.Algorithm)
	}
	key, ok := priv.Key.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ike: invalid Ed25519 private key")
	}
	algID := Ed25519AlgorithmIdentifier()
	sig := ed25519.Sign(key, signedOctets)
	b := make([]byte, 4+1+len(algID)+len(sig))
	b[0] = AuthDigitalSignature
	b[4] = byte(len(algID))
	copy(b[5:], algID)
	copy(b[5+len(algID):], sig)
	return b, nil
}

// VerifyAuth checks the RFC 7427 Digital Signature AUTH body against a typed peer key.
func VerifyAuth(pub trust.DeviceVerifier, signedOctets, authBody []byte) error {
	if len(authBody) < 5 {
		return fmt.Errorf("ike: short AUTH payload")
	}
	if authBody[0] != AuthDigitalSignature {
		return fmt.Errorf("ike: unsupported auth method %d (want Digital Signature)", authBody[0])
	}
	algLen := int(authBody[4])
	if len(authBody) < 5+algLen {
		return fmt.Errorf("ike: truncated AUTH AlgorithmIdentifier")
	}
	algID := authBody[5 : 5+algLen]
	want := Ed25519AlgorithmIdentifier()
	if !bytes.Equal(algID, want) {
		return fmt.Errorf("ike: unsupported signature algorithm in AUTH payload")
	}
	sig := authBody[5+algLen:]
	key, ok := pub.Key.(ed25519.PublicKey)
	if !ok || pub.Algorithm != trust.Ed25519 || !ed25519.Verify(key, signedOctets, sig) {
		return fmt.Errorf("ike: AUTH signature verification failed")
	}
	return nil
}
