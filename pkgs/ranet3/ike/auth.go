// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-License-Identifier: MIT

package ike

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"

	"ranet3.com/pkgs/ranet3/trust"
)

// deviceAlgorithms is every algorithm an AUTH may be signed under, in the order cap.crypto.ike.sig spells them
var deviceAlgorithms = []trust.DeviceAlgorithm{trust.Ed25519, trust.MLDSA44, trust.MLDSA65, trust.MLDSA87}

// BuildAuth constructs the RFC 7427 Digital Signature AUTH body under the signer's algorithm
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 3.1: "Any PQC digital signature algorithm can be incorporated using the "Digital Signature" authentication method, as defined in [RFC7427]."
func BuildAuth(priv trust.DeviceSigner, signedOctets []byte) ([]byte, error) {
	sig, err := sign(priv, signedOctets)
	if err != nil {
		return nil, err
	}
	algID := algorithmIdentifier(priv.Algorithm)
	b := make([]byte, 4+1+len(algID)+len(sig))
	b[0] = AuthDigitalSignature
	b[4] = byte(len(algID))
	copy(b[5:], algID)
	copy(b[5+len(algID):], sig)
	return b, nil
}

// sign is the signature of signedOctets under priv, refusing a key of another algorithm than the one priv names
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 3.2: "If the PQC signature algorithm uses a 'context' input parameter, it MUST be set to an empty string."
// and: "This document specifies the use of pure mode for signature-based authentication in IKEv2"
// section 6 allows either signing mode, "with a preference for the hedged mode"
func sign(priv trust.DeviceSigner, signedOctets []byte) ([]byte, error) {
	info, err := priv.Algorithm.Info()
	if err != nil {
		return nil, fmt.Errorf("ike: unsupported local signature algorithm %d", priv.Algorithm)
	}
	switch key := priv.Key.(type) {
	case ed25519.PrivateKey:
		if priv.Algorithm == trust.Ed25519 && len(key) == ed25519.PrivateKeySize {
			return ed25519.Sign(key, signedOctets), nil
		}
	case *mldsa.PrivateKey:
		if priv.Algorithm != trust.Ed25519 && key.PublicKey().Parameters() == info.Parameters {
			// nil options sign the octets themselves under the empty context, with fresh randomness
			return key.Sign(nil, signedOctets, nil)
		}
	}
	return nil, fmt.Errorf("ike: invalid %s private key", info.Name)
}

// authAlgorithm is the device algorithm an RFC 7427 Digital Signature AUTH body names and the signature it carries
// an AlgorithmIdentifier other than one algorithmIdentifier writes, byte for byte, names none
func authAlgorithm(authBody []byte) (trust.DeviceAlgorithm, []byte, error) {
	if len(authBody) < 5 {
		return 0, nil, fmt.Errorf("ike: short AUTH payload")
	}
	if authBody[0] != AuthDigitalSignature {
		return 0, nil, fmt.Errorf("ike: unsupported auth method %d (want Digital Signature)", authBody[0])
	}
	algLen := int(authBody[4])
	if len(authBody) < 5+algLen {
		return 0, nil, fmt.Errorf("ike: truncated AUTH AlgorithmIdentifier")
	}
	algID := authBody[5 : 5+algLen]
	for _, algorithm := range deviceAlgorithms {
		if bytes.Equal(algID, algorithmIdentifier(algorithm)) {
			return algorithm, authBody[5+algLen:], nil
		}
	}
	return 0, nil, fmt.Errorf("ike: unsupported signature algorithm in AUTH payload")
}

// VerifyAuth checks the RFC 7427 Digital Signature AUTH body against a typed peer key, whose algorithm the AUTH must name
// a signature of another length than its algorithm's is refused before it is verified
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 3.2.1: the verifier passes the signed octets "into the PQC signature verifier as the message to be verified (with empty context string, if applicable)"
func VerifyAuth(pub trust.DeviceVerifier, signedOctets, authBody []byte) error {
	algorithm, sig, err := authAlgorithm(authBody)
	if err != nil {
		return err
	}
	info, _ := algorithm.Info()
	if algorithm != pub.Algorithm {
		return fmt.Errorf("ike: AUTH payload names %s, which the key that must verify it is not", info.Name)
	}
	if len(sig) != info.SignatureSize {
		return fmt.Errorf("ike: %s AUTH signature of %d octets, want %d", info.Name, len(sig), info.SignatureSize)
	}
	verified := false
	switch key := pub.Key.(type) {
	case ed25519.PublicKey:
		verified = algorithm == trust.Ed25519 && ed25519.Verify(key, signedOctets, sig)
	case *mldsa.PublicKey:
		verified = algorithm != trust.Ed25519 && key.Parameters() == info.Parameters && mldsa.Verify(key, signedOctets, sig, nil) == nil
	}
	if !verified {
		return fmt.Errorf("ike: AUTH signature verification failed")
	}
	return nil
}
