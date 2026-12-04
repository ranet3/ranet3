// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
)

// NodeKey is a validated device public key and its canonical SPKI encoding.
type NodeKey struct {
	DER []byte
	DeviceVerifier
}

// ParseNodeKey parses a device key, not a document signing authority key.
func ParseNodeKey(text string) (NodeKey, error) {
	der, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(der) != text {
		return NodeKey{}, errors.New("trust: node key is not canonical padded base64")
	}
	public, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return NodeKey{}, fmt.Errorf("trust: parse node key: %w", err)
	}
	canonical, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || !bytes.Equal(canonical, der) {
		return NodeKey{}, errors.New("trust: node key is not canonical DER SubjectPublicKeyInfo")
	}
	var algorithm DeviceAlgorithm
	switch key := public.(type) {
	case ed25519.PublicKey:
		if err := ValidatePublicKey(key); err != nil {
			return NodeKey{}, fmt.Errorf("trust: invalid Ed25519 node key: %w", err)
		}
		algorithm = Ed25519
	case *mldsa.PublicKey:
		switch key.Parameters() {
		case mldsa.MLDSA44():
			algorithm = MLDSA44
		case mldsa.MLDSA65():
			algorithm = MLDSA65
		case mldsa.MLDSA87():
			algorithm = MLDSA87
		default:
			return NodeKey{}, errors.New("trust: unsupported ML-DSA node key")
		}
		info, _ := algorithm.Info()
		if len(key.Bytes()) != info.PublicKeySize {
			return NodeKey{}, fmt.Errorf("trust: invalid %s node key length", info.Name)
		}
	default:
		return NodeKey{}, errors.New("trust: node key must be Ed25519 or ML-DSA")
	}
	return NodeKey{DER: der, DeviceVerifier: DeviceVerifier{Algorithm: algorithm, Key: public}}, nil
}
