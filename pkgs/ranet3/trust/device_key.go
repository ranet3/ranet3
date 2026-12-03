// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-License-Identifier: MIT

package trust

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// LoadPrivateKey reads a PKCS8 PEM Ed25519 device private key file.
func LoadPrivateKey(path string) (DeviceSigner, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return DeviceSigner{}, fmt.Errorf("trust: read private key %s: %w", path, err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return DeviceSigner{}, fmt.Errorf("trust: %s: no PEM block", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return DeviceSigner{}, fmt.Errorf("trust: %s: parse private key: %w", path, err)
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return DeviceSigner{}, fmt.Errorf("trust: %s: private key is not Ed25519", path)
	}
	return DeviceSigner{Algorithm: Ed25519, Key: ed}, nil
}
