// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-License-Identifier: MIT

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"syscall"
)

const maxDevicePEMBytes = 64 << 10

// LoadPrivateKeys reads one bounded PKCS8 PEM device key from each path.
// The path order does not choose an authentication algorithm.
func LoadPrivateKeys(paths []string) ([]DeviceSigner, error) {
	keys := make([]DeviceSigner, 0, len(paths))
	seen := make(map[DeviceAlgorithm]bool, len(paths))
	for _, path := range paths {
		key, err := loadPrivateKey(path)
		if err != nil {
			return nil, err
		}
		if seen[key.Algorithm] {
			return nil, fmt.Errorf("trust: %s: auth.keys contains two %s keys", path, mustDeviceName(key.Algorithm))
		}
		seen[key.Algorithm] = true
		keys = append(keys, key)
	}
	return keys, nil
}

func loadPrivateKey(path string) (DeviceSigner, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return DeviceSigner{}, fmt.Errorf("trust: open device private key %s: %w", path, err)
	}
	defer file.Close()
	body, err := readBounded(file, maxDevicePEMBytes, "device private key", "65536 bytes", true)
	if err != nil {
		return DeviceSigner{}, fmt.Errorf("trust: read device private key %s: %w", path, err)
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return DeviceSigner{}, fmt.Errorf("trust: %s: device private key must be one PKCS8 PEM block", path)
	}
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return DeviceSigner{}, fmt.Errorf("trust: %s: parse private key: %w", path, err)
	}
	switch key := private.(type) {
	case ed25519.PrivateKey:
		return DeviceSigner{Algorithm: Ed25519, Key: key}, nil
	case *mldsa.PrivateKey:
		var algorithm DeviceAlgorithm
		switch key.PublicKey().Parameters() {
		case mldsa.MLDSA44():
			algorithm = MLDSA44
		case mldsa.MLDSA65():
			algorithm = MLDSA65
		case mldsa.MLDSA87():
			algorithm = MLDSA87
		default:
			return DeviceSigner{}, errors.New("trust: unsupported ML-DSA parameter set")
		}
		canonical, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil || !bytes.Equal(canonical, block.Bytes) {
			return DeviceSigner{}, fmt.Errorf("trust: %s: ML-DSA private key is not canonical seed-form PKCS8 DER", path)
		}
		return DeviceSigner{Algorithm: algorithm, Key: key}, nil
	default:
		return DeviceSigner{}, fmt.Errorf("trust: %s: unsupported device private key type", path)
	}
}
