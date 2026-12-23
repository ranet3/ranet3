// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
)

// DeviceAlgorithm identifies a device's signature algorithm, not its IKE AUTH method.
type DeviceAlgorithm uint8

const (
	Ed25519 DeviceAlgorithm = iota + 1
	MLDSA44
	MLDSA65
	MLDSA87
)

// DeviceAlgorithmInfo holds the fixed key and signature sizes of one algorithm.
type DeviceAlgorithmInfo struct {
	Name          string
	Parameters    mldsa.Parameters
	PublicKeySize int
	SignatureSize int
}

func (a DeviceAlgorithm) Info() (DeviceAlgorithmInfo, error) {
	switch a {
	case Ed25519:
		return DeviceAlgorithmInfo{Name: "ed25519", PublicKeySize: ed25519.PublicKeySize, SignatureSize: ed25519.SignatureSize}, nil
	case MLDSA44:
		return DeviceAlgorithmInfo{Name: "mldsa44", Parameters: mldsa.MLDSA44(), PublicKeySize: mldsa.MLDSA44PublicKeySize, SignatureSize: mldsa.MLDSA44SignatureSize}, nil
	case MLDSA65:
		return DeviceAlgorithmInfo{Name: "mldsa65", Parameters: mldsa.MLDSA65(), PublicKeySize: mldsa.MLDSA65PublicKeySize, SignatureSize: mldsa.MLDSA65SignatureSize}, nil
	case MLDSA87:
		return DeviceAlgorithmInfo{Name: "mldsa87", Parameters: mldsa.MLDSA87(), PublicKeySize: mldsa.MLDSA87PublicKeySize, SignatureSize: mldsa.MLDSA87SignatureSize}, nil
	default:
		return DeviceAlgorithmInfo{}, fmt.Errorf("trust: unknown device algorithm %d", a)
	}
}

// mldsaDevice finds the device algorithm of an ML-DSA parameter set
func mldsaDevice(parameters mldsa.Parameters) (DeviceAlgorithm, bool) {
	for algorithm := MLDSA44; algorithm <= MLDSA87; algorithm++ {
		if info, err := algorithm.Info(); err == nil && info.Parameters == parameters {
			return algorithm, true
		}
	}
	return 0, false
}

func mustDeviceName(algorithm DeviceAlgorithm) string {
	info, _ := algorithm.Info()
	return info.Name
}

// DeviceSigner carries the algorithm selected for a local device private key.
type DeviceSigner struct {
	Algorithm DeviceAlgorithm
	Key       crypto.Signer
}

func (s DeviceSigner) Public() DeviceVerifier {
	return DeviceVerifier{Algorithm: s.Algorithm, Key: s.Key.Public()}
}

// DeviceVerifier carries the algorithm bound to a signed node record's public key.
type DeviceVerifier struct {
	Algorithm DeviceAlgorithm
	Key       crypto.PublicKey
}

func (v DeviceVerifier) Equal(other DeviceVerifier) bool {
	if v.Algorithm != other.Algorithm || v.Key == nil || other.Key == nil {
		return false
	}
	key, ok := v.Key.(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(other.Key)
}
